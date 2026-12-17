import argparse
import base64
import json
import re
import asyncio
import logging
import aiohttp
import aiofiles
from html.parser import HTMLParser
from urllib.parse import urlparse
from urllib.parse import urljoin

import os
from typing import List, Optional
from tqdm.asyncio import tqdm_asyncio

import datetime
from pypdf import PdfWriter

DOWNLOAD_CHUNK_SIZE = 64 * 1024

# AES-128-CBC with zero padding, used by the China Daily HK e-paper API.
# The key and IV are the fixed values embedded in the site's JavaScript bundle.
_AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
_AES_INV_SBOX = bytearray(256)
for _index, _value in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_value] = _index
_AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(value):
    value <<= 1
    return (value ^ 0x11B) if value & 0x100 else value


def _gmul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a & 0xFF)
        b >>= 1
    return result


class AES128CBC:
    block_size = 16

    def __init__(self, key, iv):
        if len(key) != 16 or len(iv) != 16:
            raise ValueError("AES128CBC requires a 16-byte key and IV")
        self.iv = bytes(iv)
        words = [list(key[4 * i:4 * i + 4]) for i in range(4)]
        for i in range(4, 44):
            temp = words[i - 1][:]
            if i % 4 == 0:
                temp = temp[1:] + temp[:1]
                temp = [_AES_SBOX[b] for b in temp]
                temp[0] ^= _AES_RCON[i // 4 - 1]
            words.append([a ^ b for a, b in zip(words[i - 4], temp)])
        self.round_keys = [sum(words[4 * r:4 * r + 4], []) for r in range(11)]

    def _add_round_key(self, state, round_index):
        for i, k in enumerate(self.round_keys[round_index]):
            state[i] ^= k

    @staticmethod
    def _shift_rows(state):
        out = state[:]
        for r in range(4):
            for c in range(4):
                out[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
        return out

    @staticmethod
    def _inv_shift_rows(state):
        out = state[:]
        for r in range(4):
            for c in range(4):
                out[r + 4 * ((c + r) % 4)] = state[r + 4 * c]
        return out

    @staticmethod
    def _mix_columns(state):
        out = state[:]
        for c in range(4):
            a0, a1, a2, a3 = state[4 * c:4 * c + 4]
            total = a0 ^ a1 ^ a2 ^ a3
            out[4 * c + 0] = a0 ^ total ^ _xtime(a0 ^ a1)
            out[4 * c + 1] = a1 ^ total ^ _xtime(a1 ^ a2)
            out[4 * c + 2] = a2 ^ total ^ _xtime(a2 ^ a3)
            out[4 * c + 3] = a3 ^ total ^ _xtime(a3 ^ a0)
        return out

    @staticmethod
    def _inv_mix_columns(state):
        out = state[:]
        for c in range(4):
            a = state[4 * c:4 * c + 4]
            out[4 * c + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
            out[4 * c + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
            out[4 * c + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
            out[4 * c + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
        return out

    def encrypt_block(self, block):
        state = list(block)
        self._add_round_key(state, 0)
        for round_index in range(1, 10):
            state = [_AES_SBOX[b] for b in state]
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            self._add_round_key(state, round_index)
        state = [_AES_SBOX[b] for b in state]
        state = self._shift_rows(state)
        self._add_round_key(state, 10)
        return bytes(state)

    def decrypt_block(self, block):
        state = list(block)
        self._add_round_key(state, 10)
        for round_index in range(9, 0, -1):
            state = self._inv_shift_rows(state)
            state = [_AES_INV_SBOX[b] for b in state]
            self._add_round_key(state, round_index)
            state = self._inv_mix_columns(state)
        state = self._inv_shift_rows(state)
        state = [_AES_INV_SBOX[b] for b in state]
        self._add_round_key(state, 0)
        return bytes(state)

    def encrypt(self, plaintext):
        data = bytes(plaintext)
        data += b"\0" * (-len(data) % self.block_size)
        previous = self.iv
        out = bytearray()
        for offset in range(0, len(data), self.block_size):
            block = bytes(a ^ b for a, b in zip(data[offset:offset + self.block_size], previous))
            previous = self.encrypt_block(block)
            out += previous
        return bytes(out)

    def decrypt(self, ciphertext):
        data = bytes(ciphertext)
        if len(data) % self.block_size:
            raise ValueError("ciphertext length is not a multiple of the AES block size")
        previous = self.iv
        out = bytearray()
        for offset in range(0, len(data), self.block_size):
            block = data[offset:offset + self.block_size]
            plain = self.decrypt_block(block)
            out += bytes(a ^ b for a, b in zip(plain, previous))
            previous = block
        return bytes(out).rstrip(b"\0")


class NewsTitleParser(HTMLParser):
    VOID_ELEMENTS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.news_depth = 0
        self.news_list_depth = 0
        self.elements = []
        self.current_title = None
        self.titles = []

    def handle_starttag(self, tag, attrs):
        classes = set(dict(attrs).get("class", "").split())
        is_news = "news" in classes
        is_news_list = "news-list" in classes
        self.news_depth += is_news
        self.news_list_depth += is_news_list

        if tag == "a" and self.news_depth and self.news_list_depth:
            self.current_title = []
        if tag not in self.VOID_ELEMENTS:
            self.elements.append((tag, is_news, is_news_list))

    def handle_data(self, data):
        if self.current_title is not None:
            self.current_title.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.current_title is not None:
            title = " ".join("".join(self.current_title).split())
            if title:
                self.titles.append(title)
            self.current_title = None

        for index in range(len(self.elements) - 1, -1, -1):
            if self.elements[index][0] == tag:
                for _, is_news, is_news_list in self.elements[index:]:
                    self.news_depth -= is_news
                    self.news_list_depth -= is_news_list
                del self.elements[index:]
                break


def extract_news_titles(html):
    parser = NewsTitleParser()
    parser.feed(html)
    parser.close()
    return parser.titles


class AsyncPDFDownloader:
    def __init__(self, max_concurrent_downloads: int = 5):
        """
        Initialize Async PDF Downloader

        Args:
            max_concurrent_downloads (int): Maximum number of simultaneous downloads
        """
        self.max_concurrent_downloads = max_concurrent_downloads
        self.semaphore = asyncio.Semaphore(max_concurrent_downloads)

    async def download_pdf(
        self,
        url: str,
        output_dir: str = 'downloads',
        filename: Optional[str] = None,
        session: Optional[aiohttp.ClientSession] = None,
    ) -> Optional[str]:
        """
        Async PDF download with progress tracking

        Args:
            url (str): URL of the PDF to download
            output_dir (str): Directory to save downloaded PDFs
            filename (str, optional): Custom filename for the PDF

        Returns:
            str: Path of the downloaded file or None if download fails
        """
        # Ensure output directory exists
        os.makedirs(output_dir, exist_ok=True)

        # Generate filename if not provided
        if filename is None:
            filename = url.split('/')[-1]
            if not filename.lower().endswith('.pdf'):
                filename += '.pdf'

        filepath = os.path.join(output_dir, filename)

        if session is None:
            async with aiohttp.ClientSession() as session:
                return await self._download_pdf(url, filepath, filename, session)
        return await self._download_pdf(url, filepath, filename, session)

    async def _download_pdf(
        self,
        url: str,
        filepath: str,
        filename: str,
        session: aiohttp.ClientSession,
    ) -> Optional[str]:
        async with self.semaphore:
            try:
                async with session.get(url) as response:
                    # Check for successful response
                    if response.status != 200:
                        print(f"Failed to download {url}: HTTP {response.status}")
                        return None

                    # Get total file size
                    total_size = int(response.headers.get('content-length', 0))

                    # Use tqdm for progress tracking
                    with tqdm_asyncio(
                        total=total_size,
                        unit='iB',
                        unit_scale=True,
                        desc=filename,
                        disable=total_size == 0
                    ) as progress_bar:
                        async with aiofiles.open(filepath, 'wb') as f:
                            async for chunk in response.content.iter_chunked(DOWNLOAD_CHUNK_SIZE):
                                await f.write(chunk)
                                progress_bar.update(len(chunk))

                return filepath

            except Exception as e:
                print(f"Error downloading {url}: {e}")
                return None

    async def download_multiple_pdfs(
        self,
        urls: List[str],
        output_dir: str = 'downloads'
    ) -> List[Optional[str]]:
        """
        Download multiple PDFs concurrently

        Args:
            urls (List[str]): List of PDF URLs to download
            output_dir (str): Directory to save downloaded PDFs

        Returns:
            List of downloaded file paths
        """
        async with aiohttp.ClientSession() as session:
            tasks = [
                self.download_pdf(url, output_dir, session=session)
                for url in urls
            ]
            return await asyncio.gather(*tasks)

async def download_all_files(pdf_urls, page_titles, news_titles, output_dir):
    # Example usage
    downloader = AsyncPDFDownloader(max_concurrent_downloads=16)

    # Download single PDF
    # single_url = "https://example.com/sample.pdf"
    # result = await downloader.download_pdf(single_url)

    # Download multiple PDFs concurrently

    # pdf_urls = [f'http://paper.people.com.cn/rmrb/images/2024-11/27/{i+1:02}/rmrb20241127{i+1:02}.pdf' for i in range(20)]

    # print('----------------\n'.join(pdf_urls))
    results = await downloader.download_multiple_pdfs(pdf_urls, os.path.join(output_dir, "downloads"))

    # Print download results
    dest = []
    for page_title, titles, url, filepath in zip(page_titles, news_titles, pdf_urls, results):
        if filepath:
            dest.append((page_title, titles, filepath))
            print(f"Successfully downloaded {url} to {filepath}")
        else:
            print(f"Failed to download {url}")
    return dest


async def getPDFURL(u, session: Optional[aiohttp.ClientSession] = None):
    if session is None:
        async with aiohttp.ClientSession() as session:
            return (await _getPDFURL(u, session))[0]
    return (await _getPDFURL(u, session))[0]


async def _getPDFURL(u, session: aiohttp.ClientSession):
    pdf_re = re.compile('<a href=\"?(.*pdf)\" download=.*>PDF下载</a>')
    async with session.get(u) as resp:
        ans = await resp.text()
        tmp = [urljoin(u,match.group(1)) for match in pdf_re.finditer(ans)]
        # print(tmp)
        return tmp[0], extract_news_titles(ans)

class DuplicateAscentWarningFilter(logging.Filter):
    def __init__(self):
        super().__init__()
        self.count = 0

    def filter(self, record):
        message = record.getMessage()
        if (
            message.startswith("Multiple definitions in dictionary")
            and "for key /Ascent" in message
        ):
            self.count += 1
            return False
        return True


async def mergeFiles(out_filename, files):
    merger = PdfWriter()
    ascent_filter = DuplicateAscentWarningFilter()
    pdf_logger = logging.getLogger("pypdf.generic._data_structures")
    pdf_logger.addFilter(ascent_filter)
    try:
        for page_title, titles, pdf in files:
            first_page = len(merger.pages)
            merger.append(pdf)
            parent = merger.add_outline_item(page_title, first_page)
            for title in titles:
                merger.add_outline_item(title, first_page, parent=parent)
        merger.write(out_filename)
    finally:
        pdf_logger.removeFilter(ascent_filter)
        merger.close()

    if ascent_filter.count:
        logging.getLogger(__name__).warning(
            "pypdf handled %d duplicate /Ascent entries in the source PDFs; "
            "the first value was retained in the merged output.",
            ascent_filter.count,
        )

async def getPDFsByDate(u, output_dir):
        print(u)
        async with aiohttp.ClientSession() as session:
            pages_re = re.compile(r".*pageLink.* href=\"?(.*html?)\"?>(.*)</a>")
            async with session.get(u) as resp:
                ans = await resp.text()
                # print(f'[{resp.status}]:{ans}')
                pages = [[urljoin(u,match.group(1)),match.group(2)] for match in pages_re.finditer(ans)]
                # tmp = [urljoin(u,match.group(1)) for match in pdf_re.finditer(ans)]

                res = await asyncio.gather(
                    *(_getPDFURL(page[0], session) for page in pages)
                )
                pdf_urls = [pdf_url for pdf_url, _ in res]
                page_titles = [" ".join(page[1].split()) for page in pages]
                news_titles = [titles for _, titles in res]
                for page, pdf_url in zip(pages, pdf_urls):
                    print(page, pdf_url)
        return await download_all_files(pdf_urls, page_titles, news_titles, output_dir)

async def listFiles(dt):
    return [f'downloads/rmrb{dt}{i+1:02}.pdf' for i in range(20)]

# http://paper.people.com.cn/rmrbhwb/pc/layout/202411/period.xml
# http://paper.people.com.cn/rmrbhwb/html/2024-11/period.xml
# http://paper.people.com.cn/rmrb/html/2024-11/period.xml

async def downloadRMRB_HWB(d, output_dir):
    # http://paper.people.com.cn/rmrbhwb/html/2024-11/22/node_865.htm
    # http://paper.people.com.cn/rmrbhwb/pc/layout/202411/26/node_01.html
    # http://paper.people.com.cn/rmrbhwb/pc/layout/202503/21/node_01.html/
    # u = f'http://paper.people.com.cn/rmrbhwb/html/{d.year:04}-{d.month:02}/{d.day:02}/node_865.htm'
    u = f'http://paper.people.com.cn/rmrbhwb/pc/layout/{d.year:04}{d.month:02}/{d.day:02}/node_01.html'
    files = await getPDFsByDate(u, output_dir)
    await mergeFiles(os.path.join(output_dir, f'人民日报-海外版-{d.year:04}{d.month:02}{d.day:02}.pdf'), files)

async def downloadRMRB(d, output_dir):
    # http://paper.people.com.cn/rmrb/html/2024-11/25/nbs.D110000renmrb_01.htm
    # http://paper.people.com.cn/rmrb/pc/layout/202412/01/node_01.html
    u = f'http://paper.people.com.cn/rmrb/html/{d.year:04}-{d.month:02}/{d.day:02}/nbs.D110000renmrb_01.htm'
    u = f'http://paper.people.com.cn/rmrb/pc/layout/{d.year:04}{d.month:02}/{d.day:02}/node_01.html'
    files = await getPDFsByDate(u, output_dir)
    # files = await listFiles(dt)
    await mergeFiles(os.path.join(output_dir, f'人民日报-{d.year:04}{d.month:02}{d.day:02}.pdf'), files)

CHINADAILY_ORIGIN = "https://www.chinadailyhk.com"
CHINADAILY_API = f"{CHINADAILY_ORIGIN}/api"
CHINADAILY_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Content-Type": "application/json",
    "Referer": f"{CHINADAILY_ORIGIN}/hk/newspaper?pub_code=chinadaily",
    "XY-Api-Version": "1.0",
    "XY-Device-Type": "pc",
    "XY-Lang": "en",
}
_chinadaily_cipher = AES128CBC(b"xingyuxingyu1888", b"xingyukeji888888")


async def _chinadailyRequest(session, endpoint, body):
    plaintext = json.dumps(body, separators=(",", ":")).encode()
    payload = base64.b64encode(_chinadaily_cipher.encrypt(plaintext))
    async with session.post(f"{CHINADAILY_API}{endpoint}", data=payload, headers=CHINADAILY_HEADERS) as resp:
        resp.raise_for_status()
        raw = await resp.read()
    if raw.lstrip().startswith(b"{"):
        data = json.loads(raw)
    else:
        data = json.loads(_chinadaily_cipher.decrypt(base64.b64decode(raw)))
    if data.get("code") != 1:
        raise RuntimeError(f"China Daily API error: {data.get('message') or data.get('code')}")
    return data["data"]


async def downloadChinaDailyHK(d, output_dir):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with aiohttp.ClientSession() as session:
        data = await _chinadailyRequest(session, "/epaper/pageList", {"code": "chinadaily", "date": date})
    pages = sorted(data["list"], key=lambda page: page["page_no"])
    if not pages:
        raise RuntimeError(f"China Daily HK 没有 {date} 的版面")
    pdf_urls = [urljoin(CHINADAILY_ORIGIN, page["pdf_url"]) for page in pages]
    page_titles = [page["page_name"] or f"Page {page['page_no']}" for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(pdf_urls, page_titles, [[] for _ in pages], output_dir)
    await mergeFiles(os.path.join(output_dir, f'ChinaDailyHK-{d.year:04}{d.month:02}{d.day:02}.pdf'), files)

def parse_date(value):
    if re.fullmatch(r"[0-9]{8}", value):
        date_format = "%Y%m%d"
    elif re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        date_format = "%Y-%m-%d"
    else:
        raise argparse.ArgumentTypeError("日期格式应为 YYYYMMDD 或 YYYY-MM-DD")
    try:
        return datetime.datetime.strptime(value, date_format).date()
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"无效日期: {value}") from error


async def main():
    parser = argparse.ArgumentParser(description="下载并合并指定日期的人民日报 PDF")
    parser.add_argument("date", nargs="?", type=parse_date, help="日期：YYYYMMDD 或 YYYY-MM-DD，默认为今天")
    d = parser.parse_args().date or datetime.date.today()
    output_dir = f"{d.year:04}{d.month:02}{d.day:02}"
    os.makedirs(output_dir, exist_ok=True)
    await downloadRMRB(d, output_dir)
    await downloadRMRB_HWB(d, output_dir)
    await downloadChinaDailyHK(d, output_dir)


# http://paper.people.com.cn/rmrbhwb/pc/layout/202412/period.xml
# http://paper.people.com.cn/rmrb/pc/layout/202412/period.xml


# https://pypdf.readthedocs.io/en/stable/user/merging-pdfs.html



if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nShutting down...")
