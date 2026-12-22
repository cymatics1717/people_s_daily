import argparse
import base64
import hashlib
import shutil
import unicodedata
import io
import json
import re
import ssl
import sys
import uuid
import zlib
import asyncio
import logging
import aiohttp
import aiofiles
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urlparse
from urllib.parse import urljoin
from urllib.parse import urlencode

import os
from typing import List, Optional
from tqdm.asyncio import tqdm_asyncio

import datetime
from pypdf import PdfReader, PdfWriter

DOWNLOAD_CHUNK_SIZE = 64 * 1024
MAX_CONCURRENT_DOWNLOADS = os.cpu_count() or 1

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


def _url_hash(url):
    """URL 的短哈希（FNV-1a），与 Rust 实现一致，便于共用 .part 与版面缓存。"""
    value = 0xCBF29CE484222325
    for byte in url.encode():
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"[:8]


def jpeg_info(data):
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0x01 or marker == 0xD8 or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if marker == 0xDA:
            break
        length = int.from_bytes(data[i + 2:i + 4], "big")
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            height = int.from_bytes(data[i + 5:i + 7], "big")
            width = int.from_bytes(data[i + 7:i + 9], "big")
            components = data[i + 9]
            return width, height, components
        i += 2 + length
    raise ValueError("not a JPEG image")


def jpeg_to_pdf(jpeg):
    width, height, components = jpeg_info(jpeg)
    colorspace = {1: "/DeviceGray", 3: "/DeviceRGB", 4: "/DeviceCMYK"}.get(components)
    if colorspace is None:
        raise ValueError(f"unsupported JPEG color components: {components}")
    content = f"q {width} 0 0 {height} 0 0 cm /Im0 Do Q".encode()
    image = (
        f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace {colorspace} /BitsPerComponent 8 /Filter /DCTDecode /Length {len(jpeg)} >>\nstream\n".encode()
        + jpeg
        + b"\nendstream"
    )
    return _singlePagePdf(width, height, content, image)


def png_to_pdf(png):
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("not a PNG image")
    pos = 8
    idat = bytearray()
    palette = None
    width = height = bit_depth = color_type = interlace = None
    while pos + 12 <= len(png):
        length = int.from_bytes(png[pos:pos + 4], "big")
        kind = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            width = int.from_bytes(data[0:4], "big")
            height = int.from_bytes(data[4:8], "big")
            bit_depth = data[8]
            color_type = data[9]
            interlace = data[12]
        elif kind == b"PLTE":
            palette = data
        elif kind == b"IDAT":
            idat += data
        elif kind == b"IEND":
            break
    if None in (width, height, bit_depth, color_type, interlace):
        raise ValueError("PNG header missing")
    if bit_depth != 8 or interlace != 0:
        raise ValueError("unsupported PNG format")
    colors = {0: 1, 2: 3, 3: 1}.get(color_type)
    if colors is None:
        raise ValueError(f"unsupported PNG color type: {color_type}")
    if color_type == 0:
        colorspace = "/DeviceGray"
    elif color_type == 2:
        colorspace = "/DeviceRGB"
    else:
        if not palette:
            raise ValueError("PNG palette missing")
        colorspace = f"/Indexed [/DeviceRGB {len(palette) // 3 - 1} <{palette.hex()}>]"

    content = f"q {width} 0 0 {height} 0 0 cm /Im0 Do Q".encode()
    image = (
        f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace {colorspace} /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors {colors} /BitsPerComponent 8 /Columns {width} >> /Length {len(idat)} >>\nstream\n".encode()
        + bytes(idat)
        + b"\nendstream"
    )
    return _singlePagePdf(width, height, content, image)


def webp_to_pdf(webp):
    try:
        from PIL import Image
    except ImportError as error:
        raise ValueError("WebP 支持需要 Pillow（pip install pillow）") from error
    with Image.open(io.BytesIO(webp)) as image:
        rgb = image.convert("RGB")
        width, height = rgb.size
        raw = rgb.tobytes()
    compressed = zlib.compress(raw)
    content = f"q {width} 0 0 {height} 0 0 cm /Im0 Do Q".encode()
    image_object = (
        f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {len(compressed)} >>\nstream\n".encode()
        + compressed
        + b"\nendstream"
    )
    return _singlePagePdf(width, height, content, image_object)


def image_to_pdf(data):
    if data.startswith(b"\xff\xd8"):
        return jpeg_to_pdf(data)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return png_to_pdf(data)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return webp_to_pdf(data)
    raise ValueError("unsupported image format")


def _singlePagePdf(width, height, content, image):
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>".encode(),
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
        image,
    ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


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


def solve_bot_challenge(text):
    """解析 EdgeOne 机器人挑战页，返回重试所需的 cookies。"""
    numbers = {}
    for name in ("WTKkN", "bOYDu", "wyeCN"):
        match = re.search(name + r":(\d+)", text)
        if not match:
            return None
        numbers[name] = int(match.group(1))
    match = re.search(r"\(t,(\d+)\)", text)
    if not match:
        return None
    return {"__tst_status": f"{sum(numbers.values())}#", "EO_Bot_Ssid": match.group(1)}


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
            async with aiohttp.ClientSession(trust_env=True) as session:
                return await self._download_pdf(url, filepath, filename, session)
        return await self._download_pdf(url, filepath, filename, session)

    async def _download_pdf(
        self,
        url: str,
        filepath: str,
        filename: str,
        session: aiohttp.ClientSession,
    ) -> Optional[str]:
        # 断点续传：下载中的内容先写到 .part 文件（名字带 URL 哈希，避免不同来源同名冲突），
        # 成功后改名为正式文件；重试或重跑时用 Range 从已有字节之后继续。
        part_path = f"{filepath}.{_url_hash(url)}.part"
        async with self.semaphore:
            attempts = 3
            cookies = None
            for attempt in range(attempts):
                try:
                    offset = os.path.getsize(part_path) if os.path.exists(part_path) else 0
                    headers = {"Range": f"bytes={offset}-"} if offset else {}
                    async with session.get(url, cookies=cookies, headers=headers) as response:
                        if response.status == 416 and offset:
                            os.replace(part_path, filepath)
                            return filepath
                        if response.status not in (200, 206):
                            if response.status >= 500 or response.status == 429:
                                raise IOError(f"HTTP {response.status}")
                            print(f"Failed to download {url}: HTTP {response.status}")
                            return None
                        if response.status == 200:
                            offset = 0

                        total_size = int(response.headers.get('content-length', 0)) + offset
                        written = offset

                        first_chunk = await response.content.read(DOWNLOAD_CHUNK_SIZE)
                        if first_chunk.startswith(b"<script") and b"EO_Bot_Ssid" in first_chunk:
                            challenge = first_chunk + await response.content.read()
                            cookies = solve_bot_challenge(challenge.decode("utf-8", "replace"))
                            if cookies is None:
                                raise IOError("unsolvable bot challenge")
                            continue

                        # Use tqdm for progress tracking
                        with tqdm_asyncio(
                            total=total_size,
                            initial=offset,
                            unit='iB',
                            unit_scale=True,
                            desc=filename,
                            disable=total_size == 0,
                            leave=False,
                            dynamic_ncols=True,
                        ) as progress_bar:
                            async with aiofiles.open(part_path, 'ab' if offset else 'wb') as f:
                                await f.write(first_chunk)
                                written += len(first_chunk)
                                progress_bar.update(len(first_chunk))
                                async for chunk in response.content.iter_chunked(DOWNLOAD_CHUNK_SIZE):
                                    await f.write(chunk)
                                    written += len(chunk)
                                    progress_bar.update(len(chunk))

                    if total_size and written != total_size:
                        raise IOError(f"incomplete download: {written}/{total_size} bytes")
                    os.replace(part_path, filepath)
                    return filepath

                except Exception as e:
                    if attempt + 1 < attempts:
                        await asyncio.sleep(1 + attempt)
                        continue
                    print(f"Error downloading {url}: {e}")
                    return None
            return None

    async def download_multiple_pdfs(
        self,
        urls: List[str],
        output_dir: str = 'downloads',
        filenames: Optional[List[str]] = None,
        insecure: bool = False,
        headers: Optional[dict] = None,
    ) -> List[Optional[str]]:
        """
        Download multiple PDFs concurrently

        Args:
            urls (List[str]): List of PDF URLs to download
            output_dir (str): Directory to save downloaded PDFs

        Returns:
            List of downloaded file paths
        """
        connector = aiohttp.TCPConnector(ssl=False) if insecure else None
        session_headers = {"User-Agent": BROWSER_USER_AGENT}
        session_headers.update(headers or {})
        async with aiohttp.ClientSession(
            headers=session_headers, trust_env=True, connector=connector
        ) as session:
            tasks = [
                self.download_pdf(
                    url,
                    output_dir,
                    filename=filenames[index] if filenames else None,
                    session=session,
                )
                for index, url in enumerate(urls)
            ]
            return await asyncio.gather(*tasks)

async def download_all_files(pdf_urls, page_titles, news_titles, output_dir, insecure=False, headers=None):
    # Example usage
    downloader = AsyncPDFDownloader(max_concurrent_downloads=MAX_CONCURRENT_DOWNLOADS)

    # Download single PDF
    # single_url = "https://example.com/sample.pdf"
    # result = await downloader.download_pdf(single_url)

    # Download multiple PDFs concurrently

    # pdf_urls = [f'http://paper.people.com.cn/rmrb/images/2024-11/27/{i+1:02}/rmrb20241127{i+1:02}.pdf' for i in range(20)]

    # print('----------------\n'.join(pdf_urls))
    # 同名 PDF（例如都叫 pdf_view.php）会互相覆盖，重复时用 URL 哈希区分。
    normalized = []
    for url in pdf_urls:
        base = url.split('?')[0].split('/')[-1] or "page"
        if not base.lower().endswith('.pdf'):
            base += '.pdf'
        normalized.append(base)
    counts = {}
    for base in normalized:
        counts[base] = counts.get(base, 0) + 1
    filenames = [
        f"{base[:-4]}.{_url_hash(url)}.pdf" if counts[base] > 1 else base
        for url, base in zip(pdf_urls, normalized)
    ]
    results = await downloader.download_multiple_pdfs(
        pdf_urls, os.path.join(output_dir, "downloads"), filenames, insecure, headers
    )

    # Print download results
    dest = []
    for page_title, titles, url, filepath in zip(page_titles, news_titles, pdf_urls, results):
        if filepath:
            dest.append((page_title, titles, filepath))
            print(f"Successfully downloaded {url} to {filepath}")
        else:
            print(f"Failed to download {url}")
    return dest


async def mergeFiles(out_filename, files):
    merger = PdfWriter()
    ascent_filter = DuplicateAscentWarningFilter()
    pdf_logger = logging.getLogger("pypdf.generic._data_structures")
    pdf_logger.addFilter(ascent_filter)
    startxref_filter = StartxrefWarningFilter()
    reader_logger = logging.getLogger("pypdf._reader")
    reader_logger.addFilter(startxref_filter)
    # 版名中带 \x1f 时，前一段是板块（一级书签），后一段是版面（二级书签）。
    group_items = {}
    try:
        for page_title, titles, pdf in files:
            first_page = len(merger.pages)
            merger.append(pdf)
            group = None
            if isinstance(page_title, str) and "\x1f" in page_title:
                group, page_title = page_title.split("\x1f", 1)
            parent = None
            if group:
                if group not in group_items:
                    group_items[group] = merger.add_outline_item(
                        title=group, page_number=first_page
                    )
                parent = group_items[group]
            page_item = merger.add_outline_item(
                title=page_title, page_number=first_page, parent=parent
            )
            for title in titles:
                merger.add_outline_item(title=title, page_number=first_page, parent=page_item)
        merger.write(out_filename)
    finally:
        pdf_logger.removeFilter(ascent_filter)
        reader_logger.removeFilter(startxref_filter)
        merger.close()

    if ascent_filter.count:
        logging.getLogger(__name__).warning(
            "pypdf handled %d duplicate /Ascent entries in the source PDFs; "
            "the first value was retained in the merged output.",
            ascent_filter.count,
        )

async def _getPDFURL(u, session: aiohttp.ClientSession):
    pdf_re = re.compile('<a href=\"?(.*pdf)\" download=.*>PDF下载</a>')
    async with session.get(u) as resp:
        ans = await resp.text()
        tmp = [urljoin(u,match.group(1)) for match in pdf_re.finditer(ans)]
        # print(tmp)
        titles = extract_news_titles(ans)
        if not titles:
            titles = [title for title in _content_titles(ans) if title != "无标题"]
        return tmp[0], titles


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


class StartxrefWarningFilter(logging.Filter):
    """部分来源的 startxref 与偏移在同一行，pypdf 会逐页告警，合并时静默。"""

    def filter(self, record):
        return not record.getMessage().startswith("startxref on same line as offset")


async def getPDFsByDate(u, output_dir):
        print(u)
        async with aiohttp.ClientSession(trust_env=True) as session:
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

async def downloadZgcsb(d):
    # 中国城市报（人民日报社主管）
    await downloadNodeEdition(
        d, "中国城市报", "zgcsb",
        lambda day: f"http://paper.people.com.cn/zgcsb/pc/layout/{day.year:04}{day.month:02}/{day.day:02}/node_01.html",
        r'href="([^"]+\.pdf)"',
    )


async def downloadFcyym(d):
    # 人民日报漫画增刊《讽刺与幽默》
    await downloadNodeEdition(
        d, "讽刺与幽默", "fcyym",
        lambda day: f"http://paper.people.com.cn/fcyym/pc/layout/{day.year:04}{day.month:02}/{day.day:02}/node_01.html",
        r'href="([^"]+\.pdf)"',
    )

async def zgtdjzbPages(session, d):
    url = f'http://paper.crcc.cn/html/{d.year:04}-{d.month:02}/{d.day:02}/nbs.D110000zgtdjzb_1.htm'
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pdfs = []
    for match in re.finditer(r'href="?([^"\s>]+_pdf\.pdf)"?', html):
        absolute = urljoin(url, match.group(1))
        if absolute not in pdfs:
            pdfs.append(absolute)
    return [(f"第{index:02d}版", [], pdf) for index, pdf in enumerate(pdfs, 1)] or None


async def downloadZgtdjzb(d):
    await downloadPdfEdition(d, "中国铁道建筑报", zgtdjzbPages)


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


CHINADAILY_PUBLICATIONS = [
    ("chinadailyhk", "chinadaily", "中国日报香港版", "ChinaDailyHK"),
    ("cdglobal", "global-edition-weekly", "中国日报全球版周刊", "ChinaDailyGlobalWeekly"),
]


async def chinaDailyPages(session, d, pub_code):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    data = await _chinadailyRequest(session, "/epaper/pageList", {"code": pub_code, "date": date})
    return sorted(data["list"], key=lambda page: page["page_no"]) or None


async def downloadChinaDaily(d, pub_code, paper_name, output_prefix):
    async with aiohttp.ClientSession(trust_env=True) as session:
        day, pages = await _recentPages(
            paper_name, lambda day: chinaDailyPages(session, day, pub_code), d
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    pdf_urls = [urljoin(CHINADAILY_ORIGIN, page["pdf_url"]) for page in pages]
    page_titles = [page["page_name"] or f"Page {page['page_no']}" for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(pdf_urls, page_titles, [[] for _ in pages], day_dir)
    await mergeFiles(os.path.join(day_dir, _editionPdf(output_prefix, day)), files)


BROWSER_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


async def downloadImagePages(pages, output_dir, prefix, headers=None, ssl_context=None, delay=0, timeout=None):
    """pages: [(一级书签, 二级书签列表, 整版图片 URL)]，下载整版图片并转换为单页 PDF。

    已转换的版面按 URL 哈希命名并复用，中断后重跑只下载缺失版面。
    delay > 0 时逐版下载，每版之间等待若干秒（用于有频率限制的站点）。
    """
    downloader = AsyncPDFDownloader(max_concurrent_downloads=MAX_CONCURRENT_DOWNLOADS)
    downloads_dir = os.path.join(output_dir, "downloads")
    os.makedirs(downloads_dir, exist_ok=True)
    session_headers = {"User-Agent": BROWSER_USER_AGENT}
    session_headers.update(headers or {})

    async def fetch_page(section_title, index, image_url, session):
        # 续传文件按版序号命名（.part 内含 URL 哈希），转换结果按 URL 哈希缓存复用。
        pdf_path = os.path.join(downloads_dir, f"{prefix}_{_url_hash(image_url)}.pdf")
        if os.path.exists(pdf_path):
            return pdf_path
        image_path = await downloader.download_pdf(
            image_url, downloads_dir, filename=f"{prefix}_{index:02d}.img", session=session
        )
        if not image_path:
            return None
        with open(image_path, "rb") as image_file:
            image = image_file.read()
        try:
            pdf = image if image.startswith(b"%PDF") else image_to_pdf(image)
        except ValueError as error:
            print(f"Failed to convert {section_title}: {error}")
            os.remove(image_path)
            return None
        with open(pdf_path, "wb") as pdf_file:
            pdf_file.write(pdf)
        os.remove(image_path)
        return pdf_path

    connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
    async with aiohttp.ClientSession(
        headers=session_headers, trust_env=True, connector=connector, timeout=timeout
    ) as session:
        requests = [
            fetch_page(section_title, index, image_url, session)
            for index, (section_title, _, image_url) in enumerate(pages, 1)
        ]
        if delay:
            pdf_paths = []
            for request in requests:
                pdf_paths.append(await request)
                await asyncio.sleep(delay)
        else:
            pdf_paths = await asyncio.gather(*requests)

    files = []
    for (section_title, news_titles, _), pdf_path in zip(pages, pdf_paths):
        if pdf_path is None:
            print(f"Failed to download {section_title}")
            continue
        files.append((section_title, news_titles, pdf_path))
    if len(files) < len(pages):
        print(f"警告: {prefix}: 仅成功下载 {len(files)}/{len(pages)} 版")
    if not files:
        raise RuntimeError(f"{prefix}: 没有成功下载任何版面")
    return files


async def _recentPages(name, fetch, d, days=14):
    """返回最近一个有版面的日期和版面列表；美国报纸在北京时间当天可能尚未出报。"""
    for back in range(days + 1):
        day = d - datetime.timedelta(days=back)
        pages = await fetch(day)
        if pages is not None:
            if day != d:
                print(f"{name} {d} 尚未出报，使用 {day} 的版面")
            return day, pages
    raise RuntimeError(f"{name}: 最近 {days + 1} 天都没有版面")


def _editionPdf(prefix, day):
    return f"{prefix}-{day.year:04}{day.month:02}{day.day:02}.pdf"


def _dateDir(day):
    return f"{day.year:04}{day.month:02}{day.day:02}"


async def jiefangPages(session, d, code="jfrb"):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    url = f"https://www.jfdaily.com/staticsg/data/journal/{code}/{date}/navi.json"
    async with session.get(url) as resp:
        if resp.status == 404 or "json" not in (resp.headers.get("Content-Type") or "").lower():
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in data.get("pages") or []:
        section_title = " ".join(
            part for part in (str(page.get("pnumber") or ""), (page.get("pname") or "").strip()) if part
        )
        news_titles = [
            " ".join((article.get("title") or "").split())
            for article in page.get("articleList") or []
        ]
        # issue2（每版 PDF）目前对匿名访问返回 403，改用可访问的整版图 imgurl。
        resource = page.get("imgurl")
        if not resource:
            continue
        pages.append((section_title, [title for title in news_titles if title], urljoin(url, resource)))
    return pages or None


async def downloadJfdailyPaper(d, paper_name, code, prefix):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(paper_name, lambda day: jiefangPages(session, day, code), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, prefix)
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)


async def downloadJiefangDaily(d):
    await downloadJfdailyPaper(d, "解放日报", "jfrb", "jfrb")


async def downloadWenhui(d):
    await downloadJfdailyPaper(d, "文汇报", "whb", "whb")


async def downloadWhxdx(d):
    await downloadJfdailyPaper(d, "文汇新读写", "whxdx", "whxdx")


CNWOMEN_BASE = "https://paper.cnwomen.com.cn/zgfnb"


async def cnwomenPages(session, d):
    """中国妇女报：首版页免费，其余版面页需订阅登录，但整版图文件本身公开可访问。

    首版页的整版图地址形如 resfile/{date}/1/ZGFNB_{date}_{N}B_{N}B{C}_s.jpg，
    页面导航列出全部版面号；据此推导其余版面的整版图地址（优先无后缀原图，退回 _s 版）。
    """
    index_url = f"{CNWOMEN_BASE}/html/{d.year:04}-{d.month:02}/{d.day:02}/node_1.htm?v=1"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    image_match = re.search(r'id="APP-Brief"[^>]+src="([^"]+)"', html)
    if not image_match:
        return None
    first_image = urljoin(index_url, image_match.group(1))
    page_numbers = [int(number) for number in re.findall(r'href="node_(\d+)\.htm', html)]
    page_count = max(page_numbers, default=1)

    async def exists(url):
        async with session.head(url) as resp:
            return resp.status == 200

    dir_match = re.match(r"(.*/resfile/\d{4}-\d{2}-\d{2}/)1/([^/]+)$", first_image)
    if not dir_match:
        return [(_clean_title(html, 0), _content_titles(html), first_image)]
    base_dir, first_name = dir_match.groups()
    stem = first_name[: -len("_s.jpg")] if first_name.endswith("_s.jpg") else first_name.rsplit(".", 1)[0]
    title_match = re.search(r"<title>(.*?)</title>", html, re.S)
    title = " ".join(title_match.group(1).split()) if title_match else ""
    section = re.sub(r"^.*?\d{4}-\d{2}-\d{2}\s*", "", title).strip()
    pages = []
    for number in range(1, page_count + 1):
        page_stem = stem if number == 1 else re.sub(
            r"(?<=_)(\d+)B_\1B", f"{number}B_{number}B", stem, count=1
        )
        for variant in ("", "_s"):
            image_url = f"{base_dir}{number}/{page_stem}{variant}.jpg"
            if await exists(image_url):
                break
        else:
            continue
        if number == 1:
            pages.append((f"01 {section}".strip() if section else "01 头版", _content_titles(html), image_url))
        else:
            pages.append((f"第{number:02d}版", [], image_url))
    return pages or None


async def downloadZgfnb(d):
    await downloadImageEdition(d, "中国妇女报", "zgfnb", lambda session, day: cnwomenPages(session, day))


CQRB_BASE = "https://m.cqrb.cn/paper/cqrb"


def cqrbCatalogTitles(html):
    """重庆日报版面页的目录按“N版”分组列出当日全部文章，拆成 {版号: [标题]}。"""
    catalog = re.search(r'<div id="catalog".*?</div>', html, re.S)
    if not catalog:
        return {}
    titles = {}
    current = None
    for item in re.finditer(r"<li[^>]*>(.*?)</li>", catalog.group(0), re.S):
        block = item.group(1)
        version = re.search(r"<span[^>]*>\s*(\d+)\s*</span>\s*版", block)
        if version:
            current = int(version.group(1))
            continue
        if current is None:
            continue
        title = " ".join(unescape(re.sub(r"<[^>]+>", "", block)).split())
        if title and title not in titles.setdefault(current, []):
            titles[current].append(title)
    return titles


async def cqrbPages(session, d):
    """重庆日报：PC 版只有 417×600 缩略图，移动版整版图为 918×1320；
    版面页的目录包含全天文章，按版号拆分后作为各版书签。"""
    stamp = f"{d.year:04}{d.month:02}"
    base = f"{CQRB_BASE}/{stamp}/{d.day:02}"

    async def fetch(url):
        # CDN 边缘节点偶尔对有效地址返回 404，重试并带上缓存穿透参数。
        for attempt in range(3):
            async with session.get(url if attempt == 0 else f"{url}&retry={attempt}") as resp:
                if resp.status == 404:
                    if attempt < 2:
                        await asyncio.sleep(1 + attempt)
                        continue
                    return None
                resp.raise_for_status()
                return await resp.text()

    first_html = await fetch(f"{base}/node_001.html?v=1")
    if first_html is None:
        return None
    page_numbers = sorted({int(number) for number in re.findall(r'href="node_(\d+)\.html', first_html)} | {1})
    catalog = cqrbCatalogTitles(first_html)
    pages = []
    for number in page_numbers:
        if number == 1:
            html = first_html
        else:
            html = await fetch(f"{base}/node_{number:03d}.html?v=1")
            if html is None:
                continue
        image_match = re.search(r'src="(\.\./\.\./pic/[^"]+\.jpg[^"]*)"', html)
        if not image_match:
            continue
        image_url = urljoin(f"{base}/node_{number:03d}.html?v=1", image_match.group(1))
        for suffix in (".1", ".2"):
            if image_url.endswith(suffix):
                image_url = image_url[: -len(suffix)]
        title_match = re.search(r"<title>[^<]*(?:-|：)([^<-]*)</title>", html)
        section = title_match.group(1).strip() if title_match else ""
        label = f"{number:02d} {section}".strip() if section else f"第{number:02d}版"
        pages.append((label, catalog.get(number, []), image_url))
    return pages or None


async def downloadCqrb(d):
    await downloadImageEdition(d, "重庆日报", "cqrb", lambda session, day: cqrbPages(session, day))


NYRB_BASE = "https://szb.farmer.com.cn"


async def nyrbPages(session, d):
    """农民日报：data.json 给出每版 PDF、版名与版面页地址；
    二级标题取版面页 class="news-list" 容器的标题列表（缺失时退回 data.json 的文章列表）。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    random = int(datetime.datetime.now().timestamp() * 1000)
    data_url = f"{NYRB_BASE}/nmrb/html/{d.year:04}/{stamp}/data.json?random={random}"
    headers = {"X-Requested-With": "XMLHttpRequest", "Accept": "application/json, text/javascript, */*; q=0.01"}
    async with session.get(data_url, headers=headers) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for index, page in enumerate(data or [], 1):
        pdf = page.get("pdfHref")
        if not pdf:
            continue
        number = int(page.get("pageNo") or index)
        titles = []
        href = page.get("pageHref")
        if href:
            page_url = f"{NYRB_BASE}/nmrb/html/{d.year:04}/{stamp}/{stamp}_{number}/{href}"
            async with session.get(page_url) as resp:
                if resp.status == 200:
                    html = await resp.text()
                    news_list = re.search(r'<div class="news-list">(.*?)</ul>', html, re.S)
                    if news_list:
                        titles = [
                            " ".join(unescape(re.sub(r"<[^>]+>", "", title)).split())
                            for title in re.findall(r"<h4>(.*?)</h4>", news_list.group(1), re.S)
                        ]
        if not titles:
            titles = [" ".join((article.get("mainTitle") or "").split()) for article in page.get("onePageArticleList") or []]
        label = f"{number:02d} {page.get('pageName') or ''}".strip()
        pages.append((label, [title for title in titles if title], urljoin(f"{NYRB_BASE}/", pdf)))
    return pages or None


async def downloadNyrb(d):
    await downloadPdfEdition(d, "农民日报", lambda session, day: nyrbPages(session, day))


AQSC_API = "https://yjpc.aqsc.cn/mi4-web/newspaper/get_newspaper_json"


async def mi4Pages(session, api, wb_id, newspaper_id, d):
    """mi4-web 数字报接口：给出各版 PDF、版名与文章标题。"""
    params = {
        "wbId": wb_id,
        "newspaperId": newspaper_id,
        "mdndDate": f"{d.year:04}-{d.month:02}-{d.day:02}",
        "openid": "",
    }
    async with session.get(api, params=params) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    if str(data.get("code")) != "0" or not data.get("newspaperJson"):
        return None
    issue = json.loads(data["newspaperJson"])
    pages = []
    for page in issue.get("paperInfo") or []:
        pdf = page.get("paperPDF")
        if not pdf:
            continue
        number = (page.get("paperNumber") or "").strip()
        section = (page.get("paperBk") or "").strip()
        label = " ".join(part for part in (number, section) if part) or "版面"
        news_titles = []
        for item in page.get("xyList") or []:
            title = " ".join((item.get("title") or "").split())
            if title and title not in news_titles:
                news_titles.append(title)
        pages.append((label, news_titles, pdf))
    return pages or None


async def aqscPages(session, d):
    """中国应急管理报：get_newspaper_json 接口给出各版 PDF、版名与文章标题。"""
    return await mi4Pages(session, AQSC_API, 119, 3, d)


async def downloadAqsc(d):
    await downloadPdfEdition(d, "中国应急管理报", lambda session, day: aqscPages(session, day))


BD_API = "https://www.bdxwnet.cn/mi4-web/newspaper/get_newspaper_json"


async def bdPages(session, d, newspaper_id):
    """保定日报/保定晚报：保定新闻网 mi4-web 接口。"""
    return await mi4Pages(session, BD_API, 111, newspaper_id, d)


async def downloadBaoding(d, paper_name, newspaper_id):
    await downloadPdfEdition(
        d, paper_name, lambda session, day: bdPages(session, day, newspaper_id)
    )


JKB_API = "https://faxing.jkb.com.cn:8000/api"
JKB_BASE = "https://faxing.jkb.com.cn:8000"


async def jkbPages(session, d, paper_type="jkb"):
    """健康报系：history 接口按期次给出 id，pages 接口给出各版标题与整版图。"""
    async with session.get(f"{JKB_API}/paper/history", params={"type": paper_type, "per_year": 5}) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    target = f"{d.year}年{d.month}月{d.day}日"
    paper_id = None
    for year in (data.get("data") or {}).get("years") or []:
        for entry in year.get("list") or []:
            if (entry.get("pub_date") or "").strip() == target:
                paper_id = entry.get("id")
                break
        if paper_id is not None:
            break
    if paper_id is None:
        return None
    async with session.get(f"{JKB_API}/paper/pages", params={"paper_id": paper_id}) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in data.get("data") or []:
        image = page.get("cover_img_full") or page.get("cover_img")
        if not image:
            continue
        number = (page.get("page_number") or "").strip()
        if number.isdigit():
            number = f"{int(number):02d}"
        name = (page.get("page_name") or "").strip()
        label = " ".join(part for part in (number, name) if part) or "版面"
        pages.append((label, [], urljoin(f"{JKB_BASE}/", image)))
    return pages or None


async def downloadJkb(d):
    await downloadImageEdition(d, "健康报", "jkb", lambda session, day: jkbPages(session, day))


async def downloadJkbPaper(d, paper_name, prefix, paper_type, days=45):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: jkbPages(session, day, paper_type), days=days
    )


CBT_BASE = "http://epaper.cbt.com.cn/epaper/uniflows/html"


async def cbtPages(session, d):
    """中华工商时报：每版 default.htm 内嵌整版大图 images/back.jpg（1414×2000），
    版名写在“NN版：名称”，文章标题取自版面热点图的 mapAreaAction。"""
    base = f"{CBT_BASE}/{d.year:04}/{d.month:02}/{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"{base}/{number:02d}/default.htm"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = (await resp.read()).decode("gb18030", errors="replace")
        titles = []
        for match in re.finditer(r"mapAreaAction\([^)]*?'([^']*)'", html):
            title = " ".join(unescape(match.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        name_match = re.search(r"(\d+)版：([^<]+)", html)
        if name_match:
            label = f"{int(name_match.group(1)):02d} {name_match.group(2).strip()}"
        else:
            label = f"第{number:02d}版"
        pages.append((label, titles, urljoin(url, "images/back.jpg")))
    return pages or None


async def downloadCbt(d):
    await downloadImageEdition(d, "中华工商时报", "zhgssb", lambda session, day: cbtPages(session, day))


STUDYTIMES_BASE = "https://paper.studytimes.cn/cntheory"


async def studytimesPages(session, d):
    """学习时报：版面目录列出各版名称与整版 PDF，各版页面列出本版文章。"""
    base = f"{STUDYTIMES_BASE}/{d.year:04}-{d.month:02}/{d.day:02}"
    index_url = f"{base}/node_1.html"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first_html = await resp.text()
    catalog = []
    for item in re.finditer(r'<li class="layout-catalogue-item">(.*?)</li>', first_html, re.S):
        block = item.group(1)
        name_match = re.search(r'href="\./node_(\d+)\.html">\s*\d+版：([^<]+)', block)
        pdf_match = re.search(r'href="(https://paper\.studytimes\.cn/files/Resource/[^"]+\.pdf)"', block)
        if name_match and pdf_match:
            catalog.append((int(name_match.group(1)), name_match.group(2).strip(), pdf_match.group(1)))
    pages = []
    for number, name, pdf in catalog:
        if number == 1:
            html = first_html
        else:
            async with session.get(f"{base}/node_{number}.html") as resp:
                if resp.status == 404:
                    continue
                resp.raise_for_status()
                html = await resp.text()
        pages.append((f"{number:02d} {name}", _content_titles(html), pdf))
    return pages or None


async def downloadStudytimes(d):
    await downloadPdfEdition(d, "学习时报", lambda session, day: studytimesPages(session, day))


MZYFZ_BASE = "http://e.mzyfz.com"


async def mzyfzPages(session, d):
    """民主与法制时报：往期回顾页按日期给出期次索引，各版页面含整版图与文章标题。"""
    target = f"{d.year:04}-{d.month:02}-{d.day:02}"

    async def fetch(url):
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            return (await resp.read()).decode("gbk", errors="replace")

    review = await fetch(f"{MZYFZ_BASE}/paper/review.html")
    if review is None:
        return None
    issue_match = re.search(r'<a href="index_(\d+)\.html">\s*' + re.escape(target) + r"<br>", review)
    if not issue_match:
        return None
    issue = issue_match.group(1)
    first_url = f"{MZYFZ_BASE}/paper/index_{issue}.html"
    first_html = await fetch(first_url)
    if first_html is None:
        return None
    nav = []
    for match in re.finditer(r"<li[^>]*><a href='(/paper/\d+/index_\d+_\d+\.html)'>([^<]+)</a>", first_html):
        nav.append((match.group(1), match.group(2).strip()))
    first_path = f"/paper/index_{issue}.html"
    if nav:
        nav[0] = (first_path, nav[0][1])
    else:
        nav = [(first_path, "01 头版")]
    pages = []
    for path, label in nav:
        html = first_html if path == nav[0][0] else await fetch(MZYFZ_BASE + path)
        if html is None:
            continue
        image_match = re.search(r'<img src="(/uploads/image/[^"]+\.jpg)"', html)
        if not image_match:
            continue
        titles = []
        for match in re.finditer(r'tooltip="([^"]*)"', html):
            title = " ".join(unescape(match.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, MZYFZ_BASE + image_match.group(1)))
    return pages or None


async def downloadMzyfz(d):
    await downloadImageEdition(d, "民主与法制时报", "mzyfz", lambda session, day: mzyfzPages(session, day))


CLSSN_BASE = "https://paper.clssn.com"


async def clssnPages(session, d):
    """中国劳动保障报：ajax 接口按日期给出当期地址，版面页列出各版 PDF 与版名。"""
    day = datetime.datetime(
        d.year, d.month, d.day, tzinfo=datetime.timezone(datetime.timedelta(hours=8))
    )
    async with session.post(
        f"{CLSSN_BASE}/ldb/release/ajaxurl/", data={"datestr": int(day.timestamp()), "site_id": 1}
    ) as resp:
        if resp.status != 200:
            return None
        issue_url = (await resp.text()).strip()
    if not issue_url:
        return None
    async with session.get(issue_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    for block in re.findall(r"<li>(.*?)</li>", html, re.S):
        name_match = re.search(r'class="banmian">(.*?)</a>', block, re.S)
        pdf_match = re.search(r'href="([^"]+\.pdf)"', block)
        if not name_match or not pdf_match:
            continue
        name = " ".join(unescape(name_match.group(1)).split())
        pages.append((name, [], urljoin(CLSSN_BASE, pdf_match.group(1))))
    return pages or None


async def downloadClssn(d):
    await downloadPdfEdition(d, "中国劳动保障报", lambda session, day: clssnPages(session, day))


COSCO_API = "https://newspaper.coscoshipping.com/api-gateway/jpaas-publish-server/front/page/build/unit"
COSCO_QUERY = {
    "parseType": "bulidstatic",
    "webId": "140",
    "tplSetId": "2dDr1oEGZ4ratWiMZmIYk",
    "pageType": "channel",
    "tagId": "栏目list",
    "editType": "null",
    "pageId": "pMjSRJ0tNimBinX3PDMe4",
}


async def coscoPages(session, d):
    """中国远洋海运报：首页栏目接口返回近期各版列表，整版图 1028×1578。"""
    # 该站 WAF 会对“Chrome UA + 非 Chrome TLS 指纹”的组合下发挑战页，简短的 UA 反而放行。
    headers = {"User-Agent": "Mozilla/5.0"}
    async with session.get(COSCO_API, params=COSCO_QUERY, headers=headers) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        if "json" not in (resp.headers.get("Content-Type") or "").lower():
            # WAF 挑战页（间歇出现），当作当日无版面。
            return None
        data = await resp.json(content_type=None)
    html = (data.get("data") or {}).get("html") or ""
    target = f"{d.year:04}.{d.month:02}.{d.day:02}"
    pages = []
    for block in re.findall(r"<li>(.*?)</li>", html, re.S):
        if target not in block:
            continue
        image = re.search(r'<img src="([^"]+)"', block)
        if not image:
            continue
        label = re.search(r"第(\d+)版[：:]\s*([^<]*)", block)
        number = label.group(1) if label else ""
        name = label.group(2).strip() if label else ""
        if number.isdigit():
            number = f"{int(number):02d}"
        title = " ".join(part for part in (number, name) if part) or "版面"
        pages.append((int(number) if number.isdigit() else len(pages) + 1, title, image.group(1)))
    pages.sort()
    return [
        (title, [], urljoin("https://newspaper.coscoshipping.com/", image))
        for _, title, image in pages
    ] or None


async def downloadCosco(d):
    await downloadImageEdition(d, "中国远洋海运报", "zyhyb", lambda session, day: coscoPages(session, day))


MZB_BASE = "https://www.mzb.com.cn"
MZB_MENU_API = f"{MZB_BASE}/reader/layout/findBmMenuPub.do"
MZB_DETAIL_API = f"{MZB_BASE}/reader/layout/getBmDetailPub.do"


def mzbTitle(raw):
    title = unescape(unescape(raw or ""))
    return " ".join(re.sub(r"<[^>]+>", " ", title).split())


HSCB_BASE = "https://szb.hscbw.com:8081"


async def hscbPages(session, d):
    """华声晨报：index.htm 的版面导航列出各版名称与整版 PDF。"""
    base = f"{HSCB_BASE}/hscb/{d.year:04}{d.month:02}{d.day:02}/html"
    async with session.get(f"{base}/index.htm") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    for match in re.finditer(
        r'<a class="bmml-tit" href="[^"]*">([^<]+)</a>\s*<a class="pdf" href="([^"]+\.pdf)"', html
    ):
        name = " ".join(unescape(match.group(1)).split())
        number = re.search(r"第(\d+)版", name)
        label = f"{int(number.group(1)):02d} {name.split('：', 1)[-1]}" if number else name
        pages.append((label, [], urljoin(f"{base}/", match.group(2))))
    return pages or None


async def downloadHscb(d):
    await downloadPdfEdition(d, "华声晨报", lambda session, day: hscbPages(session, day))


NANDU_BASE = "http://epaper.oeeee.com/epaper"


async def nanduPages(session, d):
    """南方都市报：索引页 meta refresh 到当日首版，版面页底部的板块导航列出全天所有版面。

    导航分四级板块（要闻/广州/深圳/惠州），每个板块下再分若干版面，每版一张整版图。
    """
    url = f"{NANDU_BASE}/A/html/{d.year:04}-{d.month:02}/{d.day:02}/index.htm"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    for _ in range(4):
        refresh = re.search(
            r'http-equiv=["\']?refresh["\']?[^>]*content=["\'][^"\']*url=([^"\';]+)', html, re.I
        )
        if not refresh:
            break
        url = urljoin(url, refresh.group(1))
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            html = await resp.text()

    entries = []
    for group, block in re.findall(
        r'<a href="javascript:;" class="a">([^<]+)</a>\s*<div class="shortlist hide">\s*<ul>(.*?)</ul>',
        html,
        re.S,
    ):
        for href, code, title in re.findall(r'href="([^"]+)"[^>]*>\(([^)]+)\)\s*([^<]*)<', block):
            entries.append((group.strip(), code.strip(), " ".join(title.split()), urljoin(url, href)))
    if not entries:
        return None

    async def fetchPage(entry):
        group, code, title, node_url = entry
        async with session.get(node_url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            page_html = await resp.text()
        image = re.search(r'<img src="([^"]+)" usemap="#newbook"', page_html)
        if not image:
            return None
        image_url = urljoin(node_url, image.group(1))
        # 个别版面页引用的是低清 Page@W_H.jpg，同名高清文件实际为 {版号}-B@W_H.jpg。
        directory, _, filename = image_url.rpartition("/")
        marker = filename.find("@")
        if marker > 0 and not filename.startswith(f"{code}-"):
            candidate = f"{directory}/{code}-B@{filename[marker + 1:]}"
            try:
                async with session.head(candidate) as resp:
                    if resp.status == 200:
                        image_url = candidate
            except aiohttp.ClientError:
                pass
        titles = []
        for match in re.finditer(r"<h2><a[^>]*>(.*?)</a></h2>", page_html, re.S):
            text = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if text and text not in titles:
                titles.append(text)
        return (f"{group} {code} {title}".strip(), titles, image_url)

    pages = await asyncio.gather(*(fetchPage(entry) for entry in entries))
    return [page for page in pages if page] or None


async def downloadNandu(d):
    await downloadImageEdition(d, "南方都市报", "nd", nanduPages)


HHHTRB_BASE = "https://hhhtrb.0471tv.org.cn"


async def hhhtrbRequest(session, url):
    """呼和浩特日报站点 TLS 握手偶发中断，失败时退避重试。"""
    for attempt in range(5):
        try:
            async with session.get(url) as resp:
                if resp.status == 404:
                    return None
                resp.raise_for_status()
                return await resp.text()
        except (aiohttp.ClientError, asyncio.TimeoutError):
            if attempt == 4:
                raise
            await asyncio.sleep(attempt + 1)


def flipbookPaperBoxes(html):
    """从翻页器 HTML 中按顺序取出每版的整版图与文章标题。"""
    boxes = []
    for block in html.split('<div class="paper-box">')[1:]:
        image = re.search(r'<img class="paper-img-layout[^"]*"[^>]*data-src="([^"]+)"', block)
        if not image:
            image = re.search(r'<img class="paper-img-origin[^"]*"[^>]*src="([^"]+)"', block)
        if not image:
            continue
        titles = []
        for match in re.finditer(r'topic="([^"]*)"', block):
            title = " ".join(unescape(match.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        boxes.append((image.group(1), titles))
    return boxes


def hhhtrbPageTitle(html):
    match = re.search(r"<title>([^<]*)</title>", html)
    return " ".join(unescape(match.group(1)).split()) if match else ""


def _hhhtrbPdf(html):
    match = re.search(r'href="([^"]+\.pdf)"', html)
    return match.group(1) if match else None


async def hhhtrbPages(session, d):
    base = f"{HHHTRB_BASE}/column/{d.year:04}{d.month:02}/{d.day:02}"
    html = await hhhtrbRequest(session, f"{base}/col01.html")
    if html is None:
        return None
    boxes = flipbookPaperBoxes(html)
    if not boxes:
        return None
    # 首页的翻页器已包含全天所有版面；各版 colNN.html 的 <title> 提供版名，并含该版 PDF。
    titles = [hhhtrbPageTitle(html)]
    pdfs = [_hhhtrbPdf(html)]
    others = await asyncio.gather(*(
        hhhtrbRequest(session, f"{base}/col{number:02d}.html")
        for number in range(2, len(boxes) + 1)
    ), return_exceptions=True)
    for result in others:
        if isinstance(result, BaseException) or result is None:
            titles.append("")
            pdfs.append(None)
        else:
            titles.append(hhhtrbPageTitle(result))
            pdfs.append(_hhhtrbPdf(result))
    pages = []
    for number, ((image, news), title, pdf) in enumerate(zip(boxes, titles, pdfs), 1):
        resource = urljoin(base, pdf) if pdf else image
        pages.append((f"{number:02d} {title}".strip(), news, resource))
    return pages or None


async def downloadHhhtrb(d):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages("呼和浩特日报", lambda day: hhhtrbPages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, "hhhtrb")
    await mergeFiles(os.path.join(day_dir, _editionPdf("呼和浩特日报", day)), files)


XIANCN_BASE = "https://epaper.xiancn.com"
XIANCN_PAPERS = (
    ("xarb", "西安日报", "newxarb"),
    ("xawb", "西安晚报", "newxawb"),
    ("csjjdb", "城市经济导报", "csjjdb"),
    ("xdbjb", "现代保健报", "xdbjb"),
)


async def xiancnPages(session, d, paper):
    """西安报业系：方正 PC 版面系统。优先 PDF；首版 PDF 不可下载时回退整版图。"""
    index_url = f"{XIANCN_BASE}/{paper}/pc/html/{d.year:04}{d.month:02}/{d.day:02}/node_01.html"
    pdf_pages = await layoutNodePages(session, index_url, r'href="([^"]+\.pdf)"')
    if pdf_pages is not None:
        async with session.head(pdf_pages[0][2]) as resp:
            if resp.status == 200:
                return pdf_pages
    return await layoutNodePages(
        session, index_url, r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', strip_suffixes=(".1", ".2")
    )


async def downloadXiancn(d, paper_name, prefix, paper):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: xiancnPages(session, day, paper)
    )


FZNEWS_BASE = "https://mag.fznews.com.cn"
FZNEWS_PAPERS = (
    ("fzrb_fz", "福州日报", "fzrb"),
    ("fzwb", "福州晚报", "fzwb"),
)


async def fznewsPage(session, url):
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        return (await resp.read()).decode("gbk", "replace")


async def fznewsFirstCode(session, paper):
    index_url = f"{FZNEWS_BASE}/{paper}/paperindex.htm"
    index_html = await fznewsPage(session, index_url)
    if index_html is None:
        return None
    refresh = re.search(
        r'http-equiv=["\']?refresh["\']?[^>]*content=["\'][^"\']*url=([^"\';]+)', index_html, re.I
    )
    if not refresh:
        return None
    first_url = urljoin(index_url, refresh.group(1))
    match = re.search(r"/\d{8}_([^/]+)/\d{8}_[^/]+\.html$", first_url)
    return match.group(1) if match else "001"


async def fznewsPages(session, d, paper):
    """福州日报社数字报：paperindex 给出首版代号，页面内 banciArray 给出当日版面。"""
    first_code = await fznewsFirstCode(session, paper)
    if first_code is None:
        return None
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    root = f"{FZNEWS_BASE}/{paper}/{d.year:04}/{stamp}"
    first_url = f"{root}/{stamp}_{first_code}/{stamp}_{first_code}.html"
    first_html = await fznewsPage(session, first_url)
    if first_html is None:
        return None
    stamp_match = re.search(r'YMD="(\d{8})"', first_html)
    numbers = re.search(r'banciArray="([^"]+)"', first_html)
    if not stamp_match or not numbers:
        return None
    stamp = stamp_match.group(1)

    async def fetchPage(number):
        page_url = f"{root}/{stamp}_{number}/{stamp}_{number}.html"
        html = first_html if page_url == first_url else await fznewsPage(session, page_url)
        if html is None:
            return None
        image = re.search(r'<img id="imageth" src="([^"]+)"[^>]*title="([^"]*)"', html)
        if not image:
            return None
        label_match = re.search(
            r"第([^版]+)版[：:]\s*版名[：:]\s*(.*?)\s+日期[：:]", unescape(image.group(2))
        )
        label = (
            f"{label_match.group(1)} {label_match.group(2)}".strip()
            if label_match
            else f"第{number}版"
        )
        titles = []
        for area in re.finditer(r"<AREA\b[^>]*>", html, re.I):
            match = re.search(r'title="([^"]*)"', area.group(0), re.I)
            if not match:
                continue
            title = " ".join(unescape(match.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        return (label, titles, urljoin(page_url, image.group(1)))

    results = await asyncio.gather(
        *(fetchPage(number) for number in numbers.group(1).split(",") if number)
    )
    return [page for page in results if page] or None


async def downloadFznews(d, paper_name, prefix, paper):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: fznewsPages(session, day, paper)
    )


HZDAILY_BASE = "https://hzdaily.hangzhou.com.cn"
HZDAILY_PAPERS = (
    ("hzdaily", "杭州日报", "hzrb", 1),
    ("dskb", "都市快报", "dskb", 2),
    ("mrsb", "每日商报", "mrsb", 3),
)


async def hzdailyPages(session, d, paper, number):
    """杭报集团数字报：page_list 列出当日各版，page_view 提供整版图，article_list 提供文章标题。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    base = f"{HZDAILY_BASE}/{paper}/{d.year:04}/{d.month:02}/{d.day:02}"
    async with session.get(f"{base}/page_list_{stamp}.html") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        listing = await resp.text()
    entries = []
    for match in re.finditer(
        r'href="(page_detail_\d+_(\d{8}[A-Za-z0-9]+)\.html)"\s+title="([^"]*)"', listing
    ):
        _, page_code, title = match.groups()
        title = re.sub(r"^第?[A-Za-z0-9]+版[：:]\s*", "", title.strip())
        entries.append((title, page_code))
    if not entries:
        return None

    async def fetchPage(entry):
        title, page_code = entry
        async with session.get(f"{base}/page_view_{number}_{page_code}.html") as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            view = await resp.text()
        image = re.search(r'<img[^>]+id="pageImg"[^>]+src="([^"]+)"', view) or re.search(
            r'<img[^>]+src="([^"]+/group1/[^"]+)"', view
        )
        if not image:
            return None
        news = []
        async with session.get(f"{base}/article_list_{number}_{page_code}.html") as resp:
            if resp.status == 200:
                articles = await resp.text()
                for match in re.finditer(
                    r'<a[^>]+href="[^"]*article_detail[^"]*"[^>]*>(.*?)</a>', articles, re.S
                ):
                    text = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
                    if text and text not in news:
                        news.append(text)
        return (f"{page_code[-3:]} {title}".strip(), news, urljoin(f"{base}/", image.group(1)))

    results = await asyncio.gather(*(fetchPage(entry) for entry in entries))
    return [page for page in results if page] or None


async def downloadHzdaily(d, paper_name, prefix, paper, number):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: hzdailyPages(session, day, paper, number)
    )


YINCHUAN_PAPERS = (
    ("yinchuanrb", "银川日报", "ycrb"),
    ("yinchuanwb", "银川晚报", "ycwb"),
)


async def yinchuanPages(session, d, paper):
    """银川日报/晚报：逐版探测 node_NN.html，从翻页器中取该版整版图（去掉 _m/_s 后缀）。"""
    base = f"https://szb.ycen.com.cn/{paper}/pc/layout/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"{base}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = await resp.text()
        boxes = flipbookPaperBoxes(html)
        if number - 1 >= len(boxes):
            break
        image, news = boxes[number - 1]
        title_match = re.search(r"<title>([^<]*)</title>", html)
        title = " ".join(title_match.group(1).split()) if title_match else ""
        pages.append((f"{number:02d} {title}".strip(), news, image))
    return pages or None


async def downloadYinchuan(d, paper_name, prefix, paper):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: yinchuanPages(session, day, paper)
    )


HUBEI_PAPERS = (
    ("hbrb_hb", "湖北日报", "epaper", "node_01.html"),
    ("ctdsb", "楚天都市报", "ctdsbepaper", "node_A01.html"),
    ("ncxb", "农村新报", "ncxbepaper", "node_01.html"),
)


async def hubeiPages(session, d, host, first_page):
    """湖北日报系：每版有带哈希文件名的 PDF，PDF 不可用时回退到整版高清图。"""
    base = f"https://{host}.hubeidaily.net/pc/column/{d.year:04}{d.month:02}/{d.day:02}"
    first_url = f"{base}/{first_page}"
    async with session.get(first_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first_html = await resp.text()
    node_urls = []
    for match in re.finditer(r'href="([^"]*node_[^"]+\.html)"', first_html):
        url = urljoin(first_url, match.group(1))
        if url not in node_urls:
            node_urls.append(url)
    if first_url not in node_urls:
        node_urls.insert(0, first_url)

    def node_number(url):
        match = re.search(r"node_[A-Za-z]*(\d+)", url)
        return int(match.group(1)) if match else 0

    node_urls.sort(key=node_number)

    async def fetchPage(ordinal, url):
        if url == first_url:
            html = first_html
        else:
            async with session.get(url) as resp:
                if resp.status == 404:
                    return None
                resp.raise_for_status()
                html = await resp.text()
        pdfs, images = [], []
        for match in re.finditer(r'href="([^"]+\.pdf)"', html):
            absolute = urljoin(url, match.group(1))
            # 版面页的附件链接少一层 /pc，实际文件位于 /pc/attachment/…。
            if urlparse(absolute).path.startswith("/attachment/"):
                absolute = absolute.replace("/attachment/", "/pc/attachment/", 1)
            if absolute not in pdfs:
                pdfs.append(absolute)
        for match in re.finditer(r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', html):
            absolute = urljoin(url, match.group(1))
            if absolute.endswith(("_m.jpg", "_s.jpg")):
                continue
            for suffix in (".1", ".2"):
                if absolute.endswith(suffix):
                    absolute = absolute[: -len(suffix)]
            if absolute not in images:
                images.append(absolute)
        pdf = pdfs[ordinal] if ordinal < len(pdfs) else (pdfs[0] if pdfs else None)
        image = images[ordinal] if ordinal < len(images) else (images[0] if images else None)
        if pdf:
            try:
                async with session.head(pdf) as resp:
                    if resp.status != 200:
                        pdf = None
            except aiohttp.ClientError:
                pdf = None
        resource = pdf or image
        if not resource:
            return None
        title_match = re.search(r"第\s*([0-9A-Za-z]+)\s*版[：:]\s*([^<\n]*)", html)
        title = ""
        if title_match:
            version = title_match.group(1)
            if version.isdigit():
                version = f"{int(version):02d}"
            title = f"{version} {title_match.group(2).strip()}".strip()
        return (title or f"第{ordinal + 1:02d}版", _content_titles(html), resource)

    pages = await asyncio.gather(*(fetchPage(index, url) for index, url in enumerate(node_urls)))
    return [page for page in pages if page] or None


async def downloadHubei(d, paper_name, prefix, host, first_page):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: hubeiPages(session, day, host, first_page)
    )


HKRB_BASE = "https://szb.hkwb.net"


async def hkrbIssue(session, d):
    """海口日报：入口跳转页给出当期地址，沿“上一期”回溯到指定日期。"""
    url = f"{HKRB_BASE}/site/epSite.do?method=epaper"
    async with session.get(url, allow_redirects=False) as resp:
        location = resp.headers.get("Location") or ""
    location = re.sub(r"^http://", "https://", location)
    for _ in range(45):
        if not location:
            return None
        async with session.get(location) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            html = await resp.text()
        issue = re.search(r"idate=1_(\d{4}-\d{2}-\d{2})", location)
        if issue:
            day = datetime.date.fromisoformat(issue.group(1))
            if day == d:
                return html
            if day < d:
                return None
        previous = re.search(r'href="([^"]+)"[^>]*>上一期<', html)
        if not previous:
            return None
        location = urljoin(HKRB_BASE, previous.group(1).replace("http://", "https://"))
    return None


async def hkrbPages(session, d):
    html = await hkrbIssue(session, d)
    if html is None:
        return None
    catalogue = re.search(r"<h4>版面目录</h4>\s*<ul>(.*?)</ul>", html, re.S)
    if not catalogue:
        return None
    entries = []
    for block in re.findall(r"<li>(.*?)</li>", catalogue.group(1), re.S):
        read = re.search(r'href="([^"]*read\.do[^"]*)"', block)
        pdf = re.search(r'href="([^"]+\.pdf)"', block)
        label = re.search(r">\s*第([^<]*?)版[：:]\s*([^<]*)<", block)
        if not read or not pdf:
            continue
        code = label.group(1).strip() if label else ""
        name = label.group(2).strip() if label else ""
        entries.append((
            f"{code} {name}".strip(),
            urljoin(HKRB_BASE, read.group(1)),
            urljoin(HKRB_BASE, pdf.group(1)),
        ))
    if not entries:
        return None

    async def fetchArticles(read_url):
        async with session.get(read_url) as resp:
            if resp.status != 200:
                return []
            page = await resp.text()
        block = re.search(r"<h4>本版标题</h4>\s*<ul>(.*?)</ul>", page, re.S)
        if not block:
            return []
        titles = []
        for match in re.finditer(r"<a[^>]*>(.*?)</a>", block.group(1), re.S):
            title = " ".join(re.sub(r"<[^>]+>", "", match.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        return titles

    titles = await asyncio.gather(*(fetchArticles(read) for _, read, _ in entries))
    return [(label, news, pdf) for (label, _, pdf), news in zip(entries, titles)] or None


async def downloadHkrb(d):
    await downloadPdfEdition(d, "海口日报", hkrbPages)


async def hgrbPages(session, d):
    """黄冈日报：版面 JSON 接口给出每版名称、PDF/图片地址与文章标题。"""
    url = (
        "http://api.hgdaily.com.cn:58888/api/epaper/getLayouts?id=1"
        f"&date={d.year:04}-{d.month:02}-{d.day:02}"
    )
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    pages = []
    for layout in data.get("layouts") or []:
        code = (layout.get("layoutCode") or "").strip()
        name = (layout.get("layoutName") or "").strip()
        ext = layout.get("extField") or {}
        resource = ext.get("pdfUrl") or layout.get("imageUrl")
        if not resource:
            continue
        titles = []
        for article in layout.get("articles") or []:
            title = " ".join((article.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((f"{code} {name}".strip() or f"第{len(pages) + 1:02d}版", titles, resource))
    return pages or None


async def downloadHgrb(d):
    await downloadPdfEdition(d, "黄冈日报", hgrbPages)


async def jzrbHbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"http://news.cnchu.com/jzrb/pc/images/{d.year:04}-{d.month:02}/{d.day:02}/A{{page03}}/rb{{page02}}b{stamp}C.pdf",
    )


async def downloadJzrbHb(d):
    await downloadPdfEdition(d, "荆州日报", jzrbHbPages)


MACAODAILY_BASE = "https://www.macaodaily.com"


async def macaodailyPages(session, d):
    """澳门日报：colA01 页面含全天版面目录（.macao-toc-item 文章列表、
    .macao-layout-item 整版图），按 data-layout-id 对应起来。"""
    url = f"{MACAODAILY_BASE}/column/{d.year:04}{d.month:02}/{d.day:02}/colA01.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    articles = {}
    for block in html.split('<div class="macao-toc-item"')[1:]:
        id_match = re.search(r'data-layout-id="(\d+)"', block)
        if not id_match:
            continue
        titles = []
        for match in re.finditer(r"<li><a[^>]*>(.*?)</a></li>", block, re.S):
            text = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if text and text not in titles:
                titles.append(text)
        articles[id_match.group(1)] = titles
    pages = []
    for block in html.split('<div class="macao-layout-item"')[1:]:
        id_match = re.search(r'data-layout-id="(\d+)"', block)
        layout = re.search(r'data-layout="([^"]*)"', block)
        name = re.search(r'data-name="([^"]*)"', block)
        image = re.search(r'data-src="([^"]+)"', block)
        if not id_match or not image:
            continue
        label = " ".join(part for part in (
            layout.group(1).strip() if layout else "",
            name.group(1).strip() if name else "",
        ) if part)
        pages.append((
            label or f"第{len(pages) + 1:02d}版",
            articles.get(id_match.group(1), []),
            image.group(1),
        ))
    return pages or None


async def downloadMacaodaily(d):
    await downloadImageEdition(d, "澳门日报", "amrb", macaodailyPages)


EXMOO_BASE = "https://www.exmoo.com"


async def exmooIssue(session, d):
    """澳门力报：往期列表的缩略图路径带日期，按日期找到期号。"""
    target = f"{d.year:04}-{d.month:02}-{d.day:02}"
    for page in range(1, 60):
        url = f"{EXMOO_BASE}/read/list" + (f"?page={page}" if page > 1 else "")
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            html = await resp.text()
        oldest = None
        for block in html.split("exmoo-cover-container-outer")[1:]:
            issue = re.search(r"/read/(\d+)\.html", block)
            date = re.search(r"epaper/(\d{4}-\d{2}-\d{2})/", block)
            if not issue or not date:
                continue
            if date.group(1) == target:
                return issue.group(1)
            if oldest is None or date.group(1) < oldest:
                oldest = date.group(1)
        if oldest is not None and oldest < target:
            return None
    return None


async def exmooPages(session, d):
    issue = await exmooIssue(session, d)
    if issue is None:
        return None
    url = f"{EXMOO_BASE}/read/{issue}.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    images = {}
    for match in re.finditer(r"addPage2\((\d+),\s*'([^']+)'", html):
        images.setdefault(int(match.group(1)), match.group(2))
    return [(f"第{number:02d}版", [], images[number]) for number in sorted(images)] or None


async def downloadExmoo(d):
    await downloadImageEdition(d, "澳门力报", "exmoo", exmooPages)


async def mdtPages(session, d):
    """澳門每日時報：PDF 版次页按日期列出整份报纸的 PDF。"""
    url = "https://macaudailytimes.com.mo/pdf-editions"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    target = f"{d.year:04}-{d.month:02}-{d.day:02}"
    found = []
    for match in re.finditer(
        r"https://macaudailytimes\.com\.mo/files/pdf\d{4}/[0-9]+-"
        + re.escape(target)
        + r"(?:-[A-Za-z0-9]+)?\.pdf",
        html,
    ):
        if match.group(0) not in found:
            found.append(match.group(0))
    if not found:
        return None
    plain = [url for url in found if url.endswith(f"-{target}.pdf")]
    return [
        (url.rsplit("/", 1)[-1].removesuffix(".pdf"), [], url)
        for url in (plain or found)
    ]


async def downloadMdt(d):
    await downloadPdfEdition(d, "澳門每日時報", mdtPages)


async def chengpouPages(session, d):
    """正報（chengpou.com.mo）：每日一个整份报纸 PDF。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"https://www.chengpou.com.mo/uploads/pdf/{stamp}.pdf"
    async with session.get(url, headers={"Range": "bytes=0-0"}) as resp:
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if resp.status not in (200, 206) or "pdf" not in content_type:
            return None
        await resp.content.read(1)
    return [(stamp, [], url)]


async def downloadChenpou(d):
    await downloadPdfEdition(d, "正報", chengpouPages)


async def ydnPages(session, d):
    """台湾青年日报：每日一个整份报纸 PDF。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"https://www.ydn.com.tw/uFiles/Epaper/{d.year:04}/{d.year:04}_{d.month:02}/{stamp}.pdf"
    async with session.get(url, headers={"Range": "bytes=0-0"}) as resp:
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if resp.status not in (200, 206) or "pdf" not in content_type:
            return None
        await resp.content.read(1)
    return [(stamp, [], url)]


async def downloadYdn(d):
    await downloadPdfEdition(d, "台湾青年日报", ydnPages)


XXCB_BASE = "https://xxcb.cn"


async def xxcbPages(session, d):
    """潇湘晨报：日期接口返回每版 PDF（带签名的临时地址）。"""
    url = f"{XXCB_BASE}/api/newspaper/pdfs/get?date={d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    rows = (data.get("data") or {}).get("list") or []
    pages = []
    for row in rows:
        pdf = row.get("pdfUrl")
        if not pdf:
            continue
        edition = (row.get("edition") or "").strip()
        pages.append((edition or f"第{len(pages) + 1:02d}版", [], pdf))
    return pages or None


async def downloadXxcb(d):
    await downloadPdfEdition(d, "潇湘晨报", xxcbPages)


CDSB_BASE = "https://e.cdsb.com/epaper"


async def cdsbPages(session, d):
    """成都商报：方正翻页器，col01 含全天版面、整版图和文章热区。"""
    url = f"{CDSB_BASE}/pc/col/{d.year:04}{d.month:02}/{d.day:02}/col01.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    titles = []
    for match in re.finditer(r"第\s*(\d+)\s*版[：:]\s*([^<\n]*)", html):
        text = f"{int(match.group(1)):02d} {match.group(2).strip()}".strip()
        if text not in titles:
            titles.append(text)
    # 版面导航里隐藏的 data-pdfUrl 按版号给出原版 PDF。
    pdfs = {}
    current = None
    for match in re.finditer(r'第\s*(\d+)\s*版|data-pdfUrl="([^"]+)"', html):
        if match.group(1):
            current = int(match.group(1))
        elif current is not None:
            pdfs.setdefault(current, match.group(2))
    boxes = []
    for block in html.split('<div class="paper-box">')[1:]:
        image = re.search(r'data-src="([^"]+)"', block)
        if not image:
            continue
        news = []
        for match in re.finditer(r'topic="([^"]*)"', block):
            text = " ".join(unescape(match.group(1)).split())
            if text and text not in news:
                news.append(text)
        boxes.append((image.group(1), news))
    pages = []
    for index, (image, news) in enumerate(boxes):
        title = titles[index] if index < len(titles) else f"第{index + 1:02d}版"
        pages.append((title, news, pdfs.get(index + 1) or image))
    return pages or None


async def downloadCdsb(d):
    await downloadImageEdition(d, "成都商报", "cdsb", cdsbPages)


async def sxrbSnPages(session, d):
    """陕西日报：版面页含全天整版图、各版名称与各版文章列表。"""
    stamp = f"{d.year:04}{d.month:02}/{d.day:02}"
    url = f"https://esb.sxdaily.com.cn/pc/layout/{stamp}/node_01.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    names = []
    for match in re.finditer(r'<span class="title"[^>]*>([^<]+)</span>', html):
        text = " ".join(unescape(match.group(1)).split())
        names.append(re.sub(r"^(\d+)版[：:]\s*", r"\1 ", text))
    images = [
        image
        for image in re.findall(r'src="(https://esb\.sxdaily\.com\.cn/pc/pic/[^"]+\.jpg)"', html)
        if not image.endswith(("_m.jpg", "_s.jpg"))
    ]
    blocks = html.split('<div class="item">')[1:]
    pages = []
    for index, image in enumerate(images):
        news = []
        if index < len(blocks):
            for match in re.finditer(
                r'<a[^>]+href="[^"]*content[^"]*"[^>]*>([^<]*)</a>', blocks[index]
            ):
                title = " ".join(unescape(match.group(1)).split())
                if title and title not in news:
                    news.append(title)
        label = names[index] if index < len(names) else f"第{index + 1:02d}版"
        pages.append((label, news, image))
    return pages or None


async def downloadSxrbSn(d):
    await downloadImageEdition(d, "陕西日报", "sxrb_sn", sxrbSnPages)


SZD_BASE = "https://szdaily.sznews.com/PC/layout"


async def szdailyPages(session, d):
    """shenzhenDaily：逐版探测；每版有原版 PDF，站点只给出“版次”，二级标题取文章 h3。"""
    base = f"{SZD_BASE}/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        titles = []
        for match in re.finditer(r"<h3>([^<]*)</h3>", html):
            title = " ".join(unescape(match.group(1)).split())
            if title == "点击查看报纸版面":
                continue
            if title and title not in titles:
                titles.append(title)
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf:
            continue
        label = f"第{number:02d}版"
        nav = re.search(
            rf'class="nav-item"[^>]*>\s*{number:02d}\s+([^<]*)', html
        )
        if nav and nav.group(1).strip():
            label += f" {nav.group(1).strip()}"
        pages.append((label, titles, urljoin(url, pdf.group(1))))
    return pages or None


async def downloadSzdaily(d):
    await downloadPdfEdition(d, "shenzhenDaily", szdailyPages)


DEZHOU_BASE = "https://dzb.dezhoudaily.com"


async def dezhouPages(session, d):
    """德州日报：vlist 列出各版，版面页含整版图和文章热区。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    vlist = f"{DEZHOU_BASE}/shtml/dzrb/{d.year:04}/{stamp}/vlist.shtml"
    async with session.get(vlist) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    editions = []
    for match in re.finditer(
        r'href="([^"]*vA\d+\.shtml)"[^>]*>[^<]*?第\s*([A-Za-z]*\d+)\s*版[^<]*?[：:]\s*([^<]*)<',
        html,
    ):
        url, version, name = match.groups()
        if url in [edition[2] for edition in editions]:
            continue
        editions.append((version.strip(), " ".join(name.split()), url))

    async def fetchPage(version, name, url):
        absolute = urljoin(DEZHOU_BASE, url)
        async with session.get(absolute) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            page_html = await resp.text()
        image = re.search(r'src="(/paperdata/[^"]+\.jpg)"', page_html)
        if not image:
            return None
        titles = []
        for match in re.finditer(r'msg="([^"]*)"', page_html):
            title = " ".join(unescape(match.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        return (f"{version} {name}".strip(), titles, urljoin(DEZHOU_BASE, image.group(1)))

    pages = await asyncio.gather(*(fetchPage(*edition) for edition in editions))
    return [page for page in pages if page] or None


async def downloadDezhou(d):
    await downloadImageEdition(d, "德州日报", "dzrb_dz", dezhouPages)


HUAIAN_ENTRY = "https://harb-m.yunpaper.cn/"


async def huaiIssue(session, d):
    """淮安日报云报：从当期沿「上一期」回溯到指定日期，返回该期 HTML 与期次。"""
    async with session.get(HUAIAN_ENTRY) as resp:
        resp.raise_for_status()
        html = await resp.text()
        current_url = str(resp.url)
    issue = re.search(r"/mdid/(\d+)\.html", current_url)
    if not issue:
        return None
    issue_id = issue.group(1)
    for _ in range(60):
        date_match = re.search(r"harb/(\d{4}-\d{2}-\d{2})/", html)
        if not date_match:
            return None
        issue_date = datetime.date.fromisoformat(date_match.group(1))
        if issue_date == d:
            return html, issue_id
        if issue_date < d:
            return None
        media = re.search(r'mediaid="(\d+)"', html) or re.search(r"mediaid\s*=\s*['\"](\d+)['\"]", html)
        media_id = media.group(1) if media else "112"
        next_url = (
            "https://harb.yunpaper.cn/Home/Page/getnext"
            f"?mediadateid={issue_id}&mediaid={media_id}&type=1"
        )
        async with session.get(next_url) as resp:
            payload = await resp.json(content_type=None)
        ids = payload.get("id") or []
        if not ids or not ids[0].get("mediadateid"):
            return None
        issue_id = ids[0]["mediadateid"]
        async with session.get(f"https://harb.yunpaper.cn/Home/Page/index/mdid/{issue_id}.html") as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            html = await resp.text()
    return None


async def huaiPages(session, d):
    result = await huaiIssue(session, d)
    if result is None:
        return None
    html, _ = result
    page_ids = []
    for match in re.finditer(r"/Page/index/pageid/(\d+)\.html", html):
        if match.group(1) not in page_ids:
            page_ids.append(match.group(1))
    images = {}
    for match in re.finditer(
        r"https?://epaper\.oss-cn-hangzhou\.aliyuncs\.com/harb/\d{4}-\d{2}-\d{2}/P(\d+)/([0-9a-f]+\.jpg)",
        html,
    ):
        images.setdefault(int(match.group(1)), match.group(0))
    if not page_ids or not images:
        return None

    async def fetchPage(index, page_id):
        url = f"https://harb.yunpaper.cn/Page/index/pageid/{page_id}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            page_html = await resp.text()
        titles = []
        for match in re.finditer(r'<a[^>]+href="/Article/index/aid/\d+\.html"[^>]*>(.*?)</a>', page_html, re.S):
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if title and title not in titles:
                titles.append(title)
        image = images.get(index + 1)
        if not image:
            return None
        return (f"第{index + 1:02d}版", titles, image)

    pages = await asyncio.gather(*(fetchPage(index, page_id) for index, page_id in enumerate(page_ids)))
    return [page for page in pages if page] or None


async def downloadHuai(d):
    await downloadImageEdition(d, "淮安日报", "harb_ha", huaiPages)


async def guiyangPages(session, d, host, paper):
    """贵阳日报/晚报：按日期索引 meta refresh 到首版，版面页有每版 PDF 和文章列表。"""
    index_url = (
        f"https://{host}/epaper/{paper}/html/{d.year:04}-{d.month:02}/{d.day:02}/index.htm"
    )
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    refresh = re.search(r"URL=([^\"\s>]+)", html, re.I)
    if not refresh:
        return None
    first_url = urljoin(index_url, refresh.group(1))
    async with session.get(first_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first_html = await resp.text()
    node_urls = [first_url]
    for match in re.finditer(r'href="([^"]*node_\d+\.htm)"', first_html):
        url = urljoin(first_url, match.group(1))
        if url not in node_urls:
            node_urls.append(url)

    def parsePage(url, html):
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf:
            return None
        absolute = urljoin(url, pdf.group(1))
        code = re.search(r"/([A-Z]\d+)[^/]*\.pdf$", absolute)
        titles = []
        for match in re.finditer(r"<h2><a[^>]*>(.*?)</a></h2>", html, re.S):
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if title and title not in titles:
                titles.append(title)
        return (code.group(1) if code else f"第{len(node_urls)}版", titles, absolute)

    async def fetchPage(index, url):
        if index == 0:
            return parsePage(url, first_html)
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            return parsePage(url, await resp.text())

    pages = await asyncio.gather(*(fetchPage(index, url) for index, url in enumerate(node_urls)))
    return [page for page in pages if page] or None


async def downloadGuiyang(d, paper_name, code, host, paper):
    await downloadImageEdition(
        d, paper_name, code, lambda session, day: guiyangPages(session, day, host, paper)
    )


WORLDJOURNAL_EDITIONS = [
    ("SF", "旧金山版"),
    ("LA", "洛杉矶版"),
    ("NY", "纽约版"),
    ("NJ", "新宾版"),
    ("DC", "大华府版"),
    ("BO", "波士顿版"),
    ("AT", "美东南版"),
    ("CH", "芝加哥版"),
    ("TX", "德州版"),
    ("SE", "西雅图/夏威夷版"),
]


WORLDJOURNAL_WEEKLIES = [
    ("NW", "美东"),
    ("LW", "洛杉矶"),
    ("SW", "旧金山"),
]


async def worldJournalPages(session, d, edition_code):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    edition = edition_code.lower()
    url = f"https://ep.worldjournal.com/pub/{edition}/{edition_code.upper()}-{date}.json"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        raw = await resp.read()
    if not raw.lstrip().startswith(b"{"):
        return None
    data = json.loads(raw)
    pages = []
    for issue in data.get("sessions") or []:
        for page in issue.get("pages") or []:
            title = " ".join(part for part in (page.get("pageno"), page.get("name")) if part)
            pages.append((title, [], urljoin("https://ep.worldjournal.com/", page["pagefile"])))
    if not pages:
        return None
    # 当天尚未发布时，图片接口对每页返回 HTTP 200 的 “Future date” 占位文本，
    # 此时按未出报处理，让上层回退到最近一期。
    async with session.get(
        pages[0][2], headers={"Range": "bytes=0-3", "Referer": "https://ep.worldjournal.com/"}
    ) as resp:
        head = await resp.content.read(4)
    if not head.startswith(b"\xff\xd8"):
        return None
    return pages


async def downloadWorldJournal(d, edition_code, edition_name, output_prefix="世界日报"):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(
            f"{output_prefix}（{edition_name}）",
            lambda day: worldJournalPages(session, day, edition_code),
            d,
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(
        pages,
        day_dir,
        f"wj_{edition_code.lower()}",
        headers={"Referer": "https://ep.worldjournal.com/"},
    )
    await mergeFiles(os.path.join(day_dir, _editionPdf(f"{output_prefix}-{edition_code}", day)), files)


WEIBOO_PUBLICATIONS = [
    ("ZG", "中国日报美国版"),
    ("CLA", "台湾时报"),
    ("Journalist", "新新闻"),
]


async def weibooPages(session, d, paper_code):
    stamp = f"{d.month:02}{d.day:02}{d.year % 100:02d}"
    base = f"https://epaper.chinesedaily.com/{paper_code}/_{stamp}"
    async with session.get(f"{base}/files/search/book_config.js") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        config = await resp.text()
    match = re.match(r"\s*var\s+textForPages\s*=\s*(.*?);?\s*$", config, re.S)
    if not match:
        return None
    texts = json.loads(match.group(1))
    pages = []
    for index, text in enumerate(texts, 1):
        pageno = None
        for line in text.splitlines()[:5]:
            match = re.search(r"(?:^|\s)([A-Z]\d{1,3})(?:\s|$)", line.strip())
            if match:
                pageno = match.group(1)
                break
        pages.append((pageno or f"第{index}版", [], f"{base}/files/page/{index}.jpg"))
    return pages or None


async def downloadWeiboo(d, paper_code, paper_name):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(
            paper_name,
            lambda day: weibooPages(session, day, paper_code),
            d,
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, paper_code.lower())
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)


IMAGE_PAPERS = [
    ("gmrb", "光明日报", "https://epaper.gmw.cn/gmrb/html/layout/{stamp}"),
    ("zhdsb", "中华读书报", "https://epaper.gmw.cn/zhdsb/html/layout/{stamp}"),
    ("wzb", "文摘报", "https://epaper.gmw.cn/wzb/html/layout/{stamp}"),
    ("zqb", "中国青年报", "http://zqb.cyol.com/pc/layout/{stamp}"),
]


def _stamp(day):
    return f"{day.year:04}{day.month:02}/{day.day:02}"


async def amucPages(session, layout):
    pages = []
    for number in range(1, 101):
        url = f"{layout}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = await resp.text()
        title_match = re.search(r"<title>[^<]*</title>", html)
        page_title = re.sub(r"<[^>]+>", "", title_match.group(0)) if title_match else ""
        section_match = re.search(r"第(\d+)版[:：]([^<_]+)", page_title) or re.search(
            r"(\d+)版[：:]([^<_]+)", page_title
        )
        section_title = (
            f"{section_match.group(1)} {section_match.group(2).strip()}"
            if section_match
            else f"第{number}版"
        )
        image_match = re.search(r'<img[^>]+id="map"[^>]+src="([^"]+)"', html) or re.search(
            r'<img[^>]+src="([^"]+\.jpg[^"]*)"', html
        )
        if not image_match:
            continue
        image_url = urljoin(url, image_match.group(1))
        # 不带 .2 后缀的是原图（高分辨率 JPEG 或无损 PNG），.2 是压缩版
        if image_url.endswith(".2"):
            image_url = image_url[:-2]
        news_titles = []
        for anchor in re.finditer(r'<a[^>]+href="[^"]*content/[^"]+"[^>]*>(.*?)</a>', html, re.S):
            title = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
            if title and title not in news_titles:
                news_titles.append(title)
        pages.append((section_title, news_titles, image_url))
    return pages or None


async def downloadAmucPaper(d, paper_code, paper_name, layout_template):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(
            paper_name,
            lambda day: amucPages(session, layout_template.format(stamp=_stamp(day))),
            d,
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, paper_code)
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)


async def jingjiPages(session, d):
    layout = f"http://paper.ce.cn/pc/layout/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"{layout}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = await resp.text()
        title_match = re.search(r"<title>([^<]*)</title>", html)
        section_title = f"{number:02d} {(title_match.group(1) if title_match else '').strip()}".strip()
        pdf_match = re.search(r'href="([^"]+\.pdf)"[^>]*download', html) or re.search(
            r'href="([^"]+\.pdf)"', html
        )
        if not pdf_match:
            continue
        news_titles = []
        for anchor in re.finditer(r'<a[^>]+href="[^"]*content/[^"]+"[^>]*>(.*?)</a>', html, re.S):
            title = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
            if title and title not in news_titles:
                news_titles.append(title)
        pages.append((section_title, news_titles, urljoin(url, pdf_match.group(1))))
    return pages or None


async def downloadJingjiDaily(d):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages("经济日报", lambda day: jingjiPages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    page_titles = [page[0] for page in pages]
    news_titles = [page[1] for page in pages]
    pdf_urls = [page[2] for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(pdf_urls, page_titles, news_titles, day_dir)
    await mergeFiles(os.path.join(day_dir, _editionPdf("经济日报", day)), files)


def _currentEdition(html):
    """从版面页自身的 #layout 标记或 <title> 读出当前版号与版名。"""
    texts = []
    layout = re.search(r'id="layout"[^>]*>(.*?)</(?:span|div)>', html, re.S)
    if layout:
        texts.append(layout.group(1))
    title = re.search(r"<title>(.*?)</title>", html, re.S)
    if title:
        texts.append(title.group(1))
    for text in texts:
        plain = " ".join(re.sub(r"<[^>]+>", " ", text).split())
        match = re.search(r"第?\s*([A-Za-z]*\d+)\s*版\s*[：:_\-\s]\s*([^_<]*)", plain)
        if not match:
            continue
        version = match.group(1)
        if version.isdigit():
            version = f"{int(version):02d}"
        label = match.group(2).strip()
        return (f"{version} {label}" if label else f"第{version}版"), version
    return None


async def listedEditionPages(session, url):
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    entries = []
    pending_title = None
    pending_version = None
    node_urls = {}
    edition_order = []
    titles_by_version = {}
    seen = set()
    paired = {}
    current = _currentEdition(html)
    for anchor in re.finditer(r'<a\b[^>]*?href="?([^"\s>]+)"?[^>]*>(.*?)(?=<a\b|</a>|\Z)', html, re.S):
        href = anchor.group(1)
        text = " ".join(re.sub(r"<[^>]+>", "", anchor.group(2)).split())
        title_match = re.match(r"第?\s*([A-Za-z]*\d+)\s*版[：:]\s*(.*)", text)
        if title_match:
            version = title_match.group(1)
            if version.isdigit():
                version = f"{int(version):02d}"
            label = title_match.group(2).strip()
            pending_title = f"{version} {label}" if label else f"第{version}版"
            pending_version = version
            titles_by_version[version] = pending_title
            if version not in edition_order:
                edition_order.append(version)
            if href.lower().split("?")[0].endswith((".html", ".htm")):
                node_urls.setdefault(version, urljoin(url, href))
        elif href.lower().split("?")[0].endswith(".pdf"):
            title = pending_title or f"第{len(entries) + 1:02d}版"
            version = pending_version
            absolute = urljoin(url, href)
            if version is not None:
                paired.setdefault(absolute, (title, version))
            elif current is not None and absolute not in seen:
                title, version = current
                current = None
                if version not in edition_order:
                    edition_order.insert(0, version)
            if absolute not in seen:
                seen.add(absolute)
                entries.append((title, version, absolute))
            pending_title = None
            pending_version = None
    # 页首的当前版 PDF 链接出现在版面标题列表之前,没有标题时用本页 #layout/标题
    # 里的版号补上;若该 PDF 稍后又带标题出现,再用列表里的标题覆盖。
    entries = [
        (*paired[pdf], pdf) if version is None and pdf in paired else (title, version, pdf)
        for title, version, pdf in entries
    ]
    if not entries:
        return None
    fetched = {url: html}

    async def nodeHtml(node):
        cached = fetched.get(node)
        if cached is None:
            async with session.get(node) as resp:
                cached = await resp.text() if resp.status == 200 else ""
            fetched[node] = cached
        return cached

    # 部分报纸（如晶报）首页只列出第 1 版 PDF，其余版面要逐版抓取。
    covered = {version for _, version, _ in entries}
    for version in edition_order:
        if version in covered or version not in node_urls:
            continue
        node = node_urls[version]
        node_html = await nodeHtml(node)
        pdfs = re.findall(r'href="?([^"\s>]+\.pdf[^"\s>]*)"?', node_html)
        if not pdfs:
            continue
        index = edition_order.index(version)
        absolute = urljoin(node, pdfs[index] if index < len(pdfs) else pdfs[0])
        if absolute not in seen:
            seen.add(absolute)
            entries.append(
                (titles_by_version.get(version) or f"第{version}版", version, absolute)
            )

    order = {version: index for index, version in enumerate(edition_order)}
    entries.sort(key=lambda entry: order.get(entry[1], len(order)))
    pages = []
    for title, version, pdf in entries:
        titles = []
        node = node_urls.get(version)
        if node:
            node_html = await nodeHtml(node)
            if node_html:
                titles = extract_news_titles(node_html)
                if not titles:
                    titles = [
                        news for news in _content_titles(node_html)
                        if news not in ("无标题", "首页")
                    ]
        pages.append((title, titles, pdf))
    return pages


async def downloadListedEdition(d, paper_name, prefix, url_for_day):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(
            paper_name, lambda day: listedEditionPages(session, url_for_day(day)), d
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    page_titles = [page[0] for page in pages]
    pdf_urls = [page[2] for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(pdf_urls, page_titles, [[] for _ in pages], day_dir)
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)


def _stamp_path(day):
    return f"{day.year:04}{day.month:02}/{day.day:02}"


def _template_url(template, day):
    return (
        template.replace("{stamp}", _stamp_path(day))
        .replace("{ymd}", f"{day.year:04}{day.month:02}{day.day:02}")
        .replace("{ym}", f"{day.year:04}-{day.month:02}")
        .replace("{day}", f"{day.day:02}")
    )


def _clean_title(html, ordinal):
    """从版面页提取“版号+版面名”：按版面顺序取第 ordinal 个“第N版：”标题。"""
    anchors = []
    for match in re.finditer(r"第\s*([A-Za-z]*\d+)\s*版\s*[：:]\s*([^<\">]*)", html):
        label = match.group(2).strip().split("-")[0].strip()
        if label and (match.group(1), label) not in anchors:
            anchors.append((match.group(1), label))
    if ordinal < len(anchors):
        number, label = anchors[ordinal]
        # 站点目录里的“第N版：N”没有真实版名，只保留版号。
        return f"第{number}版" if label == number else f"{number} {label}"
    title_match = re.search(r"<title>([^<]*)</title>", html, re.S)
    title = title_match.group(1).strip() if title_match else ""
    if title:
        label = title.split("-")[0].strip()
        if label:
            return f"{ordinal + 1:02d} {label}"
    return f"第{ordinal + 1:02d}版"


def _content_titles(html):
    titles = []
    for anchor in re.finditer(r'<a\b[^>]+href="[^"]*(?:content|(?<![A-Za-z0-9])c/)[^"]*"[^>]*>(.*?)</a>', html, re.S):
        title = " ".join(unescape(re.sub(r"<[^>]+>", "", anchor.group(1))).split())
        if title and title not in titles:
            titles.append(title)
    return titles


async def singlePageEditionPages(session, index_url, resource_regex, skip_suffixes=()):
    """单页列出全部版面资源的结构（如陕西日报、山西日报的整版图列表）。"""
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    resources = []
    for match in re.finditer(resource_regex, html):
        resource = urljoin(index_url, match.group(1))
        if any(resource.endswith(suffix) for suffix in skip_suffixes):
            continue
        if resource not in resources:
            resources.append(resource)
    pages = [(_clean_title(html, index), [], resource) for index, resource in enumerate(resources)]
    return pages or None


async def layoutNodePages(session, index_url, resource_regex, strip_suffixes=(), skip_suffixes=(), sort_nodes=True):
    """方正“版面列表”结构：索引页列出各版 node_NN.html，每版页面含整版资源。

    第 N 版取该页第 N 个资源（页面通常按顺序重复列出全部版面），
    只有一个资源时直接使用；按资源 URL 去重。
    """
    async def fetch(url):
        async with session.get(url) as resp:
            if resp.status == 404 or resp.status >= 500:
                return None
            resp.raise_for_status()
            return await resp.text()

    html = await fetch(index_url)
    if html is None:
        return None
    index_parts = urlparse(index_url)
    has_date = re.search(r"\d{6}/\d{2}", index_url)
    node_entries = []
    seen_urls = set()
    for match in re.finditer(r'href="([^"]*(?:node|col|nbs)[^"]*\.html?)[^"]*"', html):
        url = urljoin(index_url, match.group(1))
        if urlparse(url).netloc != index_parts.netloc:
            continue
        if has_date and not url.startswith(index_url.split("/node")[0].rsplit("/", 2)[0]):
            continue
        if url in seen_urls:
            continue
        seen_urls.add(url)
        number_match = re.search(r"(\d+)\.html?($|\?)", url)
        node_entries.append((int(number_match.group(1)) if number_match else len(node_entries) + 1, url))
    if sort_nodes:
        node_entries.sort()
    pages = []
    seen_resources = set()
    for ordinal, (_, url) in enumerate(node_entries):
        node_html = await fetch(url)
        if node_html is None:
            continue
        resources = []
        for match in re.finditer(resource_regex, node_html):
            resource = urljoin(url, match.group(1))
            if any(resource.endswith(suffix) for suffix in skip_suffixes):
                continue
            for suffix in strip_suffixes:
                if resource.endswith(suffix + ".jpg"):
                    resource = resource[: -len(suffix + ".jpg")] + ".jpg"
                elif resource.endswith(suffix):
                    resource = resource[: -len(suffix)]
            if resource not in resources:
                resources.append(resource)
        if not resources:
            continue
        resource = resources[ordinal] if len(resources) > 1 and ordinal < len(resources) else resources[0]
        if resource in seen_resources:
            continue
        seen_resources.add(resource)
        pages.append((_clean_title(node_html, ordinal), _content_titles(node_html), resource))
    return pages or None


async def downloadPdfEdition(d, paper_name, fetch_pages, insecure=False, label_pages=None, headers=None):
    """fetch_pages(session, day) 返回 [(版名, 新闻标题, PDF URL)] 或 None。

    insecure=True 时关闭该来源的 TLS 证书校验（仅用于证书无效但内容可用的站点）。
    label_pages(title, pdf_path) 可在下载完成后根据 PDF 内容修正一级标题。
    headers 会附加到抓取和下载请求（例如部分接口要求 Origin/Referer）。
    """
    connector = aiohttp.TCPConnector(ssl=False) if insecure else None
    session_headers = {"User-Agent": BROWSER_USER_AGENT}
    session_headers.update(headers or {})
    async with aiohttp.ClientSession(
        headers=session_headers, trust_env=True, connector=connector
    ) as session:
        day, pages = await _recentPages(paper_name, lambda day: fetch_pages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    page_titles = [page[0] for page in pages]
    pdf_urls = [page[2] for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(
        pdf_urls, page_titles, [page[1] for page in pages], day_dir, insecure, headers
    )
    if label_pages:
        labeled = []
        for title, titles, pdf in files:
            labeled.append((await label_pages(title, pdf) or title, titles, pdf))
        files = labeled
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)


async def downloadImageEdition(d, paper_name, prefix, fetch_pages, headers=None, ssl_context=None, days=14, delay=0, timeout=None):
    connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
    async with aiohttp.ClientSession(
        headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True, connector=connector, timeout=timeout
    ) as session:
        day, pages = await _recentPages(paper_name, lambda day: fetch_pages(session, day), d, days)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, prefix, headers, ssl_context, delay, timeout)
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)


async def downloadListedEdition(d, paper_name, prefix, url_for_day, insecure=False):
    await downloadPdfEdition(
        d, paper_name,
        lambda session, day: listedEditionPages(session, url_for_day(day)),
        insecure=insecure,
    )


async def downloadNodeEdition(
    d, paper_name, prefix, index_for_day, resource_regex,
    strip_suffixes=(), skip_suffixes=(), images=False, sort_nodes=True, single_page=False,
):
    def fetch_pages(session, day):
        if single_page:
            return singlePageEditionPages(session, index_for_day(day), resource_regex, skip_suffixes)
        return layoutNodePages(
            session, index_for_day(day), resource_regex, strip_suffixes, skip_suffixes, sort_nodes
        )

    if images:
        await downloadImageEdition(d, paper_name, prefix, fetch_pages)
    else:
        await downloadPdfEdition(d, paper_name, fetch_pages)


async def issueIndexPages(session, index_url, images=False):
    """大众日报/新华每日电讯：IssueIndex 经 meta refresh 跳到第 1 版，
    版面页再链接到其余各版，每版一个 PDF 或整版图。"""
    async def fetch(url):
        async with session.get(url) as resp:
            if resp.status == 404 or resp.status >= 500:
                return None
            resp.raise_for_status()
            return await resp.text()

    html = await fetch(index_url)
    if html is None:
        return None
    refresh = re.search(r'URL=([^">\s]+)', html, re.I)
    first_url = urljoin(index_url, refresh.group(1)) if refresh else index_url
    first_html = await fetch(first_url)
    if first_html is None:
        return None
    page_urls = sorted({
        urljoin(first_url, match.group(1))
        for match in re.finditer(r'href="(Page\d+[A-Za-z]*\.htm)"', first_html)
    }) or [first_url]
    pages = []
    for url in page_urls:
        page_html = first_html if url == first_url else await fetch(url)
        if page_html is None:
            continue
        number_match = re.search(r"Page(\d+)", url)
        number = int(number_match.group(1)) if number_match else len(pages) + 1
        title_match = re.search(rf"第\s*{number}\s*版\s*[：:]\s*([^<\">]*)", page_html)
        label = title_match.group(1).strip() if title_match else ""
        label = re.split(r"\s+name=", label)[0].strip()
        title = f"{number:02d} {label}" if label else f"第{number:02d}版"
        if images:
            candidates = re.findall(r'(?:src|href)="([^"]+/IMAGE/[^"]+\.jpg)"', page_html)
            # 同一版面常同时给出缩略图与 -B 高清图，优先本版高清图。
            image = next(
                (c for c in candidates if f"/{number:02}/" in c and c.endswith("-B.jpg")), None
            ) or (candidates[0] if candidates else None)
            if image:
                pages.append((title, [], urljoin(url, image)))
        else:
            pdfs = re.findall(r"""href=['"]([^'"]+\.pdf)['"]""", page_html)
            if pdfs:
                pdf = next((href for href in pdfs if re.search(rf"/0*{number}\.pdf$", href)), pdfs[0])
                pages.append((title, [], urljoin(url, pdf)))
    return pages or None


async def downloadIssueIndexEdition(d, paper_name, prefix, index_for_day, images=False):
    if images:
        await downloadImageEdition(
            d, paper_name, prefix,
            lambda session, day: issueIndexPages(session, index_for_day(day), True),
        )
    else:
        await downloadPdfEdition(
            d, paper_name,
            lambda session, day: issueIndexPages(session, index_for_day(day)),
        )


async def sichuanPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    base = f"https://epaper.scdaily.cn/shtml/scrb/{stamp}/"
    async with session.get(base + "vlist.html") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    titles = {}
    for match in re.finditer(r'<a href="v(\d+)\.html">\s*(\d+)\s+([^<]+?)\s*</a>', html):
        number = int(match.group(1))
        titles.setdefault(number, f"{int(match.group(2)):02d} {match.group(3)}")
    numbers = sorted(titles)
    if not numbers:
        return None
    # 有 PDF 就一律用 PDF：版面页虽未给出 PDF 链接，但 /paperdata/scrb/{date}/{NN}.pdf 存在。
    pdf_base = f"https://epaper.scdaily.cn/paperdata/scrb/{stamp}"
    async with session.head(f"{pdf_base}/{numbers[0]:02d}.pdf") as resp:
        use_pdf = resp.status == 200
    pages = []
    for number in numbers:
        async with session.get(f"{base}v{number:02d}.html") as resp:
            if resp.status == 404:
                continue
            resp.raise_for_status()
            page_html = await resp.text()
        if use_pdf:
            resource = f"{pdf_base}/{number:02d}.pdf"
        else:
            image_match = re.search(rf'src="(/paperdata/scrb/{stamp}/page_{number:02d}\.jpg)"', page_html)
            if not image_match:
                continue
            resource = urljoin(base, image_match.group(1))
        # 新闻标题取自 class="title_art" 的链接：title 属性 + 正文。
        news_titles = []
        for anchor in re.finditer(r'<a\b[^>]*class="title_art"[^>]*>(.*?)</a>', page_html, re.S):
            tag = anchor.group(0)
            attr = re.search(r"\btitle=['\"]([^'\"]*)['\"]", tag)
            body = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
            title = " ".join(unescape(attr.group(1) if attr else body).split()) or body
            if title and title not in news_titles:
                news_titles.append(title)
        heading = re.search(r"<h1[^>]*>(.*?)</h1>", page_html, re.S)
        section = " ".join(re.sub(r"<[^>]+>", "", heading.group(1)).split()) if heading else ""
        section = re.sub(r"^第\s*\d+\s*版[：:]\s*", "", section)
        label = f"{number:02d} {section}".strip() if section else titles[number]
        pages.append((label, news_titles, resource))
    return pages or None


async def downloadInsecureNodeEdition(d, paper_name, prefix, template):
    """证书已过期但内容可用的方正 node 来源（仅该来源关闭证书校验）。"""
    async def fetch_pages(session, day):
        return await layoutNodePages(session, _template_url(template, day), r'href="([^"]+\.pdf)"')

    await downloadPdfEdition(d, paper_name, fetch_pages, insecure=True)


async def downloadSichuanDaily(d):
    await downloadImageEdition(d, "四川日报", "scrb", sichuanPages)


async def yunnanDataPages(session, d, origin):
    """云南网数字报（云南日报/春城晚报/民族时报/滇中新区报/云南老年报）：
    period 索引确认当日有效，data.json 给出各版 PDF（缺失时用整版图）与文章标题。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{origin}/period/yearMonthDay.json") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        periods = await resp.json(content_type=None)
    days = {
        day
        for months in (periods or {}).values()
        for entries in (months or {}).values()
        for day in entries or []
    }
    if stamp not in days:
        return None
    data_url = f"{origin}/html/{d.year:04}/{stamp}/data.json"
    async with session.get(data_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in sorted(data or [], key=lambda page: str(page.get("pageNo") or "")):
        resource = page.get("pagePdfPath") or page.get("pageImg")
        if not resource:
            continue
        number = str(page.get("pageNo") or "").strip()
        if number.isdigit():
            number = f"{int(number):02d}"
        name = (page.get("pageName") or "").strip()
        label = " ".join(part for part in (number, name) if part) or "版面"
        titles = []
        for article in page.get("onePageArticleList") or []:
            title = " ".join((article.get("mainTitle") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, urljoin(data_url, resource)))
    return pages or None


async def downloadYunnanPaper(d, paper_name, code, origin):
    await downloadImageEdition(
        d, paper_name, code, lambda session, day: yunnanDataPages(session, day, origin)
    )


async def downloadYunnanDaily(d):
    await downloadYunnanPaper(d, "云南日报", "ynrb", "https://yndaily.yunnan.cn")


async def downloadChunchengEvening(d):
    await downloadYunnanPaper(d, "春城晚报", "ccwb", "https://ccwb.yunnan.cn")


async def downloadMzsb(d):
    await downloadYunnanPaper(d, "民族时报", "mzsb", "https://mzsb.yunnan.cn")


async def downloadDzxqb(d):
    await downloadYunnanPaper(d, "滇中新区报", "dzxqb", "https://dzxqb.yunnan.cn")


async def downloadYnlnb(d):
    await downloadYunnanPaper(d, "云南老年报", "ynlnb", "https://ynlnb.yunnan.cn")


async def ccmappPages(session, d):
    """中国文化报：npaper 页面内嵌每版 PDF 地址（JSON 转义）。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(f"https://npaper.ccmapp.cn/zh-CN/?date={date}") as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    tokens = re.findall(r'"((?:[^"\\]|\\.)*)"', html)
    pages = []
    index = 0
    while index + 1 < len(tokens):
        number, pdf = tokens[index], tokens[index + 1]
        if number.isdigit() and pdf.endswith(".pdf"):
            title = tokens[index + 2] if index + 2 < len(tokens) and not tokens[index + 2].startswith("https") else ""
            if re.fullmatch(r"[A-Za-z-]+", title):
                title = ""
            label = f"{int(number):02d} {title}".strip() if title else f"第{int(number):02d}版"
            pages.append((label, [], pdf.replace("\\u002F", "/")))
            index += 2
        index += 1
    return pages or None


async def downloadCcmedaily(d):
    await downloadPdfEdition(d, "中国文化报", ccmappPages)


async def jjsbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(session, f"https://jjsb.cet.com.cn/zgjjsb/{stamp}/A{{page02}}.pdf", max_misses=4)


async def zjrbPages(session, d):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session, f"https://zjrb.jrzjapp.cn/resfile/{date}/{{page02}}/ZJRB{stamp}{{page02}}.pdf"
    )


async def downloadZhejiangDaily(d):
    await downloadPdfEdition(d, "浙江日报", zjrbPages)


async def taianrbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"http://222.132.157.151:9988/page/1/{d.year:04}-{d.month:02}/{d.day:02}/{{page02}}/{stamp}{{page02}}_pdf.pdf",
    )


async def downloadTaianDaily(d):
    await downloadPdfEdition(d, "泰安日报", taianrbPages)


async def downloadJjsb(d):
    await downloadPdfEdition(d, "中国经济时报", jjsbPages)


async def bjmtgnewsPages(session, d):
    return await probePages(
        session, "https://www.bjmtgnews.com/uploads/paper/2050/pdf/A{page}.pdf"
    )


async def downloadJingxiTimes(d):
    await downloadPdfEdition(d, "京西时报", bjmtgnewsPages)


WENDUNEWS_API = "https://baozhi.wendu.cn/digitalNewspaper/web/layoutCatalog/listByDigitalNewspaperMarkAndPublishTime"


async def wenduPages(session, d, mark):
    payload = {
        "digitalNewspaperMark": mark,
        "publishTime": f"{d.year:04}-{d.month:02}-{d.day:02}",
    }
    async with session.post(WENDUNEWS_API, data=payload) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    entries = data.get("msg") or []
    prefix = data.get("addressPrefix") or ""
    if not entries:
        return None
    pages = []
    for entry in sorted(entries, key=lambda item: int(item.get("editionNum") or 0)):
        pdf = entry.get("pdfPath")
        if not pdf:
            continue
        edition = str(entry.get("edition") or f"{len(pages) + 1:02d}")
        label = (entry.get("editionName") or "").strip()
        title = f"{edition} {label}".strip()
        pages.append((title, [], urljoin(WENDUNEWS_API, prefix + pdf)))
    return pages or None


async def downloadWendu(d, paper_name, mark):
    await downloadPdfEdition(d, paper_name, lambda session, day: wenduPages(session, day, mark))


async def lhrbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"https://www.lhwww.cn/api/h5/epaper/ePaperDetail?targetDate={stamp}"
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    layouts = (data.get("result") or {}).get("layoutList") or []
    pages = []
    for layout in sorted(layouts, key=lambda item: item.get("layoutNo") or 0):
        pdf = layout.get("fileUrl")
        if not pdf:
            continue
        number = layout.get("layoutNo") or len(pages) + 1
        title = (layout.get("layoutTitle") or "").strip()
        articles = [
            article.get("title")
            for article in layout.get("articleDataList") or []
            if article.get("title")
        ]
        pages.append((f"{number:02d} {title}".strip(), articles, pdf))
    return pages or None


async def downloadLianheDaily(d):
    await downloadPdfEdition(d, "联合日报", lhrbPages)


async def wenweipoPages(session, d, book):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = (
        "https://www.wenweipo.com/epaper/api/v1/book/sections"
        f"?bookId={book}&publishDate={stamp}&page=0&size=1000&categoryName="
    )
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    rows = sorted(data.get("data") or [], key=lambda item: item.get("orderNum") or 0)
    # 按 categoryName 分组（保持首次出现顺序），组内按 orderNum。
    category_order = {}
    for row in rows:
        category_order.setdefault((row.get("categoryName") or "").strip(), len(category_order))
    rows.sort(key=lambda row: (
        category_order[(row.get("categoryName") or "").strip()],
        row.get("orderNum") or 0,
    ))

    async def fetchArticles(section_id):
        if not section_id:
            return []
        api = (
            "https://www.wenweipo.com/epaper/api/v1/book/listSectionNewsWithoutFile"
            f"?bookId={book}&publishDate={stamp}&sectionId={section_id}&page=0&size=100"
        )
        try:
            async with session.get(api) as resp:
                if resp.status != 200:
                    return []
                payload = await resp.json(content_type=None)
        except (aiohttp.ClientError, ValueError):
            return []
        titles = []
        for row in sorted(payload.get("data") or [], key=lambda item: item.get("orderNum") or 0):
            title = " ".join((row.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        return titles

    articles = await asyncio.gather(*(fetchArticles(row.get("uuid")) for row in rows))
    pages = []
    for row, news in zip(rows, articles):
        pdf = row.get("path")
        if not pdf:
            continue
        category = (row.get("categoryName") or "").strip()
        section = (row.get("sectionName") or "").strip()
        head, tail = section, ""
        for separator in ("：", ":", " - "):
            if separator in section:
                head, tail = section.split(separator, 1)
                break
        if category and tail.strip() == category:
            section = head.strip()
        elif category and category in section:
            section = section.replace(category, " ").strip()
        title = " ".join(section.replace("：", " ").replace(":", " ").split())
        # 板块作为一级书签、版面作为二级书签（\x1f 分隔）。
        if category and title and title != category:
            title = f"{category}\x1f{title}"
        elif not title:
            title = category
        pages.append((title or f"第{len(pages) + 1:02d}版", news, pdf))
    return pages or None


async def downloadWenweipo(d, paper_name, book):
    await downloadPdfEdition(d, paper_name, lambda session, day: wenweipoPages(session, day, book))


async def qpaperPages(session, d, origin):
    """Qpaper 结构（消费日报、中国电影报）：目录页列出各版，每版一个 PDF。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    index_url = f"{origin}/Html/{date}/Qpaper.html"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    entries = []
    for match in re.finditer(r'href="(Qpaper(?:_\d+)?\.html)"[^>]*>([^<]+)<', html):
        url = urljoin(index_url, match.group(1))
        if url not in [entry[0] for entry in entries]:
            entries.append((url, match.group(2).strip()))
    pages = []
    for url, title in entries:
        async with session.get(url) as resp:
            if resp.status != 200:
                continue
            page_html = await resp.text()
        pdf_match = re.search(r'href="([^"]+\.pdf)"', page_html)
        if pdf_match:
            pages.append((title, [], urljoin(url, pdf_match.group(1))))
    return pages or None


async def hkcdPages(session, d):
    """香港商报：ebook.hkcd.com.hk 方正 PC 版面，PDF 优先、整版图兜底，
    版面标题取 .newslisttit，文章取 .newslist 里的 h3 链接。"""
    base = f"https://ebook.hkcd.com.hk/PC/layout/{d.year:04}{d.month:02}/{d.day:02}"
    first_url = f"{base}/node_A01.html"
    async with session.get(first_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first_html = await resp.text()
    node_urls = []
    for match in re.finditer(r'href="([^"]*node_[^"]+\.html)"', first_html):
        url = urljoin(first_url, match.group(1))
        if url not in node_urls:
            node_urls.append(url)
    if first_url not in node_urls:
        node_urls.insert(0, first_url)
    node_urls.sort(
        key=lambda url: int(re.search(r"node_[A-Za-z]*(\d+)", url).group(1))
        if re.search(r"node_[A-Za-z]*(\d+)", url) else 0
    )

    async def fetchPage(ordinal, url):
        if url == first_url:
            html = first_html
        else:
            async with session.get(url) as resp:
                if resp.status == 404:
                    return None
                resp.raise_for_status()
                html = await resp.text()
        pdfs = []
        for match in re.finditer(r'href="([^"]+/attachment/pdf/[^"]+\.pdf)"', html):
            absolute = urljoin(url, match.group(1))
            if absolute not in pdfs:
                pdfs.append(absolute)
        images = []
        for match in re.finditer(r'src="([^"]+/attachment/images/[^"]+\.jpg)[^"]*"', html):
            absolute = urljoin(url, match.group(1))
            if absolute not in images:
                images.append(absolute)
        pdf = pdfs[ordinal] if ordinal < len(pdfs) else (pdfs[0] if pdfs else None)
        image = images[ordinal] if ordinal < len(images) else (images[0] if images else None)
        if pdf:
            try:
                async with session.head(pdf) as resp:
                    if resp.status != 200:
                        pdf = None
            except aiohttp.ClientError:
                pdf = None
        resource = pdf or image
        if not resource:
            return None
        title_block = re.search(r'<div class="newslisttit">(.*?)</div>', html, re.S)
        title = ""
        if title_block:
            content = title_block.group(1)
            em = re.search(r"<em>(.*?)</em>", content, re.S)
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", em.group(1) if em else content)).split())
        title_match = re.search(r"第\s*([^版]+?)\s*版[：:]\s*(.*)", title)
        if title_match:
            title = f"{title_match.group(1).strip()} {title_match.group(2).strip()}".strip()
        titles = []
        news_block = re.search(r'<div class="newslist">(.*?)</div>', html, re.S)
        if news_block:
            for match in re.finditer(r"<h3>\s*<a[^>]*>(.*?)</a>", news_block.group(1), re.S):
                text = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
                if text and text not in titles:
                    titles.append(text)
        return (title or f"第{ordinal + 1:02d}版", titles, resource)

    pages = await asyncio.gather(*(fetchPage(index, url) for index, url in enumerate(node_urls)))
    return [page for page in pages if page] or None


async def zgxfzPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session, f"https://zxb.ccn.com.cn/paperdata/zxb/{stamp}/edition_{{page02}}.jpg"
    )


RMFYB_BASE = "https://www.rmfyb.com"


async def rmfybIssue(session, d):
    """从当期沿「上一期」回溯到指定日期，返回该期 HTML。"""
    url = f"{RMFYB_BASE}/content/{d.year:04}{d.month:02}/{d.day:02}/node_1.html"
    async with session.get(url, allow_redirects=False) as resp:
        location = resp.headers.get("Location") or ""
        if not location:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            return await resp.text()
    location = urljoin(f"{RMFYB_BASE}/", location)
    for _ in range(40):
        async with session.get(location) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            html = await resp.text()
        match = re.search(r"(\d{4})年(\d{1,2})月(\d{1,2})日", html)
        if not match:
            return None
        issue_date = datetime.date(*map(int, match.groups()))
        if issue_date == d:
            return html
        if issue_date < d:
            return None
        previous = None
        for anchor in re.finditer(r'<a\b[^>]*href="([^"]+)"[^>]*>(.*?)</a>', html, re.S):
            if "上一期" in re.sub(r"<[^>]+>", "", anchor.group(2)):
                previous = anchor.group(1)
                break
        if not previous:
            return None
        location = urljoin(f"{RMFYB_BASE}/", previous)
    return None


async def rmfybPages(session, d):
    html = await rmfybIssue(session, d)
    if html is None:
        return None
    # 版面标题与 PDF 来自右侧「版面目录」，各版文章列表在左侧 bmInfor 中。
    entries = []
    for block in html.split('<div class="directory_item"')[1:]:
        page = re.search(r'href="(/content/[^"]+)"', block)
        title = re.search(r'title="第\s*([^"]+?)\s*版[：:]\s*([^"]*)"', block)
        pdf = re.search(r'href="(https://images\.183read\.cc/[^"]+\.pdf)"', block)
        if not pdf:
            continue
        version = title.group(1).strip() if title else f"{len(entries) + 1:02d}"
        name = title.group(2).strip() if title else ""
        entries.append((
            f"{version} {name}".strip(),
            urljoin(RMFYB_BASE, page.group(1)) if page else None,
            pdf.group(1),
        ))
    if not entries:
        pdfs = []
        for match in re.finditer(r'href="(https://images\.183read\.cc/[^"]+\.pdf)"', html):
            if match.group(1) not in pdfs:
                pdfs.append(match.group(1))
        return [(f"第{index:02d}版", [], pdf) for index, pdf in enumerate(pdfs, 1)] or None

    async def fetchArticles(page_url):
        if page_url is None:
            return []
        async with session.get(page_url) as resp:
            if resp.status != 200:
                return []
            page_html = await resp.text()
        titles = []
        for match in re.finditer(
            r'<li[^>]*data-src="[^"]*article[^"]*"[^>]*>\s*<span>(.*?)</span>', page_html, re.S
        ):
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if title and title not in titles:
                titles.append(title)
        return titles

    articles = await asyncio.gather(*(fetchArticles(page) for _, page, _ in entries))
    return [(label, news, pdf) for (label, _, pdf), news in zip(entries, articles)] or None


async def downloadRmfyb(d):
    await downloadPdfEdition(d, "人民法院报", rmfybPages)


async def jjckbPages(session, d):
    ymd = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"http://dz.jjckb.cn/www/pages/webpage2009/images/1/{d.year:04}-{d.month:02}/{d.day:02}/A{{page02}}/"
        f"{ymd}A{{page02}}_brief.jpg",
        max_misses=4,
    )


async def downloadJjckb(d):
    await downloadImageEdition(d, "经济参考报", "jjckb", jjckbPages)


async def downloadZgxfz(d):
    await downloadImageEdition(d, "中国消费者报", "zgxfz", zgxfzPages)


async def cnpharmPages(session, d):
    return await probePages(
        session,
        f"https://bk.cnpharm.com/zgyyb/{d.year:04}/{d.month:02}/{d.day:02}/{{page02}}.pdf",
    )


async def downloadCnpharm(d):
    await downloadPdfEdition(d, "中国医药报", cnpharmPages)


async def qxbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.post(
        "http://epaper.zgqxb.com.cn/reader/layout/findBmMenu.do", data={"docPubTime": stamp}
    ) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    pages = []
    for entry in data or []:
        pdf = entry.get("PDPATH")
        if not pdf:
            continue
        title = " ".join(part for part in (entry.get("BC"), entry.get("BM")) if part)
        pages.append((title or f"第{len(pages) + 1:02d}版", [], urljoin("http://epaper.zgqxb.com.cn/", pdf)))
    return pages or None


async def downloadQxb(d):
    await downloadPdfEdition(d, "中国气象报", qxbPages)


JJJCB_BASE = "https://jjjcb.ccdi.gov.cn"
# 该站限制访问频次，即使提高了 --threads，也最多按 3 个并发请求处理。
JJJCB_MAX_DOWNLOADS = 3
# 每次请求之间的间隔：目录、详情和 PDF 都串行请求，避免突发流量。
JJJCB_REQUEST_DELAY = 3
JJJCB_MAX_API_BODY = 16 * 1024 * 1024
JJJCB_MAX_PDF_SIZE = 200 * 1024 * 1024
JJJCB_PDF_MAGIC = b"%PDF-"


class JjjcbCookies:
    """WAF 只用 Set-Cookie 维护会话；不依赖 aiohttp 的 cookie jar。

    Cookie 按名称排序后写入请求头，保证多次运行之间请求可复现。
    """

    def __init__(self):
        self.values = {}

    def header(self):
        if not self.values:
            return None
        return "; ".join(
            f"{name}={value}" for name, value in sorted(self.values.items())
        )

    def capture(self, headers):
        for value in headers.getall("Set-Cookie", []):
            parts = value.split(";")
            name, sep, cookie_value = parts[0].partition("=")
            name = name.strip()
            if not sep or not name:
                continue
            # 尊重服务端显式的删除（Max-Age<=0）；只解析这一属性，不执行挑战 JS。
            expired = False
            for attribute in parts[1:]:
                key, attr_sep, attr_value = attribute.strip().partition("=")
                if attr_sep and key.strip().lower() == "max-age":
                    try:
                        expired = int(attr_value.strip()) <= 0
                    except ValueError:
                        expired = False
                    if expired:
                        break
            if expired:
                self.values.pop(name, None)
            else:
                self.values[name] = cookie_value.strip()


def jjjcbIsCaptcha(status, body, location):
    """判断响应是否是 WAF 的验证码/挑战页。"""
    if location:
        lower = location.lower()
        if "captcha" in lower or "seccaptcha" in lower or "error/cc" in lower:
            return True
    text = body[: 16 * 1024].decode("utf-8", "replace").lower()
    return (
        status == 403
        or "seccaptcha" in text
        or "haplat" in text
        or "滑块验证" in text
        or "安全验证" in text
    )


def jjjcbCheckResponse(url, status, body, location):
    if jjjcbIsCaptcha(status, body, location):
        raise RuntimeError(
            f"{url}: 站点返回安全验证/验证码页面。程序不会尝试绕过 WAF；"
            "请在浏览器中按站点提示完成验证后再重试。"
        )
    if status in (420, 429):
        raise RuntimeError(f"{url}: 站点限流（HTTP {status}），请降低请求频率并稍后重试")
    if 300 <= status < 400:
        raise RuntimeError(
            f"{url}: 收到未处理的重定向（HTTP {status}，Location={location or '<missing>'}）"
        )
    if not 200 <= status < 300:
        raise RuntimeError(f"{url}: HTTP 请求失败（{status}）")


async def jjjcbRefreshCookies(session, cookies):
    """获取首页会话 Cookie。

    某些服务端会先以同 URL 的 302 下发会话 Cookie，再要求客户端携带
    Cookie 重访首页。这里仅在该响应确实包含 Set-Cookie 时重试一次；
    不跟随其他重定向，不执行验证码/WAF 挑战，也不进行无限重试。
    """
    url = f"{JJJCB_BASE}/epaper/"
    for attempt in range(2):
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        }
        header = cookies.header()
        if header:
            headers["Cookie"] = header
        async with session.get(
            url, allow_redirects=False, headers=headers
        ) as resp:
            status = resp.status
            location = resp.headers.get("Location")
            has_set_cookie = resp.headers.get("Set-Cookie") is not None
            cookies.capture(resp.headers)
            body = await resp.read()
        # 必须先保存服务端正式下发的 Cookie，再决定是否进行有限重访。
        if status == 302 and attempt == 0 and has_set_cookie and location:
            if urljoin(url, location) == url:
                # 同 URL 302 + Set-Cookie：带新 Cookie 重访首页一次。
                await asyncio.sleep(0.3)
                continue
        jjjcbCheckResponse(url, status, body, location)
        if not body:
            raise RuntimeError(f"{url}: 首页响应为空")
        return
    raise RuntimeError(f"{url}: 首页会话初始化失败；同 URL 重定向重试次数已用尽")


async def jjjcbRequest(session, cookies, method, url, **kwargs):
    """发起单次请求；不自动跟随重定向、不自动重试验证码或限流响应。"""
    headers = dict(kwargs.pop("headers", None) or {})
    header = cookies.header()
    if header:
        headers["Cookie"] = header
    async with session.request(
        method, url, allow_redirects=False, headers=headers, **kwargs
    ) as resp:
        status = resp.status
        location = resp.headers.get("Location")
        content_length = resp.content_length
        cookies.capture(resp.headers)
        # 目录和详情接口只应返回小型 JSON；限制响应体，避免异常页面占用过多内存。
        if content_length is not None and content_length > JJJCB_MAX_API_BODY:
            raise RuntimeError(f"{url}: API 响应超过 16 MiB 限制")
        body = await resp.read()
    if len(body) > JJJCB_MAX_API_BODY:
        raise RuntimeError(f"{url}: API 响应超过 16 MiB 限制")
    jjjcbCheckResponse(url, status, body, location)
    return body


async def jjjcbPages(session, cookies, d):
    """中国纪检监察报：方正 reader 接口，版面 PDF 由 findBmMenu.do 提供。"""
    await jjjcbRefreshCookies(session, cookies)
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    slash = f"{d.year:04}/{d.month:02}/{d.day:02}"
    body = await jjjcbRequest(
        session,
        cookies,
        "POST",
        f"{JJJCB_BASE}/reader/layout/findBmMenu.do",
        data={"docPubTime": stamp},
    )
    # Keep API calls paced as well as PDF downloads to avoid burst traffic.
    await asyncio.sleep(JJJCB_REQUEST_DELAY)
    try:
        menu = json.loads(body)
    except ValueError as error:
        raise RuntimeError(
            "解析中国纪检监察报版面目录 JSON 失败；响应可能不是预期 API 数据"
        ) from error
    if not isinstance(menu, list):
        raise RuntimeError("中国纪检监察报版面目录响应不是 JSON 数组")
    base = f"{JJJCB_BASE}/epaper/"
    rows = []
    for entry in menu:
        pdf = entry.get("PDPATH")
        if not pdf:
            continue
        catalog = 0
        raw_catalog = entry.get("IRCATELOG")
        if isinstance(raw_catalog, str):
            try:
                catalog = int(raw_catalog.strip())
            except ValueError:
                catalog = 0
        elif isinstance(raw_catalog, (int, float)):
            catalog = int(raw_catalog)
        title = " ".join(
            part for part in (f"{catalog:02d}", (entry.get("BM") or "").strip()) if part
        ) or f"第{len(rows) + 1:02d}版"
        detail_body = await jjjcbRequest(
            session,
            cookies,
            "POST",
            f"{JJJCB_BASE}/reader/layout/getBmDetail.do",
            data={"bc": str(catalog), "docpubtime": slash},
        )
        await asyncio.sleep(JJJCB_REQUEST_DELAY)
        try:
            detail = json.loads(detail_body)
        except ValueError as error:
            raise RuntimeError("解析中国纪检监察报版面详情 JSON 失败") from error
        titles = []
        for article in detail if isinstance(detail, list) else []:
            article_title = " ".join(
                re.sub(r"<[^>]+>", " ", unescape(article.get("DOCTITLE") or "")).split()
            )
            if article_title and article_title not in titles:
                titles.append(article_title)
        pdf_url = urljoin(base, pdf)
        parsed = urlparse(pdf_url)
        if parsed.scheme != "https" or parsed.hostname != "jjjcb.ccdi.gov.cn":
            raise RuntimeError(f"版面目录包含非本站 HTTPS PDF 地址，拒绝下载：{pdf_url}")
        variants = entry.get("BM_JPG_URL")
        image = None
        if isinstance(variants, dict):
            image = variants.get("JPPATH_ZT") or variants.get("JPPATH")
        image = image or entry.get("JPPATH")
        image_url = None
        if image:
            candidate = urljoin(base, image)
            parsed_image = urlparse(candidate)
            if parsed_image.scheme == "https" and parsed_image.hostname == "jjjcb.ccdi.gov.cn":
                image_url = candidate
        rows.append((catalog, (title, titles, pdf_url, image_url)))
    rows.sort(key=lambda row: row[0])
    pages = []
    for catalog, link in rows:
        if pages and pages[-1][0] == catalog:
            continue
        pages.append((catalog, link))
    return [link for _, link in pages] or None


async def jjjcbDownloadPdf(session, cookies, url, output_path):
    """流式下载 PDF：先写 .part，校验文件头和长度后再原子改名。"""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "jjjcb.ccdi.gov.cn":
        raise RuntimeError(f"拒绝下载非本站 HTTPS PDF：{url}")
    headers = {
        "User-Agent": BROWSER_USER_AGENT,
        "Accept": "application/pdf,*/*;q=0.8",
    }
    header = cookies.header()
    if header:
        headers["Cookie"] = header
    async with session.get(url, allow_redirects=False, headers=headers) as resp:
        status = resp.status
        location = resp.headers.get("Location")
        content_length = resp.content_length
        content_type = (resp.headers.get("Content-Type") or "").lower()
        cookies.capture(resp.headers)
        if not 200 <= status < 300:
            body = await resp.read()
            jjjcbCheckResponse(url, status, body, location)
            raise RuntimeError(f"{url}: PDF 请求返回非成功状态 {status}")
        if content_type.startswith("text/html") or content_type.startswith(
            "application/json"
        ):
            raise RuntimeError(f"{url}: PDF 地址返回了非 PDF 内容类型：{content_type}")
        if content_length is not None and content_length > JJJCB_MAX_PDF_SIZE:
            raise RuntimeError(
                f"{url}: PDF 超过大小限制（{JJJCB_MAX_PDF_SIZE // 1024 // 1024} MB）"
            )
        temp_path = output_path + ".part"
        if os.path.exists(temp_path):
            os.remove(temp_path)
        try:
            with open(temp_path, "wb") as handle:
                total = 0
                prefix = b""
                while True:
                    chunk = await resp.content.read(DOWNLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    if total + len(chunk) > JJJCB_MAX_PDF_SIZE:
                        raise RuntimeError(f"{url}: PDF 下载超过大小限制")
                    offset = 0
                    if len(prefix) < len(JJJCB_PDF_MAGIC):
                        take = min(len(JJJCB_PDF_MAGIC) - len(prefix), len(chunk))
                        prefix += chunk[:take]
                        offset = take
                        if len(prefix) == len(JJJCB_PDF_MAGIC):
                            if not prefix.startswith(JJJCB_PDF_MAGIC):
                                sample = prefix.decode("utf-8", "replace")
                                raise RuntimeError(
                                    f"{url}: 响应不是 PDF，文件头为 {sample!r}；"
                                    "可能返回了 HTML 或验证页面"
                                )
                            handle.write(prefix)
                            total += len(prefix)
                    if offset < len(chunk):
                        handle.write(chunk[offset:])
                        total += len(chunk) - offset
                if len(prefix) < len(JJJCB_PDF_MAGIC):
                    raise RuntimeError(f"{url}: PDF 响应过短，文件头不完整")
                if total == 0:
                    raise RuntimeError(f"{url}: PDF 响应为空")
                if content_length is not None and content_length != total:
                    raise RuntimeError(
                        f"{url}: PDF 长度不完整，期望 {content_length} 字节，实际 {total} 字节"
                    )
            os.replace(temp_path, output_path)
            return total
        except BaseException:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            raise


async def jjjcbDownloadImage(session, cookies, url, output_path):
    """下载整版图并转换为单页 PDF。

    WAF 会先以同 URL 的 302 下发 Cookie；带新 Cookie 重访一次。
    不执行挑战脚本、不跟随其他重定向。
    """
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "jjjcb.ccdi.gov.cn":
        raise RuntimeError(f"拒绝下载非本站 HTTPS 图片：{url}")
    headers = {
        "User-Agent": BROWSER_USER_AGENT,
        "Accept": "image/*,*/*;q=0.8",
    }
    for attempt in range(2):
        header = cookies.header()
        if header:
            headers["Cookie"] = header
        async with session.get(url, allow_redirects=False, headers=headers) as resp:
            status = resp.status
            location = resp.headers.get("Location")
            content_type = (resp.headers.get("Content-Type") or "").lower()
            cookies.capture(resp.headers)
            body = await resp.read()
        if (
            attempt == 0
            and 300 <= status < 400
            and location
            and urljoin(url, location) == url
        ):
            await asyncio.sleep(0.3)
            continue
        jjjcbCheckResponse(url, status, body, location)
        if not body.startswith(b"\xff\xd8") and not body.startswith(b"\x89PNG"):
            raise RuntimeError(f"{url}: 响应不是图片（Content-Type={content_type}）")
        pdf = image_to_pdf(body)
        with open(output_path, "wb") as handle:
            handle.write(pdf)
        return len(pdf)
    raise RuntimeError(f"{url}: 图片会话初始化失败")


async def downloadJjjcb(d):
    print(
        f"中国纪检监察报限制访问频次：下载线程数最多为 {JJJCB_MAX_DOWNLOADS}"
        f"（当前配置 {MAX_CONCURRENT_DOWNLOADS}，逐版下载）"
    )
    async with aiohttp.ClientSession(
        headers={"User-Agent": BROWSER_USER_AGENT}, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        cookies = JjjcbCookies()
        day, pages = await _recentPages(
            "中国纪检监察报", lambda day: jjjcbPages(session, cookies, day), d
        )
        day_dir = _dateDir(day)
        downloads = os.path.join(day_dir, "downloads")
        os.makedirs(downloads, exist_ok=True)
        for title, _, pdf_url, image_url in pages:
            print(title, pdf_url or image_url)
        files = []
        failed = []
        for index, (title, titles, pdf_url, image_url) in enumerate(pages):
            name = urlparse(pdf_url).path.rsplit("/", 1)[-1] or "page.pdf"
            # URL 路径段不直接作为文件名，避免特殊字符或路径分隔符影响本地路径。
            safe_name = "".join(
                ch
                if ch.isascii() and (ch.isalnum() or ch in ".-_")
                else "_"
                for ch in name
            )
            path = os.path.join(downloads, f"{index + 1:02d}_{safe_name}")
            source_url = pdf_url
            size = None
            try:
                size = await jjjcbDownloadPdf(session, cookies, pdf_url, path)
            except Exception as error:
                if image_url:
                    print(f"PDF 不可用（{error}），改用版面图 {image_url}")
                else:
                    print(f"Failed to download {pdf_url}: {error}")
                    failed.append(title)
            if size is None and image_url:
                source_url = image_url
                try:
                    size = await jjjcbDownloadImage(session, cookies, image_url, path)
                except Exception as error:
                    print(f"Failed to download {image_url}: {error}")
                    failed.append(title)
            if size is not None:
                print(f"Successfully downloaded {source_url} ({size} bytes) to {path}")
                files.append((title, titles, path))
            await asyncio.sleep(JJJCB_REQUEST_DELAY)
        if not files:
            raise RuntimeError("中国纪检监察报：所有版面下载失败")
        if failed:
            print(f"警告: {len(failed)} 个版面下载失败：{'、'.join(failed)}")
        await mergeFiles(os.path.join(day_dir, _editionPdf("中国纪检监察报", day)), files)


async def h3ClassPages(session, url):
    """方正 h3.h3Class + ul.ulClass 版面页：版名、每版 PDF 与文章标题。"""
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    for block in re.finditer(
        r'<h3 class="h3Class" data-pdfUrl="([^"]+)">.*?(\d+[A-Za-z]*)版：([^<]*).*?</h3>\s*'
        r'<ul[^>]*>(.*?)</ul>',
        html,
        re.S,
    ):
        pdf, number, name, body = block.groups()
        titles = []
        for anchor in re.finditer(
            r'<a\b[^>]*href="[^"]*content/[^"]*"[^>]*>(.*?)</a>', body, re.S
        ):
            title = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        pages.append((f"{number} {name.strip()}", titles, pdf))
    return pages or None


async def downloadCcwb(d):
    await downloadPdfEdition(d, "长春晚报", lambda session, day: ccrbPages(session, day, "ccwb", "B"))


async def ccrbPages(session, d, paper="ccrb", suffix=""):
    """长春日报/长春晚报：单页列出全部版面的 PDF 与文章标题（晚报版面名带 B 后缀）。"""
    url = (
        f"https://epaper.changchunews.cn/{paper}/column/"
        f"{d.year:04}{d.month:02}/{d.day:02}/col01{suffix}.html"
    )
    return await h3ClassPages(session, url)


async def suizhouPages(session, d):
    """随州日报：col01 页列出全部版面的 PDF 与文章标题。"""
    return await h3ClassPages(session, f"https://epaper.suiw.cn/column/{d.year:04}{d.month:02}/{d.day:02}/col01.html")


async def downloadSuizhou(d):
    await downloadPdfEdition(d, "随州日报", lambda session, day: suizhouPages(session, day))


async def downloadCcrb(d):
    await downloadPdfEdition(d, "长春日报", ccrbPages)


CDRB_API = "https://epaperprod.cdrb.com.cn/epaper_data_server/api/tourist/article/"


async def _cdrbJson(session, endpoint, params):
    async with session.get(f"{CDRB_API}{endpoint}", params=params) as resp:
        if resp.status != 200:
            return None
        payload = await resp.json(content_type=None)
    if (payload or {}).get("code") != 200:
        return None
    return payload.get("data")


async def cdrbPages(session, d):
    """成都日报:游客接口返回每版高清整版图(edition_cover)与文章标题。"""
    params = {"year": f"{d.year:04}", "month": f"{d.month:02}", "day": f"{d.day:02}"}
    editions = await _cdrbJson(session, "findEdition", {**params, "tel": ""})
    if not editions:
        return None
    pages = []
    for edition in editions:
        image = edition.get("edition_cover")
        if not image:
            continue
        number = str(edition.get("edition_no") or f"{len(pages) + 1:02d}")
        name = (edition.get("edition_name") or "").strip()
        titles = []
        articles = await _cdrbJson(
            session, "findArticleList", {**params, "edition_no": number, "tel": ""}
        )
        for article in articles or []:
            title = " ".join((article.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((f"{number} {name}".strip(), titles, image))
    return pages or None


async def downloadCdrb(d):
    await downloadImageEdition(d, "成都日报", "cdrb", cdrbPages)


async def zgsbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await bzPlatformPages(
        session,
        d,
        "https://paper.zgswcn.com",
        fallback=(
            "https://paper.zgswcn.com/dataFile/batch/zgsb/bz/20240701/"
            f"%E4%B8%AD%E5%9B%BD%E5%95%86%E6%8A%A5/{stamp}/{stamp}{{page02}}.pdf"
        ),
    )


async def downloadZgsb(d):
    await downloadPdfEdition(d, "中国商报", zgsbPages)


async def zscqbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        "https://sz.iprchn.com/dataFile/batch/zsb/bz/20240101/"
        f"%E4%B8%AD%E5%9B%BD%E7%9F%A5%E8%AF%86%E4%BA%A7%E6%9D%83%E6%8A%A5/{stamp}/{stamp}{{page02}}.pdf",
    )


async def downloadZscqb(d):
    await downloadPdfEdition(d, "中国知识产权报", zscqbPages)


ZGXXB_INDEX = "https://www.stats.gov.cn/zs/tjwh/tjkw/tjqk/zgxxb/"


async def zgxxbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(ZGXXB_INDEX) as resp:
        resp.raise_for_status()
        index_html = await resp.text()
    target = None
    for match in re.finditer(r'href="(\./\d{6}/t(\d{8})_\d+\.html)"', index_html):
        if match.group(2) == stamp:
            target = urljoin(ZGXXB_INDEX, match.group(1))
            break
    if target is None:
        return None
    async with session.get(target) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        page_html = await resp.text()
    images = []
    for match in re.finditer(r'src="(\./W\d+_ORIGIN\.jpg)"', page_html):
        if match.group(1) not in images:
            images.append(match.group(1))
    return [(f"第{index:02d}版", [], urljoin(target, name)) for index, name in enumerate(images, 1)] or None


async def downloadZgxxb(d):
    await downloadImageEdition(d, "中国信息报", "zgxxb", zgxxbPages)


async def zgsybPages(session, d):
    """中国石油报：版面页内嵌 epaperObject，给出各版整版图、版名与文章标题。"""
    url = f"https://epaper.cnpc.com.cn/zgsyb/{d.year:04}-{d.month:02}/{d.day:02}/"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = (await resp.read()).decode("gb18030", errors="replace")
    match = re.search(r"var epaperObject\s*=\s*(\{.*?\});", html, re.S)
    if not match:
        return None
    try:
        data = json.loads(match.group(1))
    except ValueError:
        return None
    pages = []
    for key, page in data.items():
        if not key.startswith("page_"):
            continue
        image = page.get("img_url")
        if not image:
            continue
        number = (page.get("board_num") or "").strip()
        name = (page.get("alias") or "").strip()
        label = " ".join(part for part in (number, name) if part) or "版面"
        titles = []
        for article in page.get("data") or []:
            title = " ".join((article.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, urljoin(url, f"res/{image}")))
    return pages or None


async def downloadZgsyb(d):
    await downloadImageEdition(d, "中国石油报", "zgsyb", zgsybPages)


SINOPEC_BASE = "http://enews.sinopecnews.com.cn"


async def sinopecPages(session, d):
    """中国石化报：头版是 node_2，逐版探测，每版一张整版图。"""
    base = f"{SINOPEC_BASE}/zgshb/html/{d.year:04}-{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(2, 101):
        url = f"{base}/node_{number}.htm"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        image = re.search(r'src=["\']?([^"\' >]*images/[^"\' >]+\.jpg)', html)
        if not image:
            continue
        pages.append((f"第{number - 1:02d}版", [], urljoin(url, image.group(1))))
    return pages or None


async def downloadSinopec(d):
    await downloadImageEdition(d, "中国石化报", "zgshb", sinopecPages)


SHEHUI_BASE = "https://epaper.shehuiwang.cn"


async def shehuiPages(session, d):
    """中国社会报：pub_index 跳到头版，版面页 stage4 列出全天版面，每版一张整版图。"""
    index = f"{SHEHUI_BASE}/epaper/zgshb/{d.year:04}/{d.month:02}/{d.day:02}/pub_index.html"
    async with session.get(index) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    refresh = re.search(r'URL=([^" >]+)', html)
    if not refresh:
        return None
    first_url = urljoin(index, refresh.group(1))
    async with session.get(first_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first_html = await resp.text()
    select = re.search(r'<select id="stage4".*?</select>', first_html, re.S)
    if not select:
        return None
    pages = []
    for match in re.finditer(r'<option[^>]*value="([^"]+\.shtml)"', select.group(0)):
        url = urljoin(first_url, match.group(1))
        page_dir, page_file = url.rsplit("/", 1)
        page_id = page_file.removesuffix(".shtml")
        code = page_dir.rsplit("/", 1)[-1]
        pages.append((f"第{code}版", [], f"{page_dir}/s_{page_id}_B.jpg"))
    return pages or None


async def downloadShehui(d):
    await downloadImageEdition(d, "中国社会报", "zgshb_sh", shehuiPages)


XXSB_BASE = "https://epaper.xxsb.com"


async def xxsbPages(session, d):
    """信息时报：头版列出全天版面，每版一张 bmtp 整版图。"""
    ym = f"{d.year:04}-{d.month:02}"
    day = f"{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    index = f"{XXSB_BASE}/html/node/{ym}/{day}/A1.html"
    async with session.get(index) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    editions = []
    for match in re.finditer(
        rf'<a[^>]+href="/html/node/{ym}/{day}/([A-Z]\d+)\.html"[^>]*>([^<]*)</a>', html
    ):
        code = match.group(1)
        if any(code == existing for existing, _ in editions):
            continue
        label = re.sub(rf"^{code}[：:]\s*", "", match.group(2).strip())
        editions.append((code, label))
    pages = []
    for code, label in editions:
        title = f"{code}版" + (f" {label}" if label else "")
        pages.append((title, [], f"{XXSB_BASE}/dzbimg/bmtp/{ym}/{day}/{code}/{stamp}{code}.jpg"))
    return pages or None


async def downloadXxsb(d):
    await downloadImageEdition(d, "信息时报", "xxsb_gz", xxsbPages)


THAI_BASE = "https://www.jcnews.com.cn"


async def thaiPages(session, d, cache):
    """太行日报：主页 → 数字报列表（按日期）→ 期次页（各版整版图）。"""
    if "listing" not in cache:
        async with session.get(f"{THAI_BASE}/") as resp:
            resp.raise_for_status()
            home = await resp.text()
        list_link = re.search(
            r'href="(https://www\.jcnews\.com\.cn/jinchengMini/site/[^"]+)"[^>]*>\s*(?:<span>)?太行日报数字报',
            home,
        )
        if not list_link:
            return None
        async with session.get(list_link.group(1)) as resp:
            resp.raise_for_status()
            cache["listing"] = await resp.text()
    listing = cache["listing"]
    wanted = f"{d.year:04}-{d.month:02}-{d.day:02}"
    story = None
    for match in re.finditer(
        r'data-id="(\d+)"[^>]*>\s*<span[^>]*title="(\d{4})-(\d{1,2})-(\d{1,2})《太行日报》电子版"',
        listing,
    ):
        date = f"{int(match.group(2)):04d}-{int(match.group(3)):02d}-{int(match.group(4)):02d}"
        if date == wanted:
            story = match.group(1)
            break
    if story is None:
        return None
    async with session.get(f"{THAI_BASE}/jinchengMini/site/content/{story}.html") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    for match in re.finditer(
        r'<img[^>]+src="([^"]+)"[^>]*assetid="[^"]*"[^>]*medianame="([^"]*)"', html
    ):
        image, media = match.groups()
        number = re.search(r"(\d+)\.jpg$", media)
        label = f"第{int(number.group(1)):02d}版" if number else f"第{len(pages) + 1:02d}版"
        pages.append((label, [], image))
    return pages or None


async def downloadThai(d):
    cache = {}
    await downloadImageEdition(
        d, "太行日报", "thai", lambda session, day: thaiPages(session, day, cache)
    )


async def luliangPages(session, d, paper):
    """吕梁日报/晚报：版面页 l1…lN 互链，每版一个带哈希文件名的 PDF。"""
    base = f"https://www.sxllnews.cn/{paper}/pc/col/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"{base}/l{number}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, pdf.group(1))))
    return pages or None


async def downloadLuliang(d, paper, name, prefix):
    await downloadImageEdition(
        d, name, prefix, lambda session, day: luliangPages(session, day, paper)
    )


async def eedsPages(session, d):
    """鄂尔多斯日报：逐版探测；附件 PDF 实际在 rbpaper/pc/attachment 下。"""
    base = f"https://nxw.org.cn/paper/ordosnews/rbpaper/pc/layout/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="([^"]+attachment/[^"]+\.pdf)"', html)
        if not pdf:
            continue
        resource = urljoin(url, pdf.group(1)).replace(
            "/rbpaper/attachment/", "/rbpaper/pc/attachment/", 1
        )
        pages.append((f"第{number:02d}版", [], resource))
    return pages or None


async def downloadEeds(d):
    await downloadImageEdition(d, "鄂尔多斯日报", "eeds", eedsPages)


async def bdcbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(session, f"https://ep.bdcb.cn/xml/{stamp}/page_{{page02}}.jpg")


async def downloadBdcb(d):
    await downloadImageEdition(d, "半岛晨报", "bdcb", bdcbPages)


HSB_BASE = "http://ehsb.hspress.net"


async def hsbPages(session, d):
    """华商报：A 叠版面页列出全天版面；b_page 为缩略图，page 为高清整版图。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    first_url = f"{HSB_BASE}/shtml/hsb/{stamp}/vA1.shtml"
    async with session.get(first_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first = await resp.text()
    editions = []
    for match in re.finditer(r'href="(/shtml/hsb/\d+/v[A-Z]\d+\.shtml)"', first):
        url = urljoin(HSB_BASE, match.group(1))
        if url not in editions:
            editions.append(url)
    pages = []
    for url in editions:
        if url == first_url:
            html = first
        else:
            async with session.get(url) as resp:
                if resp.status == 404:
                    continue
                resp.raise_for_status()
                html = await resp.text()
        image = re.search(r'src="(/paperdata/[^"]+?)b_page_([^"]+\.jpg)"', html)
        title = re.search(r"第([A-Z]\d+)版[：:]\s*([^<]*)", html)
        if not image:
            continue
        full = f"{image.group(1)}page_{image.group(2)}"
        label = f"第{title.group(1)}版" if title else f"第{len(pages) + 1:02d}版"
        if title and title.group(2).strip():
            label += f" {title.group(2).strip()}"
        pages.append((label, [], urljoin(HSB_BASE, full)))
    return pages or None


async def downloadHsb(d):
    await downloadImageEdition(d, "华商报", "hsb", hsbPages)


FY_BASE = "https://epaper.fyxw.com.cn"


async def fuyangPages(session, d, paper):
    """阜阳日报/颍州晚报：每版 PDF 为 xml/{paper}/{stamp}/{paper}_{Y}_{M}_{D} {N}.pdf，逐版探测。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    name = f"{paper}_{d.year}_{d.month}_{d.day}"
    pages = []
    for number in range(1, 101):
        url = f"{FY_BASE}/epaper/xml/{paper}/{stamp}/{name}%20{number}.pdf"
        async with session.get(url, headers={"Range": "bytes=0-0"}) as resp:
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if resp.status not in (200, 206) or not content_type.startswith("application/pdf"):
                break
            await resp.content.read(1)
        pages.append((f"第{number:02d}版", [], url))
    return pages or None


async def downloadFuyang(d, paper, name, prefix):
    await downloadPdfEdition(
        d, name, lambda session, day: fuyangPages(session, day, paper)
    )


JGSB_BASE = "http://szb.jgsdaily.com:9999/epaper/jgsb/html"


async def jgsbPages(session, d):
    """井冈山报：版面索引 boardpicurl.htm 列出各版，整版图为 images/back.jpg。"""
    base = f"{JGSB_BASE}/{d.year:04}/{d.month:02}/{d.day:02}"
    async with session.get(f"{base}/boardpicurl.htm") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        board = (await resp.read()).decode("gb18030", errors="replace")
    numbers = sorted({int(number) for number in re.findall(r"(\d+)/default\.htm", board)})
    return [(f"第{number:02d}版", [], f"{base}/{number:02d}/images/back.jpg") for number in numbers] or None


async def downloadJgsb(d):
    await downloadImageEdition(d, "井冈山报", "jgsb", jgsbPages)


FZRB_BASE = "https://ipaper.zgfznews.com"


async def fzrbPages(session, d):
    """抚州日报：静态目录 assets/bz/{stamp}/ 列出各版 jpg 与 _h.pdf，优先 PDF。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"{FZRB_BASE}/assets/bz/{stamp}/"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pdfs = {}
    images = {}
    for match in re.finditer(r'href="([^"]+)"', html):
        name = match.group(1)
        page = re.match(r"FZRB(\d+)B", name)
        if not page:
            continue
        number = int(page.group(1))
        if name.endswith("_h.pdf"):
            pdfs.setdefault(number, name)
        elif name.endswith((".jpg", ".jpeg")) and "_S." not in name:
            images.setdefault(number, name)
    pages = []
    for number in sorted(set(pdfs) | set(images)):
        resource = pdfs.get(number) or images.get(number)
        if not resource:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, resource)))
    return pages or None


async def downloadFzrb(d):
    await downloadImageEdition(d, "抚州日报", "fzrb_jx", fzrbPages)


XY_NEWS_API = "https://ra.newsxy.com/epaper/getLayouts"


async def xyrbJxPages(session, d):
    """新余日报：getLayouts 接口给出各版版名、整版图和原版 PDF。"""
    async with session.get(
        XY_NEWS_API, params={"id": 1, "date": f"{d.year:04}-{d.month:02}-{d.day:02}"}
    ) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    layouts = (data or {}).get("layouts") or []
    pages = []
    for layout in layouts:
        pdf = (layout.get("extField") or {}).get("pdfUrl")
        resource = pdf or layout.get("imageUrl")
        if not resource:
            continue
        label = " ".join(str(layout.get("layoutName") or "").split())
        label = re.sub(r"^第(\d+)版[：:]\s*", lambda match: f"{int(match.group(1)):02d} ", label)
        pages.append((label or f"第{len(pages) + 1:02d}版", [], resource))
    return pages or None


async def downloadXyrbJx(d):
    await downloadPdfEdition(d, "新余日报", xyrbJxPages)


async def jjrbPages(session, d):
    """九江日报：日期页列出各版，PDF 按 JJRB_{stamp}_{版}_{版}C.files/…pdf 命名。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = (
        f"https://jjrb.jjxw.cn/publish/jjrb146/html/"
        f"{d.year:04}-{d.month:02}/{d.day:02}/index.html"
    )
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    seen = set()
    for match in re.finditer(r"第(A\d+)版[：:]\s*([^<\n\"]*)", html):
        code, name = match.group(1), match.group(2).strip()
        if code in seen:
            continue
        seen.add(code)
        name = re.sub(r"第\d+期$", "", name).strip()
        pdf = (
            f"https://jjrb.jjxw.cn/package/1/{stamp}//{stamp}/"
            f"JJRB_{stamp}_{code}_{code}C.files/JJRB_{stamp}_{code}_{code}C.pdf"
        )
        pages.append((f"第{code}版" + (f" {name}" if name else ""), [], pdf))
    return pages or None


async def downloadJjrb(d):
    await downloadImageEdition(d, "九江日报", "jjrb_jiu", jjrbPages)


async def yongzhouPages(session, d):
    """永州日报：日期页 Qpaper.html 按版面顺序列出整版图（mappaper_image）。"""
    url = f"http://paper.0746news.com/Html/{d.year:04}-{d.month:02}-{d.day:02}/Qpaper.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text(errors="replace")
    pages = []
    seen = set()
    for match in re.finditer(
        r'<img[^>]+src="([^"]+)"[^>]+title="第([^:："]+)版[：:]\s*([^"]*)"', html
    ):
        image, _, name = match.groups()
        absolute = urljoin(url, image)
        if absolute in seen:
            continue
        seen.add(absolute)
        label = f"第{len(pages) + 1:02d}版"
        if name.strip():
            label += f" {name.strip()}"
        pages.append((label, [], absolute))
    return pages or None


async def downloadYongzhou(d):
    await downloadImageEdition(d, "永州日报", "yzrb_yong", yongzhouPages)


async def qdnrbPages(session, d):
    """黔东南日报：逐版探测 lNN.html，每版一个 PDF。"""
    base = f"http://dzb.qdnrbs.cn/szb/pc/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/l{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, pdf.group(1))))
    return pages or None


async def downloadQdnrb(d):
    await downloadImageEdition(d, "黔东南日报", "qdnrb", qdnrbPages)


async def glrbPages(session, d):
    """果洛报：版面页按顺序列出全天整版图。"""
    url = f"http://epaper.glzrmtzx.cn/app_epaper/{d.year:04}-{d.month:02}/{d.day:02}/node_1.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    images = []
    for match in re.finditer(r'src="([^"]+\.jpg)"', html):
        image = urljoin(url, match.group(1))
        if image not in images:
            images.append(image)
    return [(f"第{index:02d}版", [], image) for index, image in enumerate(images, 1)] or None


async def downloadGlrb(d):
    await downloadImageEdition(d, "果洛报", "glb_qh", glrbPages)


HS_API = "http://szb.yiitai.com/api"


async def hengshuiPages(session, d, access):
    """衡水日报/晚报：接口给出各版 PDF、版名与文章标题。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(
        f"{HS_API}/tablePageController/getTablePageList",
        params={"pageDate": date, "accessName": access},
    ) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    rows = (data or {}).get("list") or []
    if not rows:
        return None
    pages = []
    for index, row in enumerate(rows, 1):
        number = f"{index:02d}"
        directory = (
            f"http://szb.yiitai.com/upload/{access}/{access}/"
            f"{d.year:04}/{d.month:02}/{d.day:02}/{number}"
        )
        pdf_name = (row.get("pdfFile") or "").strip()
        resource = (
            f"{directory}/{pdf_name}" if pdf_name else f"{directory}/{row.get('originalFile')}"
        )
        titles = []
        async with session.get(
            f"{HS_API}/tableNewsController/getTableNewsList",
            params={"ids": row.get("id"), "accessName": access},
        ) as resp:
            news = await resp.json(content_type=None)
        for item in (news or {}).get("list") or []:
            title = " ".join((item.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        name = (row.get("pageName") or "").strip()
        pages.append((f"{number} {name}".strip(), titles, resource))
    return pages or None


async def downloadHengshui(d, access, name, prefix):
    await downloadPdfEdition(
        d, name, lambda session, day: hengshuiPages(session, day, access)
    )


ZGM_BASE = "http://pdf.zgm.cn"


async def zigongPages(session, d):
    """自贡日报：pdf.php 接口给出各版 PDF。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{ZGM_BASE}/pdf.php", params={"date": stamp}) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    if not isinstance(data, list):
        return None
    pages = []
    for row in data:
        file = row.get("file")
        if not file:
            continue
        title = " ".join((row.get("title") or "").split())
        pages.append((title or f"第{len(pages) + 1:02d}版", [], f"{ZGM_BASE}/data/{d.year}/{stamp}/{file}"))
    return pages or None


async def downloadZigong(d):
    await downloadPdfEdition(d, "自贡日报", zigongPages)


async def changdePages(session, d, paper):
    """常德日报/晚报：逐版探测 node_A{NN}.html，每版一张整版图（.jpg.1）。"""
    base = f"http://{paper}.cdyee.com/pc/column/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/node_A{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        title = re.search(rf"第A{number:02d}版[：:]\s*([^<\n]*)", html)
        label = f"第A{number:02d}版"
        if title and title.group(1).strip():
            label += f" {title.group(1).strip()}"
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if pdf:
            pages.append((label, [], urljoin(url, pdf.group(1))))
            continue
        image = None
        for match in re.finditer(r'src="([^"]+\.jpg)[^"]*"', html):
            candidate = urljoin(url, match.group(1))
            if "/pic/" in candidate:
                image = candidate
                break
        if image:
            pages.append((label, [], image))
    return pages or None


async def downloadChangde(d, paper, name, prefix):
    await downloadImageEdition(
        d, name, prefix, lambda session, day: changdePages(session, day, paper)
    )


async def yiyangPages(session, d):
    """益阳日报：日期页列出各版，整版图为 page_A{NN}.jpg。"""
    base = f"https://epaper.yyrb.cn/{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{base}/") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    numbers = sorted({int(match.group(1)) for match in re.finditer(r"A(\d{2})\.html", html)})
    if not numbers:
        return None
    return [
        (f"第A{number:02d}版", [], f"{base}/page_A{number:02d}.jpg")
        for number in numbers
    ]


async def downloadYiyang(d):
    await downloadImageEdition(d, "益阳日报", "yyrb", yiyangPages)


LUOYANG_BASE = "https://lyrb.lyd.com.cn"


async def luoyangPages(session, d):
    """洛阳日报：period.xml 确认日期；PDF 为 images2/1/{ym}/{dd}/{NNN}/{stamp}{NNN}_pdf.pdf。"""
    ym = f"{d.year:04}-{d.month:02}"
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{LUOYANG_BASE}/html2/{ym}/period.xml") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        xml = await resp.text()
    if not re.search(rf"<period_name>\s*{re.escape(date)}\s*</period_name>", xml):
        return None
    names = {}
    async with session.get(f"{LUOYANG_BASE}/html2/{ym}/{d.day:02}/node_3.htm") as resp:
        if resp.status == 200:
            html = await resp.text()
            for match in re.finditer(r"第(\d+)版[：:]\s*([^<\n]*)", html):
                names.setdefault(int(match.group(1)), match.group(2).strip())
    pages = []
    misses = 0
    for number in range(1, 101):
        pdf = (
            f"{LUOYANG_BASE}/images2/1/{ym}/{d.day:02}/{number:03d}/"
            f"{stamp}{number:03d}_pdf.pdf"
        )
        async with session.get(pdf, headers={"Range": "bytes=0-0"}) as resp:
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if resp.status not in (200, 206) or not content_type.startswith("application/pdf"):
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            await resp.content.read(1)
        label = f"第{number:03d}版"
        if names.get(number):
            label += f" {names[number]}"
        pages.append((label, [], pdf))
    return pages or None


async def downloadLuoyang(d):
    await downloadPdfEdition(d, "洛阳日报", luoyangPages)


AQ_BASE = "https://aqdzb.anqingnews.cn"


async def anqingPages(session, d, newspaper_id, code):
    """安庆日报/晚报：getIssueByMonth 定位期次，版面页列出各版 PDF（需会话 Cookie）。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.post(
        f"{AQ_BASE}/epaper/read.do?m=getIssueByMonth",
        data={"newspaperId": newspaper_id, "date": date},
    ) as resp:
        if resp.status != 200:
            return None
        payload = await resp.json(content_type=None)
    path = next(
        (
            row.get("path")
            for row in (payload or {}).get("data") or []
            if row.get("idateDisp") == date
        ),
        None,
    )
    if not path:
        return None
    async with session.get(urljoin(f"{AQ_BASE}/", path.lstrip("/"))) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    names = []
    for match in re.finditer(r"第([A-Z]?\d+)版[：:]\s*([^<]*)", html):
        label = f"第{match.group(1)}版"
        if match.group(2).strip():
            label += f" {match.group(2).strip()}"
        if label not in names:
            names.append(label)
    pdfs = []
    for match in re.finditer(rf'href="([^"]*xml/{code}/{stamp}/[^"]+\.pdf)"', html):
        url = urljoin(f"{AQ_BASE}/", match.group(1))
        if url not in pdfs:
            pdfs.append(url)
    return [
        (names[index] if index < len(names) else f"第{index + 1:02d}版", [], pdf)
        for index, pdf in enumerate(pdfs)
    ] or None


async def downloadAnqing(d, newspaper_id, code, name, prefix):
    # PDF 需要 read.do 页面的会话 Cookie。
    async with aiohttp.ClientSession(
        headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True
    ) as session:
        day, pages = await _recentPages(
            name, lambda day: anqingPages(session, day, newspaper_id, code), d
        )
        cookie = "; ".join(f"{item.key}={item.value}" for item in session.cookie_jar)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await download_all_files(
        [page[2] for page in pages],
        [page[0] for page in pages],
        [page[1] for page in pages],
        day_dir,
        headers={"Cookie": cookie},
    )
    await mergeFiles(os.path.join(day_dir, _editionPdf(name, day)), files)


QQHR_API = "https://kanqi.qqhrnews.com/press/api"


async def qqhrPages(session, d, press_id):
    """齐齐哈尔日报/鹤城晚报：getPageMobile 接口按日期给出各版整版图。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(
        f"{QQHR_API}/getPageMobile", params={"press_id": press_id, "periods": date}
    ) as resp:
        if resp.status != 200:
            return None
        payload = await resp.json(content_type=None)
    data = (payload or {}).get("data") or {}
    if data.get("periods") != date:
        return None
    pages = []
    for row in sorted(data.get("page") or [], key=lambda entry: -int(entry.get("sort") or 0)):
        image = row.get("all_path") or row.get("path")
        if not image:
            continue
        number = re.search(r"(\d+)$", (row.get("name") or "").strip())
        label = f"第{int(number.group(1)):02d}版" if number else f"第{len(pages) + 1:02d}版"
        pages.append((label, [], image))
    return pages or None


async def downloadQqhr(d, press_id, name, prefix):
    await downloadImageEdition(
        d, name, prefix, lambda session, day: qqhrPages(session, day, press_id)
    )


async def bayannaoerPages(session, d, access):
    """巴彦淖尔日报/晚报：日期索引列出各版，每版页给出 PDF（或整版图）。"""
    base = f"https://{access}.bynesrmtzx.cn"
    index = f"{base}/column/{d.year:04}{d.month:02}/{d.day:02}/index.html"
    async with session.get(index) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    editions = []
    for match in re.finditer(r'<a href="(col\d+\.html)"[^>]*>(.*?)</a>', html, re.S):
        title = re.search(r"第(\d+)版\s*([^<]*)", match.group(2))
        if not title:
            continue
        label = f"第{int(title.group(1)):02d}版"
        if title.group(2).strip():
            label += f" {title.group(2).strip()}"
        editions.append((match.group(1), label))
    pages = []
    for href, label in editions:
        url = urljoin(index, href)
        async with session.get(url) as resp:
            if resp.status == 404:
                continue
            resp.raise_for_status()
            page_html = await resp.text()
        pdf = re.search(r'data-pdfUrl="([^"]+)"', page_html)
        image = re.search(r'src="(https://[^"]+/pic/[^"]+\.jpg)"', page_html)
        resource = (pdf.group(1) if pdf else None) or (image.group(1) if image else None)
        if not resource:
            continue
        pages.append((label, [], urljoin(url, resource)))
    return pages or None


async def downloadBayannaoer(d, access, name, prefix):
    await downloadImageEdition(
        d, name, prefix, lambda session, day: bayannaoerPages(session, day, access)
    )


async def chenzhouPages(session, d):
    """郴州日报：版面页按顺序列出各版 PDF，实际文件在 html/att 下。"""
    url = f"https://e.czxww.cn/html/{d.year:04}{d.month:02}/{d.day:02}/node_A01.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pdfs = []
    for match in re.finditer(r'href="([^"]+\.pdf)"', html):
        resolved = urljoin(url, match.group(1))
        if resolved not in pdfs:
            pdfs.append(resolved)
    return [(f"第{index:02d}版", [], pdf) for index, pdf in enumerate(pdfs, 1)] or None


async def downloadChenzhou(d):
    await downloadPdfEdition(d, "郴州日报", chenzhouPages)


async def zuojiangPages(session, d):
    """左江日报：逐版探测 node_N.html，附件 PDF 在 pc/att 下。"""
    base = f"http://szb.gxcznews.com.cn:8088/pc/column/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/node_{number}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, pdf.group(1))))
    return pages or None


async def downloadZuojiang(d):
    await downloadPdfEdition(d, "左江日报", zuojiangPages)


async def mzrbPages(session, d):
    """梅州日报：头版是 node_2，逐版探测，每版一张 _brief 整版图。"""
    base = f"https://mzrb.meizhou.cn/html/{d.year:04}-{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(2, 101):
        url = f"{base}/node_{number}.htm"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        image = re.search(r"src=([^ >]*page/1/[^ >]+\.jpg)", html)
        if not image:
            continue
        pages.append((f"第{number - 1:02d}版", [], urljoin(url, image.group(1))))
    return pages or None


async def downloadMzrb(d):
    await downloadImageEdition(d, "梅州日报", "mzrb_mz", mzrbPages)


async def bzbPages(session, d):
    """亳州晚报：头版是 node_2，逐版探测，每版一张整版图。"""
    base = f"http://szb.bozhou.cn/bzb/html/{d.year:04}-{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(2, 101):
        url = f"{base}/node_{number}.htm"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        image = re.search(r"src=(\.\./\.\./\.\./page/1/[^ >]+\.jpg)", html)
        if not image:
            continue
        pages.append((f"第{number - 1:02d}版", [], urljoin(url, image.group(1))))
    return pages or None


async def downloadBzb(d):
    await downloadImageEdition(d, "亳州晚报", "bzb", bzbPages)


async def wuzhouPages(session, d):
    """梧州日报：版面页互不链接，逐版探测，每版一张整版图。"""
    base = f"http://wzrb.wzljl.cn/column/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        images = [
            image
            for image in re.findall(r'src="([^"]+/pic/[^"]+\.jpg)"', html)
            if not image.endswith(("_m.jpg", "_s.jpg"))
        ]
        if not images:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, images[0])))
    return pages or None


async def downloadWuzhou(d):
    await downloadImageEdition(d, "梧州日报", "wzrb_gx", wuzhouPages)


async def rysbPages(session, d):
    """乳业时报：逐版探测 colNN.html，每版一个 PDF。"""
    base = f"https://rysb.0471tv.org.cn/column/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/col{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, pdf.group(1))))
    return pages or None


async def downloadRysb(d):
    await downloadImageEdition(d, "乳业时报", "rysb", rysbPages)


CPD_BASE = "https://epaper.cpd.com.cn/szb/wwwcpd_9/dzb_16465"


async def cpdPages(session, d, paper):
    """人民公安报/交通安全周刊：日期目录跳到期次目录，期次页列出各版，每版一张整版图。"""
    date_url = f"{CPD_BASE}/{paper}/{d.year:04}/{d.year:04}_{d.month:02}_{d.day:02}/"
    async with session.get(date_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    redirect = re.search(r"location\.href=['\"]([^'\"]+)['\"]", html)
    if not redirect:
        return None
    issue_url = urljoin(date_url, redirect.group(1))
    async with session.get(issue_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        issue_html = await resp.text()
    pages = []
    seen = set()
    for match in re.finditer(
        r'<a[^>]+href="([^"]+_\d{4}_\d{2}_\d{2}_\d+/)"[^>]*>\s*第(\d+)版\s*([^<]*)</a>',
        issue_html,
    ):
        edition_url = urljoin(issue_url, match.group(1))
        if edition_url in seen:
            continue
        seen.add(edition_url)
        number = int(match.group(2))
        name = match.group(3).strip().strip("'+").strip()
        async with session.get(edition_url) as resp:
            if resp.status == 404:
                continue
            resp.raise_for_status()
            edition_html = await resp.text()
        image = re.search(r'<img[^>]+src="([^"]+)"[^>]*usemap="#PagePicMap', edition_html)
        if not image:
            continue
        label = f"第{number:02d}版" + (f" {name}" if name else "")
        pages.append((label, [], urljoin(edition_url, image.group(1))))
    return pages or None


async def downloadCpd(d, paper, name, prefix):
    await downloadImageEdition(d, name, prefix, lambda session, day: cpdPages(session, day, paper))


async def cmrnnPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"http://pc.cmrnn.com.cn/paperdata/zggsb/{stamp}/edition_{{page02}}.jpg",
        max_misses=6,
    )


async def downloadCmrnn(d):
    await downloadImageEdition(d, "中国市场监管报", "cmrnn", cmrnnPages)


RMZXB_API = "https://rmzxbapi.rmzxw.net.cn/zxh_api/v1/"
RMZXB_APP_KEY = "337439fef71af08fe85942ebd690e43f"


async def _rmzxbCall(session, act, param):
    full = {**param, "platform": 3, "use_https": "1", "version_num": "1.0.0", "token": None, "version": 1}
    query = {"act": act, "app_key": RMZXB_APP_KEY, "param": json.dumps(full, ensure_ascii=False)}
    async with session.get(RMZXB_API, params=query) as resp:
        if resp.status != 200:
            return None
        return await resp.json(content_type=None)


async def rmzxbPages(session, d):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    release = await _rmzxbCall(session, "newspaper.get.release.by.time", {
        "cover_format": "s",
        "item_year": f"{d.year:04}",
        "item_month": f"{d.month:02}",
        "imei": "nestpaper",
    })
    items = ((release or {}).get("result") or {}).get("pub_list") or []
    item = next((entry for entry in items if entry.get("pub_date") == date), None)
    if not item:
        return None
    page_data = await _rmzxbCall(session, "newspaper.all.page.img", {
        "cover_format": "s",
        "resource_id": "34231",
        "item_id": str(item["item_id"]),
    })
    pages_info = ((page_data or {}).get("result") or {}).get("page_list_info") or []
    pages = []
    for entry in sorted(pages_info, key=lambda row: int(row.get("page_num") or 0)):
        image = entry.get("cover_img")
        if not image:
            continue
        title = " ".join(part for part in (entry.get("page_number"), entry.get("page_name")) if part)
        titles = []
        if entry.get("page_id"):
            detail = await _rmzxbCall(session, "newspaper.get.pc.data", {
                "resource_id": "34231",
                "item_id": str(item["item_id"]),
                "page_id": str(entry["page_id"]),
                "imei": "nestpaper",
            })
            articles = (
                ((detail or {}).get("result") or {}).get("page_info") or {}
            ).get("article_list") or []
            for article in articles:
                article_title = " ".join((article.get("title") or "").split())
                if article_title and article_title not in titles:
                    titles.append(article_title)
        resource = image
        # 访客可看的版面另有原版 PDF；其余版面只提供整版高清图。
        if str(entry.get("user_auth")) == "1" and entry.get("page_id"):
            pdf = await _rmzxbCall(session, "member.user.view.pdf", {
                "page_id": entry["page_id"],
            })
            resource = (((pdf or {}).get("result") or {}).get("pdf_path")) or image
        pages.append((title or f"第{len(pages) + 1:02d}版", titles, resource))
    return pages or None


async def downloadRmzxb(d):
    # PDF 仅前两版对访客开放（其余“暂无权限”），整版高清图可全部下载。
    await downloadImageEdition(d, "人民政协报", "rmzxb", rmzxbPages)


async def qbrbPages(session, d):
    """侨报日报：按日期目录逐版探测整版图。"""
    mmdd = f"{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"https://epaper.qiaobaous.com/images/phocagallery/Daily/{d.year:04}/{d.month:02}.{d.year:04}/{mmdd}{d.year:04}/{mmdd}_a{{page02}}.jpg",
    )


async def downloadQbrb(d):
    await downloadImageEdition(d, "侨报日报", "qbrb", qbrbPages)


USCHINAPRESS_JID = "1551837783760474112"
OFFSHOREMEDIA_API = "https://api.offshoremedia.net/epms/epms/web"


async def uschinapressPages(session, d):
    """美西电子报：按月列出期次，再从期次详情取每版高清图和版面标题。"""
    month = f"{d.year:04}{d.month:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{OFFSHOREMEDIA_API}/issue/list/{USCHINAPRESS_JID}/{month}") as resp:
        if resp.status != 200:
            return None
        listing = await resp.json(content_type=None)
    issue = next(
        (
            entry
            for entry in listing.get("info") or []
            if re.sub(r"\D", "", entry.get("issueNumber") or "") == stamp
        ),
        None,
    )
    if not issue:
        return None
    async with session.get(f"{OFFSHOREMEDIA_API}/issue/{issue['issueId']}") as resp:
        if resp.status != 200:
            return None
        detail = await resp.json(content_type=None)
    pages = []
    for page in (detail.get("info") or {}).get("pageList") or []:
        path = page.get("pagePath")
        if not path:
            continue
        title = (page.get("pageTitle") or "").strip()
        if "/" in title:
            title = title.rsplit("/", 1)[-1]
        pages.append((title or f"第{len(pages) + 1:02d}版", [], path))
    return pages or None


async def downloadUschinapress(d):
    await downloadImageEdition(d, "美西电子报", "mxtzb", uschinapressPages)


ZGXW_API = "http://epaperapi.chinanews.com/epms/epms/web"
ZGXW_JOURNAL = "1451243218939183104"


async def zgxwPages(session, d):
    """中国新闻：按月列出期次，再从期次详情取每版高清图和文章标题。"""
    month = f"{d.year:04}{d.month:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{ZGXW_API}/issue/list/{ZGXW_JOURNAL}/{month}") as resp:
        if resp.status != 200:
            return None
        listing = await resp.json(content_type=None)
    issue = next(
        (
            entry
            for entry in listing.get("info") or []
            if re.sub(r"\D", "", entry.get("issueNumber") or "") == stamp
        ),
        None,
    )
    if not issue:
        return None
    async with session.get(f"{ZGXW_API}/issue/{issue['issueId']}") as resp:
        if resp.status != 200:
            return None
        detail = await resp.json(content_type=None)
    pages = []
    for page in (detail.get("info") or {}).get("pageList") or []:
        path = page.get("pagePath")
        if not path:
            continue
        title = (page.get("pageTitle") or "").strip()
        titles = []
        for area in page.get("hotareaList") or []:
            article_title = " ".join((area.get("hotareaArticleTitle") or "").split())
            if article_title and article_title not in titles:
                titles.append(article_title)
        pages.append((title or f"第{len(pages) + 1:02d}版", titles, path))
    return pages or None


async def downloadZgxw(d):
    await downloadImageEdition(d, "中国新闻", "zgxw", zgxwPages)


JSWMB_BASE = "https://www.jswmb.cn"


async def jswmbPages(session, d):
    """精神文明报：当期版面概览列出各版，每版有 PDF 和文章列表（仅当期可访问）。"""
    async with session.get(f"{JSWMB_BASE}/") as resp:
        resp.raise_for_status()
        html = await resp.text()
    issue = re.search(r'href="(/allbm/\d+\.html)"', html)
    if not issue:
        return None
    async with session.get(urljoin(JSWMB_BASE, issue.group(1))) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        issue_html = await resp.text()
    editions = {}
    for href, label in re.findall(r"<a href='(/default/id/\d+\.html)'[^>]*>(.*?)</a>", issue_html, re.S):
        text = " ".join(unescape(re.sub(r"<[^>]+>", "", label)).split())
        if text and not editions.get(href):
            editions[href] = text
    editions = [(text, href) for href, text in editions.items()]

    async def fetchPage(label, path):
        async with session.get(urljoin(JSWMB_BASE, path)) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            page_html = await resp.text()
        pdf = re.search(r'href="(/uploadfiles/[^"]+\.pdf)"', page_html, re.I)
        if not pdf:
            return None
        titles = []
        for match in re.finditer(r'<a[^>]+href="/article/[^"]+"[^>]*>(.*?)</a>', page_html, re.S):
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if title and title not in titles:
                titles.append(title)
        return (label, titles, urljoin(JSWMB_BASE, pdf.group(1)), page_html)

    results = await asyncio.gather(*(fetchPage(label, path) for label, path in editions))
    results = [result for result in results if result]
    if not results:
        return None
    date_match = re.search(r"(\d{4})年(\d{1,2})月(\d{1,2})日", results[0][3])
    if not date_match:
        return None
    issue_date = datetime.date(*map(int, date_match.groups()))
    if issue_date != d:
        return None
    return [(label, titles, pdf) for label, titles, pdf, _ in results]


async def downloadJswmb(d):
    await downloadPdfEdition(d, "精神文明报", jswmbPages)

ZGZYYB_BATCH = "20261101"
ZGZYYB_PAPER = "%E4%B8%AD%E5%9B%BD%E4%B8%AD%E5%8C%BB%E8%8D%AF%E6%8A%A5"  # 中国中医药报


def _jsonItems(value, key, parent=None):
    if isinstance(value, dict):
        if key in value:
            item = value
            if parent is not None and "_id" in parent and "_id" not in item:
                item = dict(item, _id=parent["_id"])
            yield item
        for child in value.values():
            yield from _jsonItems(child, key, value)
    elif isinstance(value, list):
        for child in value:
            yield from _jsonItems(child, key, parent)


async def _bzQuery(session, base, index, query, identity):
    async with session.post(
        f"{base}/data/query",
        data=urlencode({"index": index, "query": json.dumps(query, separators=(",", ":"))}),
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "myIdentity": identity,
            "X-Requested-With": "XMLHttpRequest",
            "Origin": base,
            "Referer": f"{base}/bz/html/index.html",
        },
    ) as resp:
        if resp.status != 200:
            return None
        return await resp.json(content_type=None)


async def bzPlatformPages(session, d, base, fallback=None, column_id=1):
    """方正 bz 平台（中国中医药报、中华合作时报、中国自然资源报）：
    游客登录后按日期查询版面与文章；接口不可用时用 fallback 模板逐版探测。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    day = f"{d.year:04}-{d.month:02}-{d.day:02}"
    now = int(datetime.datetime.now().timestamp() * 1000)
    # 前端生成一个 UUID，先向 ipLogin 注册为游客身份，再作为 myIdentity 请求头查询。
    identity = str(uuid.uuid4())
    try:
        async with session.get(f"{base}/servlet/user/refresh", params={"rd": str(now)}) as resp:
            await resp.read()
        async with session.get(
            f"{base}/user/ipLogin",
            params={"identity": identity, "rd": str(now), "_": str(now)},
        ) as resp:
            await resp.read()
    except aiohttp.ClientError:
        pass
    target = day
    try:
        async with session.get(f"{base}/xcms-pc/static/cache/bz1.json") as resp:
            dates = await resp.json(content_type=None) if resp.status == 200 else []
    except (aiohttp.ClientError, ValueError):
        dates = []
    if isinstance(dates, list) and dates:
        if target not in dates:
            # 不在这里取最近日期：交给上层按天回退，输出目录才会用实际日期。
            return None
    page_query = {
        "from": 0,
        "size": 999,
        "query": {"bool": {"must": [
            {"term": {"columns.id": column_id}},
            {"term": {"bzDate_date_sore": target}},
        ]}},
        "sort": [{"pageIndex_int_sore": {"order": "asc"}}],
    }
    pages = []
    try:
        data = await _bzQuery(session, base, "bz_page", page_query, identity)
    except aiohttp.ClientError:
        data = None
    if data is not None:
        entries = list(_jsonItems(data, "pdfFilePath_sore"))

        async def articles(page_id):
            if not page_id:
                return "", []
            query = {
                "from": 0,
                "size": 999,
                "query": {"bool": {"must": [
                    {"term": {"columns.id": column_id}},
                    {"term": {"pageId_no_analyzer_sore": page_id}},
                ]}},
                "sort": [{"articleIndex_int_sore": {"order": "asc"}}],
            }
            try:
                result = await _bzQuery(session, base, "bz_article", query, identity)
            except aiohttp.ClientError:
                return "", []
            if result is None:
                return "", []
            titles = []
            page_name = ""
            for item in _jsonItems(result, "title_ngram_sore"):
                if not page_name:
                    page_name = " ".join((item.get("pageName_ngram_sore") or "").split())
                title = " ".join(unescape(item.get("title_ngram_sore") or "").split())
                if title and title not in titles:
                    titles.append(title)
            return page_name, titles

        lists = await asyncio.gather(*(articles(entry.get("_id")) for entry in entries))
        for entry, (page_name, titles) in zip(entries, lists):
            path = entry.get("pdfFilePath_sore")
            if not path:
                continue
            name = page_name or " ".join((entry.get("pageName_sore") or "").split())
            name_match = re.match(r"^第?\s*[0-9A-Za-z]+\s*版[：:]?\s*(.*)", name)
            if name_match:
                name = name_match.group(1).strip()
            label = name or f"第{len(pages) + 1:02d}版"
            pages.append((
                label,
                titles,
                f"{base}/dataFile" + path if path.startswith("/") else path,
            ))
    if pages:
        return pages
    if fallback:
        return await probePages(session, fallback)
    return None


async def zgzyybPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await bzPlatformPages(
        session,
        d,
        "https://paper.cntcm.com.cn",
        fallback=(
            f"https://paper.cntcm.com.cn/dataFile/batch/zgzyyb/bz/{ZGZYYB_BATCH}"
            f"/{ZGZYYB_PAPER}/{stamp}/{stamp}{{page03}}.pdf"
        ),
    )


async def downloadBzPlatform(d, paper_name, prefix, base, column_id=1):
    await downloadPdfEdition(
        d, paper_name, lambda session, day: bzPlatformPages(session, day, base, column_id=column_id)
    )


async def downloadZgzyyb(d):
    await downloadPdfEdition(d, "中国中医药报", zgzyybPages)

ZZRS_BASE = "https://www.zuzhirenshi.com"


async def zzrsbPages(session, d):
    """中国组织人事报：先按年月查期次列表，再用期次 id 取版面与文章。"""
    async with session.post(
        f"{ZZRS_BASE}/api/welcome/selectPastDianZiBao",
        json={"years": f"{d.year:04}", "months": str(d.month)},
    ) as resp:
        if resp.status != 200:
            return None
        listing = await resp.json(content_type=None)
    target = f"{d.year:04}-{d.month:02}-{d.day:02}"
    issue = next(
        (
            entry
            for entry in listing.get("data") or []
            if (entry.get("releaseDate") or "")[:10] == target
        ),
        None,
    )
    if not issue:
        return None
    async with session.post(
        f"{ZZRS_BASE}/api/welcome/dianZiBaoHomePage", json={"id": issue["id"]}
    ) as resp:
        if resp.status != 200:
            return None
        detail = await resp.json(content_type=None)
    pages = []
    for item in (detail.get("data") or {}).get("dianzibaoShowList") or []:
        path = item.get("areapdfPath")
        if not path:
            continue
        titles = []
        for area in item.get("areaCoordinateList") or []:
            title = " ".join((area.get("newsName") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((
            (item.get("columnName") or "").strip() or f"第{len(pages) + 1:02d}版",
            titles,
            urljoin(f"{ZZRS_BASE}/", path),
        ))
    return pages or None


async def downloadZzrsb(d):
    await downloadPdfEdition(d, "中国组织人事报", zzrsbPages)

CANNEWS_BASE = "https://ep.cannews.com.cn"


def cannewsPageList(html):
    titles = {}
    for match in re.finditer(r'href="[^"]*sec_(\d+)\.html"[^>]*>\s*第([A-Za-z]*\d+)版[:：]([^<]*)<', html):
        number = int(match.group(1))
        titles.setdefault(number, f"{match.group(2)} {match.group(3).strip()}".strip())
    pages = {}
    for match in re.finditer(r'href="(/[^"]*?/package/[^"]+?(\d{2})\.files/[^"]+?\.pdf)"', html):
        number = int(match.group(2))
        pages.setdefault(number, CANNEWS_BASE + match.group(1).replace("/./", "/", 1))
    return [
        (titles.get(number, f"第{number:02d}版"), [], pages[number])
        for number in sorted(pages)
    ] or None


async def cannewsPages(session, d):
    """中国航空报：从当期沿「上一期」回溯到指定日期，版面 PDF 与版名同页给出。"""
    root = f"{CANNEWS_BASE}/publish/zghkb7/"
    async with session.get(root) as resp:
        resp.raise_for_status()
        html = await resp.text()
    refresh = re.search(r"url=([^\"']+)", html, re.I)
    if not refresh:
        return None
    url = urljoin(root, refresh.group(1).strip())
    for _ in range(80):
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            page_html = await resp.text()
        date_match = re.search(r"/package/\d+/(\d{8})/", page_html)
        if date_match:
            issue_date = datetime.datetime.strptime(date_match.group(1), "%Y%m%d").date()
            if issue_date == d:
                return cannewsPageList(page_html)
            if issue_date < d:
                return None
        previous = None
        for anchor in re.finditer(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', page_html, re.S):
            if "上一期" in re.sub(r"<[^>]+>", "", anchor.group(2)):
                previous = anchor.group(1)
                break
        if not previous:
            return None
        url = urljoin(CANNEWS_BASE, previous)
    return None


async def downloadCannews(d):
    await downloadPdfEdition(d, "中国航空报", cannewsPages)

async def kpsbTitles(session, d):
    """科普时报：当期首版的 .bmname 版面目录给出各版名称（仅当期可访问）。"""
    index_url = "https://digitalpaper.stdaily.com/http_www.kjrb.com/kjwzb/paperindex.htm"
    async with session.get(index_url) as resp:
        if resp.status != 200:
            return []
        html = await resp.text()
    refresh = re.search(r"URL=([\"\s>]+|[^\"\s>]+)", html, re.I)
    if not refresh:
        return []
    first_url = urljoin(index_url, refresh.group(1))
    async with session.get(first_url) as resp:
        if resp.status != 200:
            return []
        page_html = await resp.text()
    date_match = re.search(r"(\d{4})年(\d{1,2})月(\d{1,2})日", page_html)
    if not date_match:
        return []
    if datetime.date(*map(int, date_match.groups())) != d:
        return []
    titles, seen = [], set()
    for match in re.finditer(r"<a id=pageLink href=[^ >]+>第\s*(\d+)\s*版[：:]\s*([^<]*)</a>", page_html):
        number = int(match.group(1))
        if number in seen:
            continue
        seen.add(number)
        titles.append(f"{number:02d} {match.group(2).strip()}".strip())
    return titles


async def kpsbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    titles = await kpsbTitles(session, d)
    pages = await probePages(
        session,
        f"https://digitalpaper.stdaily.com/http_www.kjrb.com/kjwzb/images/{d.year:04}-{d.month:02}/{d.day:02}/{{page02}}/KJWZB{stamp}{{page02}}.pdf",
    )
    if pages and titles:
        pages = [
            (titles[index] if index < len(titles) else title, news, url)
            for index, (title, news, url) in enumerate(pages)
        ]
    return pages


async def downloadKpsb(d):
    await downloadPdfEdition(d, "科普时报", kpsbPages)

async def cgpnewsPages(session, d):
    """中国政府采购报：日期接口返回各版名称与高清整版图。"""
    url = (
        "https://www.cgpnews.cn/app/dzb/edition/find-list"
        f"?date={d.year:04}-{d.month:02}-{d.day:02}"
    )
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    pages = []
    for row in data.get("data") or []:
        image = row.get("hdImage") or row.get("image")
        if not image:
            continue
        number = (row.get("editionNumber") or "").strip()
        name = (row.get("name") or "").strip()
        pages.append((f"{number} {name}".strip() or f"第{len(pages) + 1:02d}版", [], image))
    return pages or None


async def downloadCgpnews(d):
    await downloadImageEdition(d, "中国政府采购报", "cgpnews", cgpnewsPages)

async def hashFlipbookPages(session, d, root):
    """带哈希文件名的方正翻页器（黄石日报、东楚晚报、中国环境报）：入口跳到当期首版，
    首版列出各版链接，每版含整版图、版名和文章热区。"""
    async with session.get(root) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    refresh = re.search(r"URL=([^\"\s>]+)", html, re.I) or re.search(
        r"location\.href\s*=\s*[\"']([^\"']+)", html, re.I
    )
    if not refresh:
        return None
    first_url = urljoin(root, refresh.group(1))
    stamp = re.search(r"/(\d{8})_\d+/", first_url)
    if not stamp or stamp.group(1) != f"{d.year:04}{d.month:02}{d.day:02}":
        return None
    async with session.get(first_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        first_html = await resp.text()
    page_urls = [first_url]
    for match in re.finditer(r'href="(\.\./\d{8}_\d+/\d{8}_\d+_\d+\.html)"', first_html):
        url = urljoin(first_url, match.group(1))
        if url not in page_urls:
            page_urls.append(url)
    page_urls.sort(
        key=lambda url: int(re.search(r"_(\d+)/", url).group(1))
        if re.search(r"_(\d+)/", url) else 0
    )

    async def fetchPage(index, url):
        if url == first_url:
            page_html = first_html
        else:
            async with session.get(url) as resp:
                if resp.status == 404:
                    return None
                resp.raise_for_status()
                page_html = await resp.text()
        image = re.search(r'<img[^>]+(?:id="pageImg"|usemap="#mapPage")[^>]*>', page_html)
        if not image:
            return None
        src = re.search(r'src="([^"]+)"', image.group(0))
        if not src:
            return None
        title_match = re.search(r"<h3>\s*第\s*([^<]*?)版[：:]\s*([^<]*)</h3>", page_html)
        titles = []
        for match in re.finditer(
            r'<li[^>]*class="resultList"[^>]*>\s*<a[^>]*>\s*<h4>(.*?)</h4>', page_html, re.S
        ):
            text = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if text and text not in titles:
                titles.append(text)
        label = ""
        if title_match:
            label = f"{title_match.group(1).strip()} {title_match.group(2).strip()}".strip()
        return (label or f"第{index + 1:02d}版", titles, urljoin(url, src.group(1)))

    pages = await asyncio.gather(*(fetchPage(index, url) for index, url in enumerate(page_urls)))
    return [page for page in pages if page] or None


async def downloadHashFlipbook(d, paper_name, prefix, root):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: hashFlipbookPages(session, day, root)
    )


async def zgyzPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"http://www.chinapostnews.com.cn/html/{d.year:04}/{stamp}/data.json"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for entry in data or []:
        pdf = entry.get("pagePdfPath")
        if not pdf:
            continue
        number = entry.get("pageNo")
        name = (entry.get("pageName") or "").strip()
        title = " ".join(
            part for part in (f"第{int(number):02d}版" if number else "", name) if part
        ) or f"第{len(pages) + 1:02d}版"
        titles = [
            article.get("mainTitle")
            for article in entry.get("onePageArticleList") or []
            if article.get("mainTitle")
        ]
        pages.append((title, titles, pdf))
    return pages or None


async def downloadZgyz(d):
    await downloadPdfEdition(d, "中国邮政报", zgyzPages)


async def chnfundPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"https://www.chnfund.com/upload/epaper/{d.year:04}-{d.month:02}-{d.day:02}/A{{page02}}{stamp}C.pdf",
    )


async def downloadChnfund(d):
    await downloadPdfEdition(d, "中国基金报", chnfundPages)


async def sciencenetPages(session, d, origin):
    async with session.get(f"{origin}/dz/dzzz_1.aspx") as resp:
        resp.raise_for_status()
        html = await resp.text()
    date_match = re.search(r"日期：\s*(\d{4}-\d{2}-\d{2})", html)
    if not date_match or date_match.group(1) != f"{d.year:04}-{d.month:02}-{d.day:02}":
        return None
    pages = []
    # 每个版面：标题“第N版 版名”、PDF 链接，以及其后的文章列表。
    for chunk in re.split(r'onclick="showmenu_item\(', html)[1:]:
        header = re.match(r'\d+\)">\s*第\s*(\d+)\s*版\s*(?:&nbsp;)*\s*([^<]*)</td>', chunk)
        pdf = re.search(r'href="(/dz/upload/[^"]+\.pdf)"', chunk)
        if not header or not pdf:
            continue
        number = int(header.group(1))
        name = " ".join(unescape(header.group(2)).split())
        titles = []
        menu = chunk.split('class="sec_menu"', 1)
        if len(menu) > 1:
            for match in re.finditer(
                r'<a[^>]+href="[^"]*(?:sbhtmlnews|content)[^"]*"[^>]*>(.*?)</a>', menu[1], re.S
            ):
                title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
                if title and title not in titles:
                    titles.append(title)
        pages.append((f"{number:02d} {name}".strip(), titles, urljoin(f"{origin}/", pdf.group(1))))
    return pages or None


async def downloadZgkxb(d):
    await downloadPdfEdition(
        d, "中国科学报", lambda session, day: sciencenetPages(session, day, "https://news.sciencenet.cn")
    )


async def downloadYxkxb(d):
    await downloadPdfEdition(
        d, "医学科学报", lambda session, day: sciencenetPages(session, day, "https://medical.sciencenet.cn")
    )


async def qnbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"http://www.why.com.cn/epublish/qnb/resfile/{d.year:04}-{d.month:02}-{d.day:02}/A{{page02}}/qnb-{stamp}-A{{page02}}.pdf",
    )


async def downloadQnb(d):
    await downloadPdfEdition(d, "青年报", qnbPages)


async def shxwcbPages(session, d):
    year_month = f"{d.year:04}/{d.month:02}"
    async with session.get(f"https://ep.shxwcb.com/{year_month}/period.xml") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        xml = await resp.text()
    stamp = f"{d.year:04}-{d.month:02}-{d.day:02}"
    front = None
    for match in re.finditer(r"<period_name>([^<]+)</period_name>\s*<front_page>([^<]+)</front_page>", xml):
        if match.group(1).strip() == stamp:
            front = match.group(2).strip()
            break
    if not front:
        return None
    issue_url = f"https://ep.shxwcb.com/{year_month}/{d.day:02}/{front}"
    async with session.get(issue_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pdfs = []
    for match in re.finditer(r'href="?(img/[^"\s>]+\.pdf)"?', html):
        absolute = urljoin(issue_url, match.group(1))
        if absolute not in pdfs:
            pdfs.append(absolute)
    return [(f"第{index:02d}版", [], pdf) for index, pdf in enumerate(pdfs, 1)] or None


async def downloadShxwcb(d):
    await downloadPdfEdition(d, "新闻晨报", shxwcbPages)


async def dfsportsPages(session, d):
    stamp = f"{d.month:02}{d.day:02}"
    return await probePages(
        session, f"https://img1.xinmin.cn/dfsports/{d.year:04}-{d.month:02}-{d.day:02}/A{{page02}}{stamp}.pdf"
    )


async def downloadDfsports(d):
    await downloadPdfEdition(d, "东方体育日报", dfsportsPages)


async def yunpaperPages(session, d, template):
    """云报平台：template 形如 https://wjrb.yunpaper.cn/Media/wjrb/{date}。

    日期页跳转后，从 class=tab_content 的列表中按顺序取 class="item" 的版面，
    再逐版在 id="pdf_toolbar" 中取 PDF 链接。
    """
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(template.format(date=date)) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
        index_url = str(resp.url)
    # 结构一：banmian 列出各版（版名、版面页、PDF），biaoti 是各版文章标题
    banmian_start = html.find('class="banmian"')
    if banmian_start >= 0:
        section = html[banmian_start:]
        end = section.find("</ul>")
        section = section[:end] if end >= 0 else section
        entries = []
        for match in re.finditer(r"<li[^>]*>(.*?)</li>", section, re.S):
            block = match.group(1)
            pdf = re.search(r'href="([^"]+\.pdf)"', block)
            link = re.search(r'<a class="bma" href="([^"]+)"[^>]*>([^<]+)</a>', block)
            if pdf and link:
                entries.append((
                    link.group(2).strip(),
                    urljoin(index_url, link.group(1)),
                    urljoin(index_url, pdf.group(1)),
                ))
        pages = []
        for title, page_url, pdf in entries:
            news = []
            async with session.get(page_url) as resp:
                if resp.status == 200:
                    page_html = await resp.text()
                    news = [
                        m.group(1).strip()
                        for m in re.finditer(r'<a class="bta"[^>]*>([^<]+)</a>', page_html)
                    ]
            pages.append((title or f"第{len(pages) + 1:02d}版", news, pdf))
        return pages or None

    tab_start = html.find("tab_content")
    scope = html[tab_start:] if tab_start >= 0 else html
    items = []
    for match in re.finditer(r'<li class="item">(.*?)</li>', scope, re.S):
        block = match.group(1)
        href = re.search(r'href="([^"]+)"', block)
        if not href:
            continue
        title_match = re.search(r'<div class="titlebox">\s*<span>([^<]+)</span>', block)
        items.append((
            urljoin(index_url, href.group(1)),
            title_match.group(1).strip() if title_match else "",
        ))
    pages = []
    for url, title in items:
        async with session.get(url) as resp:
            if resp.status != 200:
                continue
            page_html = await resp.text()
        toolbar = re.search(r'id="pdf_toolbar".*?</li>', page_html, re.S)
        page_scope = toolbar.group(0) if toolbar else page_html
        pdf = re.search(r'href="([^"]+\.pdf)"', page_scope)
        if not pdf:
            continue
        news = []
        normalized = page_html.replace('<li class="item2">', '<li class="item2 ">')
        for group in normalized.split('<li class="item2 ')[1:]:
            group_title = re.search(r'class="tit">([^<]+)</a>', group)
            if title and (not group_title or group_title.group(1).strip() != title.strip()):
                continue
            for block in re.findall(r'<li class="item2-menu-item">(.*?)</li>', group, re.S):
                link = re.search(r"<a[^>]*>([^<]+)</a>", block)
                if link and link.group(1).strip():
                    news.append(link.group(1).strip())
            if news:
                break
        pages.append((title or f"第{len(pages) + 1:02d}版", news, urljoin(url, pdf.group(1))))
    return pages or None


async def downloadPudong(d):
    await downloadPdfEdition(
        d, "浦东时报", lambda session, day: yunpaperPages(session, day, "https://pudong-epaper.shmedia.tech/Media/pdsb/{date}")
    )


async def downloadJsgWorker(d):
    await downloadPdfEdition(
        d, "江苏工人报", lambda session, day: yunpaperPages(session, day, "https://epaper.jsgrb.com/Media/jsgrb/{date}")
    )


async def downloadWujiangDaily(d):
    await downloadPdfEdition(
        d, "吴江日报", lambda session, day: yunpaperPages(session, day, "https://wjrb.yunpaper.cn/Media/wjrb/{date}")
    )


async def downloadSuqianDaily(d):
    await downloadPdfEdition(
        d, "宿迁日报", lambda session, day: yunpaperPages(session, day, "https://epaper.sqdaily.com/Media/sqrb/{date}")
    )


async def downloadJiangyinDaily(d):
    await downloadPdfEdition(
        d, "江阴日报", lambda session, day: yunpaperPages(session, day, "http://epaper.routeryun.com/Media/jiangyin/{date}")
    )


async def downloadHaimenDaily(d):
    await downloadPdfEdition(
        d, "海门日报", lambda session, day: yunpaperPages(session, day, "http://epaper.routeryun.com/Media/hmrb/{date}")
    )


async def downloadDongtaiDaily(d):
    await downloadPdfEdition(
        d, "东台日报", lambda session, day: yunpaperPages(session, day, "http://digital.dtxww.com/Media/dtrb/{date}")
    )


async def downloadDanyangDaily(d):
    await downloadPdfEdition(
        d, "丹阳日报", lambda session, day: yunpaperPages(session, day, "https://dyrb.yunpaper.cn/Media/dyrb/{date}")
    )


async def downloadChangshuDaily(d):
    await downloadPdfEdition(
        d, "常熟日报", lambda session, day: yunpaperPages(session, day, "https://csrb.yunpaper.cn/Media/csrb/{date}")
    )


async def downloadWujinDaily(d):
    await downloadPdfEdition(
        d, "武进日报", lambda session, day: yunpaperPages(session, day, "http://epaper.routeryun.com/Media/wujin/{date}")
    )


async def downloadJsEducation(d):
    await downloadPdfEdition(
        d, "江苏教育报", lambda session, day: yunpaperPages(session, day, "http://epaper.jsenews.com/Media/jsjyb/{date}")
    )


async def ybrbPages(session, d):
    url = f"http://ipaper.ybrbnews.cn/gis/s1/ipaper_show.aspx?qkrq={d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    entries = []
    for match in re.finditer(r'szb2/(\d{4}/\d{2}/\d{2})/[23](\d{18})\.jpg', html):
        key = (match.group(1), match.group(2))
        if key not in entries:
            entries.append(key)
    titles = [
        " ".join(match.group(1).split())
        for match in re.finditer(r"<p[^>]*>([^<]*版：[^<]*)</p>", html)
    ]
    pages = []
    for index, (folder, number) in enumerate(entries):
        title = titles[index] if index < len(titles) else f"第{index + 1:02d}版"
        pages.append((title, [], f"http://media.ybrbnews.cn/szb2/{folder}/3{number}.jpg"))
    return pages or None


async def downloadDeyangDaily(d):
    await downloadImageEdition(d, "德阳日报", "dyrb_sc", lambda session, day: ybPages(session, day, "428"))


async def downloadYbrb(d):
    await downloadImageEdition(d, "延边日报", "ybrb", ybrbPages)


async def downloadHkcd(d):
    await downloadPdfEdition(d, "香港商报", hkcdPages)


async def downloadXfrb(d):
    await downloadPdfEdition(
        d, "消费日报", lambda session, day: qpaperPages(session, day, "http://dzb.xfrb.com.cn")
    )


async def jydbPages(session, d):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    api = f"https://jydb.scedumedia.com/DocumentElectronic/api.aspx?action=SelectDate&Date={date}"
    async with session.post(
        api, data="{}", headers={"Content-Type": "application/json; charset=utf-8"}
    ) as resp:
        if resp.status != 200:
            return None
        data = await resp.json(content_type=None)
    issue = data.get("d")
    if not issue:
        return None
    page_url = f"https://jydb.scedumedia.com/DocumentElectronic/{issue}.html"
    async with session.get(page_url) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    pdfs = []
    for match in re.finditer(r'(https://w\.scedumedia\.com/DocumentPic/[^"\s]+\.pdf)', html):
        if match.group(1) not in pdfs:
            pdfs.append(match.group(1))
    return [(f"第{index:02d}版", [], pdf) for index, pdf in enumerate(pdfs, 1)] or None


async def downloadJydb(d):
    await downloadPdfEdition(d, "教育导报", jydbPages)


async def downloadZgdyb(d):
    await downloadPdfEdition(
        d, "中国电影报", lambda session, day: qpaperPages(session, day, "https://chinafilmnews.cn")
    )


async def downloadJjdbSd(d):
    await downloadIssueIndexEdition(
        d, "经济导报", "jjdb_sd",
        lambda day: f"http://jjdb.sdenews.com/content/{day.year:04}{day.month:02}{day.day:02}/IssueIndex.htm",
    )


async def downloadFazhiDaily(d):
    await downloadIssueIndexEdition(
        d, "法治日报", "fzrb",
        lambda day: f"http://epaper.legaldaily.com.cn/fzrb/content/{day.year:04}{day.month:02}{day.day:02}/IssueIndex.htm",
    )


async def downloadDazhongDaily(d):
    await downloadIssueIndexEdition(
        d, "大众日报", "dzrb",
        lambda day: f"http://paper.dzwww.com/dzrb/content/{day.year:04}{day.month:02}{day.day:02}/IssueIndex.htm",
    )


async def mrdxPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session, f"http://mrdx.cn/IMAGE/{stamp}/{{page02}}/Page{{page02}}-1500.jpg", max_misses=4
    )


async def downloadXinhuaTelegraph(d):
    await downloadImageEdition(d, "新华每日电讯", "mrdx", mrdxPages)


async def hxdsbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"https://e.thecover.cn/shtml/hxdsb/{stamp}/index.shtml"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    entries = {}
    for match in re.finditer(r'href="([^"]+\.pdf[^"]*)"', html):
        pdf = urljoin(url, match.group(1))
        label_match = re.search(r"/([A-Z]\d+)\.pdf", pdf)
        label = label_match.group(1) if label_match else str(len(entries) + 1)
        entries.setdefault(label, pdf)
    order = sorted(entries, key=lambda label: (label[0], int(re.sub(r"\D", "", label) or 0)))
    return [(f"{label}版", [], entries[label]) for label in order] or None


async def downloadHxdsb(d):
    await downloadPdfEdition(d, "华西都市报", hxdsbPages)


async def sxqnbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session, f"https://www.sxqnb.com.cn/paperdata/sxqnb/{stamp}/edition_{{page02}}.jpg"
    )


async def scfzbsPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session, f"https://dzb.scfzbs.com/paperdata/scfzb/{stamp}/page_{{page02}}.jpg"
    )


async def gjdbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(session, f"https://paper.gjnews.cn/gjdb/{stamp}/gjdb{stamp}{{page02}}.pdf")


async def downloadGjdb(d):
    await downloadPdfEdition(d, "各界导报", gjdbPages)


async def fzshbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(session, f"https://szb.fzshb.cn/fzshb/{stamp}/{{page02}}.pdf")


async def downloadFzshb(d):
    await downloadPdfEdition(d, "贵州法治报", fzshbPages)


async def xjrbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"http://xjrb.ts.cn/xjrb/{stamp}/{number}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            if resp.status != 200:
                return None
            html = await resp.text()
        image_match = re.search(r'id="bm_img"\s+src="([^"]+)"', html) or re.search(r'src="(LA\d+\.jpg)"', html)
        if not image_match:
            break
        pages.append((f"第{number:02d}版", _content_titles(html), urljoin(url, image_match.group(1))))
    return pages or None


async def downloadXjrb(d):
    await downloadImageEdition(d, "新疆日报", "xjrb", xjrbPages)


async def htPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get("https://epaper.hindustantimes.com/") as resp:
        resp.raise_for_status()
        html = await resp.text()
    entries = []
    for match in re.finditer(
        r'"id":"([^"]+)","pageNumber":(\d+),"sourcePageNumber":"[^"]*","pageName":"([^"]*)"', html
    ):
        entries.append((int(match.group(2)), match.group(1), match.group(3)))
    if not entries or not entries[0][1].endswith(stamp):
        return None
    prefix_match = re.search(
        r'(https://epaper\.hindustantimes\.com/ep-img/[^"]*?/pages/[^/"]+/)[^"]*_p\.webp', html
    )
    if not prefix_match:
        return None
    prefix = prefix_match.group(1)
    pages = [
        (f"{number:02d} {name}".strip(), [], f"{prefix}{page_id}_p.webp")
        for number, page_id, name in sorted(entries)
    ]
    return pages or None


async def downloadHT(d):
    await downloadImageEdition(d, "Hindustan Times", "ht", htPages)


async def ttindiaPages(session, d):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"https://epaper.telegraphindia.com/calcutta-edition/29/{date}/page-{number}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            if resp.status != 200:
                return None
            html = await resp.text()
        image_match = re.search(
            r'https://assets-abp\.ttef\.in/ttlive/\d{8}/webepaper/photos/(\d+)\.png', html
        )
        if not image_match:
            break
        title_match = re.search(r"\|\s*([^-]+?)\s*-\s*page", html)
        title = f"{number:02d} {title_match.group(1).strip()}" if title_match else f"第{number:02d}版"
        pages.append((title, [], image_match.group(0)))
    return pages or None


async def downloadTTIndia(d):
    await downloadImageEdition(d, "Telegraph India", "ttindia", ttindiaPages)


async def downloadSichuanLegalDaily(d):
    await downloadImageEdition(d, "四川法治报", "scfzb", scfzbsPages)


async def downloadSxqnb(d):
    await downloadPdfEdition(d, "山西青年报", sxqnbPages)


async def xpaperPages(session, d, origin):
    """xpaper 数字报刊系统：首页列出当天各版 PDF，按出现顺序编号。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(origin) as resp:
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    seen = set()
    for match in re.finditer(rf'href="([^"]*?/upload/xpaper/{date}/[^"]+?\.pdf)"', html):
        url = urljoin(origin, match.group(1))
        if url in seen:
            continue
        seen.add(url)
        pages.append((f"第{len(pages) + 1:02d}版", [], url))
    return pages or None


async def downloadNmgfzb(d):
    await downloadPdfEdition(d, "内蒙古法制报", lambda s, day: xpaperPages(s, day, "http://www.nmgfzb.cn/xpaper"))


async def downloadScgrrb(d):
    await downloadPdfEdition(d, "四川工人日报", lambda s, day: xpaperPages(s, day, "http://dzb.51grb.com/"))


async def downloadSxworker(d):
    await downloadPdfEdition(d, "陕西工人报", lambda s, day: xpaperPages(s, day, "http://paper.sxworker.com/"))


async def bzrbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(session, f"https://paper.bzrb.net/bzrb/{stamp}//{{page02}}.pdf")


MASSJZT_BASE = "http://epaper.massjzt.cn"


async def massJztPages(session, d, paper):
    """马鞍山日报/皖江晚报：版面页互不链接，按 node_1、2… 探测，每版取整版图。"""
    base = f"{MASSJZT_BASE}/{paper}/PC/layout/{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/node_{number}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="(\.\./\.\./\.\./attachment/[^"]+\.pdf)"', html)
        if pdf:
            # 实际文件在 /{paper}/PC/attachment/…。
            resource = urljoin(url, pdf.group(1)).replace(
                f"/{paper}/attachment/", f"/{paper}/PC/attachment/", 1
            )
            pages.append((f"第{number:02d}版", [], resource))
            continue
        image = re.search(r'src="(\.\./\.\./\.\./pic/[^"]+\.jpg[^"]*)"', html)
        if not image:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, image.group(1))))
    return pages or None


CNJJWB_BASE = "https://www.cnjjwb.com"


async def cnjjwbPages(session, d):
    """经济晚报：日期页给出各版块与文章列表；文章页含该版 PDF，按版去重合并。"""
    index_url = (
        f"{CNJJWB_BASE}/index.php?s=szb&c=home&m=index"
        f"&date={d.year}-{d.month}-{d.day}"
    )
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    seen = set()
    for chunk in html.split('<div class="page-title-item')[1:]:
        title_match = re.search(r'class="ellipsis title-text"><a[^>]*>([^<]+)</a>', chunk)
        first_article = re.search(r'<a\s+href="([^"]*szb_content[^"]*)"', chunk)
        if not title_match or not first_article:
            continue
        article_url = urljoin(CNJJWB_BASE + "/", first_article.group(1).replace("&amp;", "&"))
        async with session.get(article_url) as resp:
            if resp.status != 200:
                continue
            article_html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', article_html)
        if not pdf:
            continue
        pdf_url = urljoin(article_url, pdf.group(1))
        if pdf_url in seen:
            continue
        seen.add(pdf_url)
        titles = []
        list_part = chunk.split('title-list', 1)[-1]
        for item in re.findall(r"<a[^>]*>(.*?)</a>", list_part, re.S):
            title = " ".join(re.sub(r"<[^>]+>", "", item).split())
            if title and title not in titles:
                titles.append(title)
        pages.append((title_match.group(1).strip(), titles, pdf_url))
    return pages or None


async def downloadCnjjwb(d):
    await downloadPdfEdition(d, "经济晚报", lambda session, day: cnjjwbPages(session, day))


XYWB_BASE = "https://xywb.jjxw.cn/publish/xywb147/html"


async def xywbPages(session, d):
    """浔阳晚报：sec 页面列出各版，版面图为 package 路径（PDF 需登录）。"""
    base = f"{XYWB_BASE}/{d.year:04}-{d.month:02}/{d.day:02}"
    async with session.get(f"{base}/sec_000001.html") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    secs = sorted({int(number) for number in re.findall(r"sec_(\d+)\.html", html)})
    pages = []
    for number in secs:
        url = f"{base}/sec_{number:06d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                continue
            page_html = await resp.text()
        image = re.search(r'src="(/\./package/[^"]+\.jpg)"', page_html)
        if not image:
            continue
        path = image.group(1).replace("/./", "/", 1)
        pages.append((f"第{number:02d}版", [], f"https://xywb.jjxw.cn{path}"))
    return pages or None


async def downloadXywb(d):
    await downloadImageEdition(d, "浔阳晚报", "xywb", lambda session, day: xywbPages(session, day))


KF_BASE = "https://epaper.kf.cn"


async def kfPages(session, d, paper):
    """开封日报/汴梁晚报：data.js 给出各版图片、版名与文章标题。"""
    url = f"{KF_BASE}/paper/{paper}/{d.year:04}-{d.month:02}-{d.day:02}/data.js"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        text = await resp.text()
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return None
    pages = []
    for page in data or []:
        image = page.get("imgSrc")
        if not image:
            continue
        titles = []
        for area in page.get("areaList") or []:
            title = " ".join((area.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        label = (page.get("catalog") or "").strip() or "版面"
        pages.append((label, titles, urljoin(KF_BASE + "/", image)))
    return pages or None


async def downloadKfrb(d):
    await downloadImageEdition(d, "开封日报", "kfrb", lambda session, day: kfPages(session, day, "kfrb"))


async def downloadBlwb(d):
    await downloadImageEdition(d, "汴梁晚报", "blwb", lambda session, day: kfPages(session, day, "blwb"))


JZWB_BASE = "http://www.hbjzrb.com/wb/html"


async def jzwbPages(session, d):
    """荆州晚报：nbs.D 版面页只链接下一版，按 A001、A002… 顺序探测，每版取首个 PDF。"""
    base = f"{JZWB_BASE}/{d.year:04}-{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/nbs.D421000jzwb_A{number:03d}.htm"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdf = re.search(r'href="?([^"\s>]+\.pdf)', html)
        if not pdf:
            continue
        pages.append((f"第{number:02d}版", [], urljoin(url, pdf.group(1))))
    return pages or None


async def downloadJzwbHb(d):
    await downloadPdfEdition(d, "荆州晚报", lambda session, day: jzwbPages(session, day))


SHIYAN_BASE = "https://{paper}.10yan.com"


async def shiyanPages(session, d, paper):
    """十堰日报/十堰晚报：首页版面导航给出各版链接，版面页含 PDF 与新闻标题。"""
    origin = f"https://{paper}.10yan.com"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    async with session.get(f"{origin}/?DateChange={stamp}") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    nav = re.search(r"id=bmdh_txt[^>]*>(.*?)</div>", html, re.S)
    if not nav:
        return None
    pages = []
    seen = set()
    for anchor in re.finditer(
        r'<a href="(\?DateChange=\d+&PageChange=([A-Z0-9]+))"[^>]*>([^<]*)</a>', nav.group(1)
    ):
        href, code, label = anchor.group(1), anchor.group(2), " ".join(anchor.group(3).split())
        if code in seen:
            continue
        seen.add(code)
        page_url = urljoin(origin + "/", href)
        async with session.get(page_url) as resp:
            if resp.status != 200:
                continue
            page_html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', page_html) or re.search(
            r"(/uploadfiles/[^\"' ]+\.pdf)", page_html
        )
        pdf_url = (
            urljoin(page_url, pdf.group(1))
            if pdf
            else f"{origin}/uploadfiles/{paper}/{stamp}/{stamp}{code}.pdf"
        )
        async with session.head(pdf_url) as resp:
            if resp.status != 200:
                # 个别版面的 PDF 缺失，回退整版图。
                image = re.search(r"(/uploadfiles/[^\"' ]+Z_\d+[A-Z0-9]+\.jpg)", page_html)
                if not image:
                    continue
                pdf_url = urljoin(page_url, image.group(1))
        titles = []
        main = re.search(r'<div class="main_text" id="main0">(.*?)</div>', page_html, re.S)
        if main:
            for item in re.findall(r"<a[^>]*>(.*?)</a>", main.group(1), re.S):
                title = " ".join(re.sub(r"<[^>]+>", "", item).split())
                if title and title not in titles:
                    titles.append(title)
        pages.append((label or f"第{len(pages) + 1:02d}版", titles, pdf_url))
    return pages or None


async def downloadShiyanDaily(d):
    await downloadImageEdition(
        d, "十堰日报", "syrb_sy", lambda session, day: shiyanPages(session, day, "syrb")
    )


async def downloadShiyanEvening(d):
    await downloadImageEdition(
        d, "十堰晚报", "sywb_sy", lambda session, day: shiyanPages(session, day, "sywb")
    )


SHANWEI_BASE = "http://epaper.shanweinews.net"
SHANWEI_SITE = "2A90839E2034DF53854DA912D5496033"
SHANWEI_VIEWER = f"{SHANWEI_BASE}/u/res/skin/epaper/htm/szb.html?siteid={SHANWEI_SITE}"


async def shanweiIssueId(session, d):
    """ajaxList?issue 按日期返回期号（需先访问查看器拿到 WAF cookie）。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.post(
        f"{SHANWEI_BASE}/u/epaper/issue/{SHANWEI_SITE}/ajaxList?issue",
        data={"issue_time": date, "issueid": ""},
        headers={"X-Requested-With": "XMLHttpRequest", "Referer": SHANWEI_VIEWER},
    ) as resp:
        if resp.status != 200:
            return ""
        data = await resp.json(content_type=None)
    return (data or {}).get("ISSUE_ID") or ""


async def shanweiPages(session, d):
    """汕尾日报：查看器 cookie → 日期查期号 → 版面列表（版名与版面图）。"""
    async with session.get(SHANWEI_VIEWER) as resp:
        if resp.status != 200:
            return None
        await resp.read()
    issue_id = await shanweiIssueId(session, d)
    if issue_id in ("", "0"):
        return None
    async with session.post(
        f"{SHANWEI_BASE}/u/epaper/page/{issue_id}/ajaxList?pages=",
        headers={"X-Requested-With": "XMLHttpRequest", "Referer": SHANWEI_VIEWER},
    ) as resp:
        if resp.status != 200:
            return None
        entries = await resp.json(content_type=None)
    pages = []
    for entry in sorted(entries or [], key=lambda item: int(item.get("page_number") or 0)):
        location = entry.get("page_image_location") or ""
        if not location:
            continue
        pages.append(
            (entry.get("page_name") or f"第{len(pages) + 1:02d}版", [], SHANWEI_BASE + location)
        )
    return pages or None


async def downloadShanweiDaily(d):
    await downloadImageEdition(
        d, "汕尾日报", "swrb", lambda session, day: shanweiPages(session, day)
    )


ZQSB_BASE = "https://epaper.cs.com.cn/zgzqb/html"


async def zqsbPages(session, d):
    """中国证券报：nbs.D 版面页只链接下一版，按 A01、A02… 探测，每版取第 N 个 PDF。"""
    base = f"{ZQSB_BASE}/{d.year:04}-{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        url = f"{base}/nbs.D110000zgzqb_A{number:02d}.htm"
        async with session.get(url) as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            misses = 0
            resp.raise_for_status()
            html = await resp.text()
        pdfs = re.findall(r'href="?([^"\s>]+\.pdf)', html)
        if not pdfs:
            continue
        pdf = pdfs[number - 1] if number - 1 < len(pdfs) else pdfs[0]
        pages.append((f"第{number:02d}版", [], urljoin(url, pdf)))
    return pages or None


async def downloadZgzqb(d):
    await downloadPdfEdition(d, "中国证券报", lambda session, day: zqsbPages(session, day))


ZGZLB_BASE = "https://zgzlb.183read.cc"


async def zlPages(session, d):
    """中国质量报（183read）：日期页给出各版 p 参数，版面页含整版图地址（需 Referer）。"""
    async with session.get(
        f"{ZGZLB_BASE}/?y={d.year:04}&m={d.month:02}&d={d.day:02}"
    ) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    entries = []
    seen = set()
    for match in re.finditer(r'<a href="/\?id=(\d+)&p=(\d+)">([^<]+)</a>', html):
        media, page, label = match.groups()
        if page in seen:
            continue
        seen.add(page)
        entries.append((media, page, " ".join(label.split())))
    pages = []
    for media, page, label in entries:
        async with session.get(f"{ZGZLB_BASE}/?id={media}&p={page}") as resp:
            if resp.status != 200:
                continue
            page_html = await resp.text()
        # 优先 1800 宽的 webp 原图，其次整版 jpg。
        image = re.search(r'(?:src|href)="(https://images\.183read\.cc/[^"]+/1800/\d+\.webp)"', page_html)
        if not image:
            image = re.search(r'src="(https://images\.183read\.cc/[^"]+/image/\d+\.jpg)"', page_html)
        if not image:
            continue
        titles = []
        for match in re.finditer(
            r'<a href="/art\.html\?id=\d+&p=' + re.escape(page) + r'&mid=\d+">(.*?)</a>',
            page_html,
            re.S,
        ):
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(1))).split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, image.group(1)))
    return pages or None


async def downloadZgzlb(d):
    await downloadImageEdition(
        d,
        "中国质量报",
        "zgzlb",
        lambda session, day: zlPages(session, day),
        headers={"Referer": ZGZLB_BASE + "/"},
    )


NSHW_BASE = "http://ep.chinanshw.cn"


async def nshwPages(session, d):
    """中国农村信用合作报：按版号探测 /content/{Y-M}/{D}/{N}，每版有整版图与 PDF（优先 PDF）。"""
    base = f"{NSHW_BASE}/content/{d.year:04}-{d.month:02}/{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 51):
        async with session.get(f"{base}/{number}") as resp:
            if resp.status == 404:
                misses += 1
                if misses >= 2:
                    break
                continue
            raw = await resp.read()
        if len(raw) < 100:
            misses += 1
            if misses >= 2:
                break
            continue
        misses = 0
        html = raw.decode("gb18030", errors="replace")
        title_match = re.search(r"<title>(.*?)</title>", html, re.S)
        title = title_match.group(1).strip() if title_match else ""
        name_match = re.search(r"第(\d+)版[：:]\s*([^_<]*)", title)
        label = (
            f"{int(name_match.group(1)):02d} {name_match.group(2).strip()}".strip()
            if name_match
            else f"第{number:02d}版"
        )
        image_match = re.search(r'src="(/Img/[^"]+\.jpg)[^"]*"', html)
        if not image_match:
            break
        pdfs = re.findall(r"(/Img/[^\"'\s)]+\.pdf)", html)
        if number <= len(pdfs):
            resource = NSHW_BASE + pdfs[number - 1]
        else:
            resource = urljoin(NSHW_BASE + "/", image_match.group(1))
        titles = []
        for match in re.finditer(
            r'<a\b[^>]*href="(/content/[^"]+/\d{6}\.html)"[^>]*>(.*?)</a>', html, re.S
        ):
            title = " ".join(unescape(re.sub(r"<[^>]+>", "", match.group(2))).split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, resource))
    return pages or None


async def downloadNshw(d):
    await downloadImageEdition(d, "中国农村信用合作报", "nshw", lambda session, day: nshwPages(session, day))


QS_API = "https://www.founderfx.cn/web/ebook"
QS_ALBUM = 1731


async def qsPages(session, d):
    """求是：专辑列出各期，按日期取电子刊；版面图来自 img2，catalog 为文章目录。"""
    async with session.get(f"{QS_API}/getAlbumById", params={"id": QS_ALBUM}) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        album = await resp.json(content_type=None)
    issue = None
    for entry in (album.get("data") or {}).get("ebookList") or []:
        try:
            when = datetime.datetime.fromtimestamp(
                int(entry["publishDate"]) / 1000,
                datetime.timezone(datetime.timedelta(hours=8)),
            ).date()
        except (KeyError, TypeError, ValueError):
            continue
        if when == d:
            issue = entry
            break
    if issue is None:
        return None
    catalog = issue.get("catalog") or {}
    if isinstance(catalog, str):
        try:
            catalog = json.loads(catalog)
        except ValueError:
            catalog = {}
    labels = {}
    for entry in (catalog or {}).get("catalogList") or []:
        page = entry.get("page")
        label = " ".join((entry.get("label") or "").split())
        if isinstance(page, int) and label:
            labels.setdefault(page, []).append(label)
    async with session.get(
        f"{QS_API}/epaper/getDaYangByEpaperId", params={"id": issue.get("id"), "module": "ebook"}
    ) as resp:
        resp.raise_for_status()
        dayang = await resp.json(content_type=None)
    pages = []
    for entry in sorted((dayang or {}).get("data") or [], key=lambda e: int(e.get("pageNo") or 0)):
        number = int(entry.get("pageNo") or 0)
        pic = (entry.get("picFile") or "").strip()
        if not pic:
            continue
        image = pic if pic.startswith("http") else "https:" + pic
        pages.append((f"第{number:02d}页", labels.get(number, []), image))
    return pages or None


async def downloadQs(d):
    """求是：合并各页后只写目录书签（不写第 x 页，也没有二级书签）。"""
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages("求是", lambda day: qsPages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, "qiushi")
    writer = PdfWriter()
    for _, labels, path in files:
        first = len(writer.pages)
        writer.append(path)
        for label in labels:
            writer.add_outline_item(title=label, page_number=first)
    output = os.path.join(day_dir, _editionPdf("求是", day))
    writer.write(output)
    writer.close()


async def readerIpPages(session, d, origin, epaper):
    """中国政府采购报/中国财经报（IP 站）：getSZBDate 确认期次，findBmMenu 给出各版，
    getBmDetail 给出文章标题（部分刊物为空）。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    slash = f"{d.year:04}/{d.month:02}/{d.day:02}"
    async with session.post(
        f"{origin}/reader/layout/getSZBDate.do", data={"sj": f"{d.year:04}-{d.month:02}"}
    ) as resp:
        if resp.status != 200:
            return None
        dates = await resp.json(content_type=None)
    if slash not in (dates or []):
        return None
    async with session.post(
        f"{origin}/reader/layout/findBmMenu.do", data={"docPubTime": stamp}
    ) as resp:
        if resp.status != 200:
            return None
        menu = await resp.json(content_type=None)
    if not isinstance(menu, list):
        return None
    pages = []
    for entry in menu:
        bc = str(entry.get("BC") or "").strip()
        pdf = (entry.get("PDPATH") or "").strip()
        variants = entry.get("BM_JPG_URL") or {}
        image = (
            variants.get("JPPATH_ZT")
            or variants.get("JPPATH_BZT")
            or entry.get("JPPATH")
            or ""
        ).strip()
        if not bc or not (pdf or image):
            continue
        async with session.post(
            f"{origin}/reader/layout/getBmDetail.do", data={"bc": bc, "docpubtime": slash}
        ) as resp:
            detail = []
            if resp.status == 200:
                try:
                    detail = await resp.json(content_type=None)
                except ValueError:
                    detail = []
        titles = []
        for item in detail if isinstance(detail, list) else []:
            title = " ".join((item.get("DOCTITLE") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((bc, titles, urljoin(f"{origin}/{epaper}/", pdf or image)))
    return pages or None


async def downloadReaderIp(d, paper_name, code, origin, epaper):
    await downloadImageEdition(
        d, paper_name, code, lambda session, day: readerIpPages(session, day, origin, epaper)
    )


async def downloadCgpIp(d):
    await downloadImageEdition(
        d, "中国政府采购报", "cgp_ip",
        lambda session, day: readerIpPages(session, day, "http://114.118.9.73:81", "zcb/epaper"),
    )


async def downloadCjbIp(d):
    await downloadImageEdition(
        d, "中国财经报", "cjb_ip",
        lambda session, day: readerIpPages(session, day, "http://114.118.9.73", "epaper"),
    )


async def downloadMasrb(d):
    await downloadImageEdition(
        d, "马鞍山日报", "masrb", lambda session, day: massJztPages(session, day, "masrb")
    )


async def downloadWjwb(d):
    await downloadImageEdition(
        d, "皖江晚报", "wjwb", lambda session, day: massJztPages(session, day, "wjwb")
    )


async def downloadBzrb(d):
    await downloadPdfEdition(d, "滨州日报", bzrbPages)


async def gdkjbPages(session, d):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(session, f"https://cdn.gdkjb.com/epaper/kejibao/{stamp}/{{page}}_Print.pdf")


async def downloadGdkjb(d):
    await downloadPdfEdition(d, "广东科技报", gdkjbPages)


async def downloadJiangxiDaily(d):
    # 站点 HTTPS 证书无效，仅对该来源关闭证书校验。
    await downloadListedEdition(
        d, "江西日报", "jxrb",
        lambda day: f"https://epaper.jxxw.com.cn/html/{day.year:04}-{day.month:02}/{day.day:02}/node_1.htm?v=1",
        insecure=True,
    )


JX_EPAPER_INDEX = "https://jiangxi.jxnews.com.cn/pdf/index.shtml"


def _weakTlsContext():
    """部分老站点证书较弱，OpenSSL 默认安全级别会拒绝握手，仅对这些来源降级。"""
    context = ssl.create_default_context()
    context.set_ciphers("DEFAULT@SECLEVEL=1")
    return context


async def jxIssueUrl(session, list_url, paper_name, d):
    """在江西数字平台列表页里按“报纸名YYYY-MM-DD”找到当天的期次页面。"""
    async with session.get(list_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = (await resp.read()).decode("gb18030", errors="replace")
    target = f"{paper_name}{d.year:04}-{d.month:02}-{d.day:02}"
    for anchor in re.finditer(r'<a\b[^>]*href="([^"]*)"[^>]*>(.*?)</a>', html, re.S | re.I):
        text = " ".join(re.sub(r"<[^>]+>", "", anchor.group(2)).split())
        if text == target:
            return urljoin(list_url, anchor.group(1))
    return None


async def jxPages(session, d, paper_name, fm_code):
    """江西数字平台：期次页里“查看大图”的高清整版图链接。"""
    url = await jxIssueUrl(session, JX_EPAPER_INDEX, paper_name, d)
    if url is None:
        url = await jxIssueUrl(
            session, f"https://jiangxi.jxnews.com.cn/pdf/{fm_code}fm/index.shtml", paper_name, d
        )
    if url is None:
        return None
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = (await resp.read()).decode("gb18030", errors="replace")
    images = []
    for match in re.finditer(r'href="(http[^"]*szpt[^"]*\.jpg)"', html, re.I):
        image = match.group(1)
        if image not in images:
            images.append(image)
    if not images:
        return None
    return [(f"第{index:02d}版", [], image) for index, image in enumerate(images, 1)]


async def downloadJndsb(d):
    await downloadImageEdition(
        d, "江南都市报", "jndsb", lambda session, day: jxPages(session, day, "江南都市报", "jndsb"),
        ssl_context=_weakTlsContext(),
    )


async def downloadJxfzb(d):
    await downloadImageEdition(
        d, "新法治报", "jxfzb", lambda session, day: jxPages(session, day, "新法治报", "xfzb"),
        ssl_context=_weakTlsContext(),
    )


JYB_SITE = "https://paper.jyb.cn"
JYB_BASE = f"{JYB_SITE}/zgjyb"


async def _jybProbe(session, url, referer):
    async with session.get(url, headers={"Range": "bytes=0-0", "Referer": referer}) as resp:
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if resp.status in (200, 206) and content_type.startswith("image/"):
            await resp.content.read(1)
            return True
    return False


async def jybPages(session, d):
    """中国教育报：版面页列出全部版面，整版图为 resfile/{ym}/{day}/{NN}/zgjyb-{stamp}-{NNN}.jpg。

    站点要求 ASP.NET 会话（见 downloadZgjyb），且对连续请求限速，因此逐版探测。
    """
    index = f"{JYB_BASE}/html/{d.year:04}-{d.month:02}/{d.day:02}/node_1.htm?v=1"
    async with session.get(index) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    editions = []
    seen = set()
    for match in re.finditer(
        r'<a[^>]+href="(node_\d+\.htm)"[^>]*>\s*第\s*(\d+)\s*版[：:]\s*([^<]*)</a>', html
    ):
        node, number, name = match.groups()
        number = int(number)
        if number in seen:
            continue
        seen.add(number)
        label = f"第{number:02d}版"
        if name.strip():
            label += f" {name.strip()}"
        editions.append((number, label, urljoin(index, node)))
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    pages = []
    for number, label, node_url in editions:
        image = (
            f"{JYB_BASE}/resfile/{d.year:04}-{d.month:02}/{d.day:02}/"
            f"{number:02d}/zgjyb-{stamp}-{number:03d}.jpg"
        )
        if await _jybProbe(session, image, node_url):
            pages.append((label, [], image))
        await asyncio.sleep(2)
    return pages or None


async def downloadZgjyb(d):
    # 站点只提供 AES128-SHA 等旧式套件，且整版图需要 ASP.NET 会话。
    context = _weakTlsContext()
    connector = aiohttp.TCPConnector(ssl=context)
    timeout = aiohttp.ClientTimeout(total=90)
    async with aiohttp.ClientSession(
        headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True, connector=connector,
        timeout=timeout,
    ) as session:
        async with session.get(f"{JYB_SITE}/common/top.aspx") as resp:
            await resp.read()
        day, pages = await _recentPages("中国教育报", lambda day: jybPages(session, day), d, days=3)
        cookie = "; ".join(f"{item.key}={item.value}" for item in session.cookie_jar)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    referer = f"{JYB_BASE}/html/{day.year:04}-{day.month:02}/{day.day:02}/node_1.htm?v=1"
    files = await downloadImagePages(
        pages, day_dir, "zgjyb", {"Cookie": cookie, "Referer": referer}, context, delay=3,
        timeout=timeout,
    )
    await mergeFiles(os.path.join(day_dir, _editionPdf("中国教育报", day)), files)


async def hrbPages(session, d):
    """哈尔滨日报微报纸:导航页列出各版标题与文章,高清图 = 缩略图 URL 换成 _h.jpg。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    base = f"https://harbin.joyhua.cn/hebrb/{stamp}/mhtml/"
    async with session.get(f"{base}index.htm") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pages = []
    for block in re.finditer(
        r'<div class="nav-panel-heading">第\s*(\d+)\s*版\s*([^<]*)</div>\s*'
        r'<ul class="nav-list-group">(.*?)</ul>',
        html,
        re.S,
    ):
        number = int(block.group(1))
        name = block.group(2).strip()
        titles = []
        for anchor in re.finditer(r'<a\b[^>]*>(.*?)</a>', block.group(3), re.S):
            title = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        # 第 1 版是 index.jpg，第 N 版（N≥2）是 page_{N-1:02d}.jpg。
        image = "index" if number == 1 else f"page_{number - 1:02d}"
        pages.append((f"{number:02d} {name}".strip(), titles, f"{base}{image}_h.jpg"))
    return pages or None


async def downloadHarbinDaily(d):
    await downloadImageEdition(d, "哈尔滨日报", "hrb", hrbPages)


JOYHUA_XWB = "https://xwb.joyhua.cn"


async def xwbPages(session, d):
    """新晚报：Joyhua 微报纸，索引页列出各版文章；整版图把缩略图 URL 换成 _h.jpg。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    index = f"{JOYHUA_XWB}/xwb/{stamp}/mhtml/index.htm"
    async with session.get(index) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    names = {}
    for match in re.finditer(r"第(\d+)版\s*([^<]*)", html):
        names.setdefault(int(match.group(1)), match.group(2).strip())
    news = {}
    for match in re.finditer(r'href="page_(\d+)_content_[^"]*"[^>]*>([^<]*)</a>', html):
        number = int(match.group(1))
        title = " ".join(unescape(match.group(2)).split())
        if title and title not in news.setdefault(number, []):
            news[number].append(title)
    pages = []
    for number in sorted(set(names) | set(news)):
        label = f"第{number:02d}版" + (f" {names[number]}" if names.get(number) else "")
        pages.append((label, news.get(number, []), urljoin(index, f"page_{number:02d}_h.jpg")))
    return pages or None


async def downloadXwb(d):
    await downloadImageEdition(d, "新晚报", "xwb", xwbPages)


BBT_API = "https://epaperapi.bbtnews.com.cn/api/newspaper"
BBT_HEADERS = {
    "Origin": "https://epaper.bbtnews.com.cn",
    "Referer": "https://epaper.bbtnews.com.cn/",
    "X-Requested-With": "XMLHttpRequest",
}


async def bbtPages(session, d):
    """北京商报：接口按日期给出各版原版 PDF、版名与整版图。"""
    async with session.post(
        f"{BBT_API}/getPageNewList",
        data={"id": 0, "date": f"{d.year:04}{d.month:02}{d.day:02}"},
        headers=BBT_HEADERS,
    ) as resp:
        if resp.status != 200:
            return None
        payload = await resp.json(content_type=None)
    rows = (payload or {}).get("data") or []
    if not rows:
        return None
    pages = []
    for row in sorted(rows, key=lambda entry: int(entry.get("pageorder") or 0)):
        pdf = row.get("pdf")
        if not pdf:
            continue
        label = f"第{row.get('pageno') or len(pages) + 1}版"
        if row.get("pagename"):
            label += f" {row['pagename']}"
        pages.append((label, [], f"https://epaperapi.bbtnews.com.cn/upload/music/{pdf}"))
    return pages or None


async def downloadBbt(d):
    await downloadPdfEdition(d, "北京商报", bbtPages, headers=BBT_HEADERS)


CSWB_BASE = "http://www.cswb.cn"


async def cswbPages(session, d):
    """长沙晚报:索引页列出各版,每版一个可下载 PDF,版页里有文章标题。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    index = f"{CSWB_BASE}/default.php?mod=newspaper&a=gen_one&channel_id=15&publish_date={date}"
    async with session.get(index) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    editions = []
    seen = set()
    for match in re.finditer(
        r'href="[^"]*newspaper_page_id=(\d+)"[^>]*>([^<]*)</a>', html
    ):
        page_id, label = match.group(1), match.group(2).strip()
        if page_id in seen or not label:
            continue
        seen.add(page_id)
        named = re.match(r"(.*)\((\d+)\)", label)
        title = f"{int(named.group(2)):02d} {named.group(1).strip()}" if named else label
        editions.append((page_id, title))
    if not editions:
        return None
    pages = []
    for page_id, title in editions:
        titles = []
        page_url = (
            f"{CSWB_BASE}/default.php?mod=newspaper&a=gen_one&channel_id=15"
            f"&publish_date={date}&newspaper_page_id={page_id}"
        )
        async with session.get(page_url) as resp:
            if resp.status == 200:
                page_html = await resp.text()
                for anchor in re.finditer(
                    r'<a\b[^>]*href="[^"]*newspaper_article-detail-[^"]*"[^>]*>(.*?)</a>',
                    page_html,
                    re.S,
                ):
                    article = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
                    if article and article not in titles:
                        titles.append(article)
        pdf = (
            f"{CSWB_BASE}/default.php?mod=newspaper_page"
            f"&a=download_newspaper_page_pdf&newspaper_page_id={page_id}"
        )
        pages.append((title, titles, pdf))
    return pages or None


async def downloadChangshaEvening(d):
    await downloadPdfEdition(d, "长沙晚报", cswbPages)


WLMQ_BASE = "http://szb.xinjiangnet.com.cn"


async def wlmqPages(session, d):
    """乌鲁木齐晚报:版面页的高清图为 page_NN.jpg（索引内嵌的是 438px 缩略图）,
    每版页面里的图片热点图给出该版文章标题。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    index_url = f"{WLMQ_BASE}/Html/szbz/{stamp}/Index.Html"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = (await resp.read()).decode("gb18030", errors="replace")
    editions = []
    seen = set()
    for match in re.finditer(r"第([A-Za-z]*\d+)版[：:]\s*([^<\n]{0,40})", html):
        version = match.group(1)
        if version in seen:
            continue
        seen.add(version)
        editions.append((version, match.group(2).strip()))
    pages = []
    for version, name in editions:
        number = int(re.search(r"\d+", version).group())
        page_url = (
            index_url if number == 1 else f"{WLMQ_BASE}/Html/szbz/{stamp}/szbzA{number:02d}.Html"
        )
        titles = []
        async with session.get(page_url) as resp:
            if resp.status == 200:
                page_html = (await resp.read()).decode("gb18030", errors="replace")
                hot_map = re.search(r"<map[^>]*>(.*?)</map>", page_html, re.S | re.I)
                if hot_map:
                    for tip in re.findall(r"tips=['\"]([^'\"]*)['\"]", hot_map.group(1)):
                        title = " ".join(tip.split())
                        if title and title not in titles:
                            titles.append(title)
        pages.append((f"{version} {name}".strip(), titles, f"{WLMQ_BASE}/szbz/{stamp}/page_{number:02d}.jpg"))
    return pages or None


async def downloadWulumuqiEvening(d):
    await downloadImageEdition(d, "乌鲁木齐晚报", "wlmqwb", wlmqPages)


XM_EPAPER_BASE = "https://epaper.xmrb.com"


async def xmEpaperPages(session, d, paper):
    """厦门日报报系(amucsite 平台):索引页列出各版 node 页,每版一个 PDF 与文章链接。"""
    stamp = f"{d.year:04}{d.month:02}/{d.day:02}"
    index = f"{XM_EPAPER_BASE}/{paper}/pc/col/{stamp}/index.html"
    async with session.get(index) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    editions = []
    for match in re.finditer(r'<a\b[^>]*href="([^"]*node_[^"]*)"[^>]*>(.*?)</a>', html, re.S):
        text = " ".join(re.sub(r"<[^>]+>", " ", match.group(2)).split())
        edition = re.match(r"第([A-Za-z]*\d+)版\s*(.*)", text)
        version = edition.group(1) if edition else ""
        name = edition.group(2).strip() if edition else text
        editions.append((urljoin(index, match.group(1)), f"{version} {name}".strip()))
    pages = []
    for node_url, title in editions:
        async with session.get(node_url) as resp:
            if resp.status != 200:
                continue
            node_html = await resp.text()
        pdf_match = re.search(r'href="([^"]+\.pdf[^"]*)"', node_html)
        if not pdf_match:
            continue
        titles = []
        for anchor in re.finditer(
            r'<a\b[^>]*href="[^"]*con/[^"]*"[^>]*>(.*?)</a>', node_html, re.S
        ):
            article = " ".join(re.sub(r"<[^>]+>", "", anchor.group(1)).split())
            if article and article not in titles:
                titles.append(article)
        pages.append((title or f"第{len(pages) + 1:02d}版", titles, urljoin(node_url, pdf_match.group(1))))
    return pages or None


async def downloadXmrb(d):
    await downloadPdfEdition(d, "厦门日报", lambda session, day: xmEpaperPages(session, day, "xmrb"))


async def downloadXmwb(d):
    await downloadPdfEdition(d, "厦门晚报", lambda session, day: xmEpaperPages(session, day, "xmwb"))


async def downloadCommonTalk(d):
    await downloadPdfEdition(d, "COMMONTALK WEEKLY", lambda session, day: xmEpaperPages(session, day, "syzk"))


async def xinminPaperPages(session, d, paper, number_format, max_misses=3):
    """新民报系:期次页 /html/{paper}/{ymd}/{版号}/,PDF 在 img1.xinmin.cn。"""
    ymd = f"{d.year:04}-{d.month:02}-{d.day:02}"
    mmdd = f"{d.month:02}{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 101):
        code = number_format.format(number=number)
        url = f"https://paper.xinmin.cn/html/{paper}/{ymd}/{code}/"
        async with session.get(url) as resp:
            if resp.status != 200:
                misses += 1
                if misses >= max_misses:
                    break
                continue
            html = await resp.text()
        pdf_match = re.search(
            rf'href="(//img1\.xinmin\.cn/{paper}/{ymd}/{re.escape(code)}\d*\.pdf)"', html
        )
        if not pdf_match:
            misses += 1
            if misses >= max_misses:
                break
            continue
        misses = 0
        title_match = re.search(rf"第\s*{re.escape(code)}\s*版[：:]\s*([^<\">]+)", html)
        title = (
            f"{code} {title_match.group(1).strip()}" if title_match else f"第{code}版"
        )
        pages.append((title, _content_titles(html), "https:" + pdf_match.group(1)))
    return pages or None


async def downloadXmzk(d):
    await downloadPdfEdition(
        d, "新民周刊", lambda session, day: xinminPaperPages(session, day, "xmzk", "{number}")
    )


async def downloadJtzk(d):
    await downloadPdfEdition(
        d, "新民晚报-家庭周刊", lambda session, day: xinminPaperPages(session, day, "home", "{number:02}")
    )


async def zmdPages(session, d, paper):
    """驻马店日报/天中晚报:版面页按顺序列出全天 PDF,另有每版文章标题。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    base = f"http://{paper}.zmdnews.cn/{paper}/{stamp}/html/"
    async with session.get(base + "index.htm") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    pdfs = []
    for match in re.finditer(r'href="([^"]+\.pdf)"', html):
        pdf = urljoin(base + "index.htm", match.group(1))
        if pdf not in pdfs:
            pdfs.append(pdf)
    editions = []
    for match in re.finditer(r'<a\b[^>]*>第\s*(\d+)\s*版[：:]\s*([^<]+)</a>', html):
        number = int(match.group(1))
        if all(entry[0] != number for entry in editions):
            editions.append((number, match.group(2).strip()))
    pages = []
    for index, (number, name) in enumerate(editions):
        if index >= len(pdfs):
            break
        titles = []
        page_url = base + ("index.htm" if index == 0 else f"page_{index - 1:02d}.htm")
        async with session.get(page_url) as resp:
            if resp.status == 200:
                titles = _content_titles(await resp.text())
        pages.append((f"{number:02d} {name}", titles, pdfs[index]))
    return pages or None


async def downloadZmdrb(d):
    await downloadPdfEdition(d, "驻马店日报", lambda session, day: zmdPages(session, day, "zmdrb"))


async def downloadTzwbZmd(d):
    await downloadPdfEdition(d, "天中晚报", lambda session, day: zmdPages(session, day, "tzwb"))


async def jnrbPages(session, d):
    """济宁日报:方正 PC 版面系统,每版一个 PDF。"""
    stamp = f"{d.year:04}{d.month:02}/{d.day:02}"
    root = f"http://epaper.jn001.com/layout/{stamp}"
    async with session.get(f"{root}/node_01.html") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    numbers = []
    for match in re.finditer(r'href="[^"]*node_(\d+)\.html"', html):
        number = int(match.group(1))
        if number not in numbers:
            numbers.append(number)
    pages = []
    for number in sorted(numbers):
        node = f"{root}/node_{number:02d}.html"
        async with session.get(node) as resp:
            if resp.status != 200:
                continue
            node_html = await resp.text()
        pdf_match = re.search(r'href="([^"]+\.pdf)"', node_html)
        if not pdf_match:
            continue
        pages.append((f"第{number:02d}版", _content_titles(node_html), urljoin(node, pdf_match.group(1))))
    return pages or None


async def downloadJnrb(d):
    await downloadPdfEdition(d, "济宁日报", jnrbPages)


async def hbqnPages(session, d):
    """河北青年报:电子报接口按日期返回整版图列表。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get("https://www.hbynet.net/news_paper/newsPaperByDate.do") as resp:
        if resp.status != 200:
            return None
        payload = await resp.json(content_type=None)
    rows = ((payload or {}).get("data") or {}).get("rows") or []
    entry = next((row for row in rows if row.get("data") == date), None)
    if not entry:
        return None
    async with session.get(
        "https://www.hbynet.net/news_paper/newsPaperByList.do",
        params={"date": date, "type": entry.get("type") or "1"},
    ) as resp:
        if resp.status != 200:
            return None
        payload = await resp.json(content_type=None)
    images = ((payload or {}).get("data") or {}).get("rows") or []
    pages = []
    for index, image in enumerate(images, 1):
        if not image:
            continue
        pages.append((f"第{index:02d}版", [], urljoin("https://www.hbynet.net/", image)))
    return pages or None


async def downloadHbqn(d):
    await downloadImageEdition(d, "河北青年报", "hbqn", hbqnPages)


async def dltvPages(session, d):
    index = (
        f"https://szb.dltv.cn/epaper/dlrb/pc/layout/"
        f"{d.year:04}{d.month:02}/{d.day:02}/node_A01.html"
    )
    return await layoutNodePages(session, index, r'href="([^"]+\.pdf)"')


async def downloadDalianDaily(d):
    # 站点证书域名不匹配，仅对该来源关闭证书校验。
    await downloadPdfEdition(d, "大连日报", dltvPages, insecure=True)


async def probePages(session, url_template, max_misses=2):
    """逐版探测：从第 1 版起，连续缺版（或非 200）时结束。模板支持 {page}/{page02}/{page03}。"""
    pages = []
    misses = 0
    for number in range(1, 101):
        url = url_template.format(page=number, page02=f"{number:02d}", page03=f"{number:03d}")
        async with session.get(url, headers={"Range": "bytes=0-0"}) as resp:
            content_type = (resp.headers.get("Content-Type") or "").lower()
            is_resource = content_type.startswith("image/") or "pdf" in content_type
            if resp.status not in (200, 206) or (content_type and not is_resource):
                misses += 1
                if misses >= max_misses or number == 1:
                    break
                continue
            await resp.content.read(1)
        pages.append((f"第{number:02d}版", [], url))
    return pages or None


async def guangxiPages(session, d):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"https://ssw.gxrb.com.cn/newspaper/epaper/gxrb/{date}/{{page03}}/gxrb{stamp}{{page03}}.pdf",
    )


async def downloadGuangxiDaily(d):
    await downloadPdfEdition(d, "广西日报", guangxiPages)


GXRB_API = "https://ssw.gxrb.com.cn/json/interface/epaper/api.php"


async def gxrbFamilyPages(session, d, code):
    """广西日报系：api.php 的 H5 版面页列出各版整版图与文章标题。

    接口对无当期的日期会静默返回最近一期，因此校验页面标题中的日期。
    """
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(GXRB_API, params={"name": code, "date": date}) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    title_match = re.search(r"<title>\s*(\d{4}-\d{2}-\d{2})", html)
    if not title_match or title_match.group(1) != date:
        return None
    entries = []
    for chunk in html.split('<div class="swiper-slide">')[1:]:
        image = re.search(r'<img[^>]*\ss="([^"]+)"', chunk)
        if not image:
            continue
        page_id = re.search(r'id="pic-(\d+)"', chunk)
        number = int(page_id.group(1)) if page_id else len(entries) + 1
        titles = []
        for area in re.finditer(r'<area[^>]*title="([^"]*)"', chunk):
            title = " ".join(unescape(area.group(1)).split())
            if title and title not in titles:
                titles.append(title)
        entries.append((number, titles, urljoin("https://ssw.gxrb.com.cn/", image.group(1))))
    entries.sort()
    return [(f"第{number:02d}版", titles, image) for number, titles, image in entries] or None


async def downloadGxrbFamily(d, paper_name, code):
    await downloadImageEdition(
        d, paper_name, code, lambda session, day: gxrbFamilyPages(session, day, code)
    )


async def downloadGuilinPaper(d, paper_name, channel, prefix):
    await downloadIssueIndexEdition(
        d, paper_name, prefix,
        lambda day: f"https://epaper.guilinlife.com/{channel}/{prefix}/{day.year:04}{day.month:02}{day.day:02}/IssueIndex.htm",
    )


async def downloadGuilinDaily(d):
    await downloadGuilinPaper(d, "桂林日报", "glrbpc", "glrb")


async def downloadGuilinEvening(d):
    await downloadGuilinPaper(d, "桂林晚报", "glwbpc", "glwb")


JNSB_BASE = "http://jnsb.e23.cn"
JNSB_INDEX = "http://rkb.e23.cn/index.json"
JNSB_TZ = datetime.timezone(datetime.timedelta(hours=8))


async def jnsbLatestDate(session, code):
    """rkb.e23.cn/index.json 列出各报最新一期：paperCode → paperDate（毫秒时间戳）。"""
    async with session.get(JNSB_INDEX) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    for entry in data or []:
        if (entry.get("paperCode") or "").strip() != code:
            continue
        millis = entry.get("paperDate")
        if isinstance(millis, (int, float)):
            return datetime.datetime.fromtimestamp(millis / 1000, JNSB_TZ).date()
    return None


async def jnsbPages(session, d, code):
    """济南日报系：index.json 给出最新版面日期，data.json 给出各版整版图与文章标题。"""
    if await jnsbLatestDate(session, code) != d:
        return None
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"{JNSB_BASE}/{code}/html/{d.year:04}/{stamp}/data.json"
    async with session.get(url) as resp:
        if resp.status == 404 or "json" not in (resp.headers.get("Content-Type") or "").lower():
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in sorted(data or [], key=lambda page: str(page.get("pageNo") or "")):
        image = page.get("pageImg")
        if not image:
            continue
        number = str(page.get("pageNo") or "").strip()
        name = (page.get("pageName") or "").strip()
        label = " ".join(part for part in (number, name) if part) or "版面"
        titles = []
        for article in page.get("onePageArticleList") or []:
            title = " ".join((article.get("mainTitle") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, urljoin(url, image)))
    return pages or None


async def downloadJnsbFamily(d, paper_name, code, prefix):
    await downloadImageEdition(
        d, paper_name, prefix, lambda session, day: jnsbPages(session, day, code)
    )


XINAIR_BASE = "https://h5.newaircloud.com/api"
XINAIR_VERSION = "1.0"
XINAIR_SOURCE = "1"


def xinairSignParams(sid):
    """newaircloud 接口的签名参数：tenant=md5(md5(sid))，srcKey=tenant+nonce+timestamp+version。"""
    tenant = hashlib.md5(hashlib.md5(sid.encode()).hexdigest().encode()).hexdigest()
    nonce = (uuid.uuid4().hex + uuid.uuid4().hex)[:36]
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    device = uuid.uuid4().hex + "device"
    src_key = tenant + nonce + timestamp + XINAIR_VERSION
    headers = {"tenant": tenant, "nonce": nonce, "timestamp": timestamp, "version": XINAIR_VERSION}
    return headers, device, src_key


async def xinairPages(session, d, sid, cid, api=XINAIR_BASE):
    """西宁晚报（newaircloud）：先取 authtoken，再按日期取各版整版图与文章标题。

    sign = sha1(srcKey + 参数值拼接 + deviceID + source [+ authtoken])。
    """
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    headers, device, src_key = xinairSignParams(sid)
    sign = hashlib.sha1((src_key + device + XINAIR_SOURCE).encode()).hexdigest()
    token_data = None
    async with session.post(
        f"{api}/getAppToken",
        data={"sid": sid, "deviceID": device, "source": XINAIR_SOURCE, "sign": sign},
        headers=headers,
    ) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        token_data = await resp.json(content_type=None)
    token = (token_data or {}).get("authtoken")
    if not token:
        return None
    headers, device, src_key = xinairSignParams(sid)
    layout_sign = hashlib.sha1(
        (src_key + cid + device + XINAIR_SOURCE + token).encode()
    ).hexdigest()
    params = {
        "sid": sid,
        "cid": cid,
        "date": date,
        "version": 1,
        "deviceID": device,
        "source": XINAIR_SOURCE,
        "sign": layout_sign,
    }
    async with session.get(
        f"{api}/getLayoutsDy", params=params, headers={**headers, "authtoken": token}
    ) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for layout in (data or {}).get("layouts") or []:
        image = layout.get("picUrl")
        if not image:
            continue
        # 图片服务支持 @{宽度}w 后缀：按版面逻辑宽度取图，至少 2000 宽。
        try:
            target = max(int(layout.get("width") or 0), 2000)
        except (TypeError, ValueError):
            target = 2000
        image = f"{image}@{target}w"
        label = " ".join(dict.fromkeys(
            part
            for part in ((layout.get("layoutName") or "").strip(), (layout.get("name") or "").strip())
            if part
        )) or "版面"
        titles = []
        for item in layout.get("list") or []:
            title = " ".join((item.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, image))
    return pages or None


async def downloadZgysb(d):
    await downloadImageEdition(
        d,
        "中国艺术报",
        "zgysb",
        lambda session, day: xinairPages(
            session, day, "zgysb", "10228", api="https://app.art1995.cn/api"
        ),
    )


async def downloadJiuquan(d):
    await downloadImageEdition(
        d, "酒泉日报", "jqrb", lambda session, day: xinairPages(session, day, "jqrmt", "10341")
    )


async def downloadBaiyin(d):
    await downloadImageEdition(
        d, "白银日报", "byrb_by", lambda session, day: xinairPages(session, day, "byrm", "10349")
    )


async def downloadXiningEvening(d):
    await downloadImageEdition(
        d, "西宁晚报", "xnwb", lambda session, day: xinairPages(session, day, "xiningwb", "10322")
    )


CAAC_BASE = "http://epaper.caacmedia.cn:81"
CAAC_CHANNEL = "12168"


async def caacPages(session, d):
    """中国民航报：搜索页按日期+版面号给出每版 PDF、版名与文章标题（GBK 页面）。"""
    date = f"{d.year:04}.{d.month:02}.{d.day:02}"
    pages = []
    misses = 0
    for number in range(1, 25):
        url = (
            f"{CAAC_BASE}/search?channelid={CAAC_CHANNEL}"
            f"&searchword=pubdate={date}*page2={number:03d}"
        )
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = (await resp.read()).decode("gbk", errors="replace")
        pdf = re.search(r"(/pdffiles/[^\"'\s#]+\.pdf)", html)
        if not pdf:
            misses += 1
            if misses >= 2:
                break
            continue
        misses = 0
        name = re.search(r"第(\d+)版[：:]\s*([^<'\"\r\n]*)", html)
        label = f"{int(name.group(1)):02d} {name.group(2).strip()}" if name else f"第{number:03d}版"
        titles = []
        datalist = re.search(r'<span id="datalist">(.*?)</span>\s*<map', html, re.S)
        if datalist:
            for span in re.findall(r"<span[^>]*>(.*?)</span>", datalist.group(1), re.S):
                title = " ".join(re.sub(r"<[^>]+>", "", span).split())
                if title and title not in titles:
                    titles.append(title)
        pages.append((label, titles, urljoin(CAAC_BASE + "/", pdf.group(1))))
    return pages or None


async def downloadCaac(d):
    await downloadPdfEdition(d, "中国民航报", caacPages)


CNFOOD_BASE = "https://www.cnfood.cn"


async def cnfoodPages(session, d):
    """中国食品报：电子报按 index 逐版给出整版图，热点区域给出文章标题。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    pages = []
    for index in range(100):
        url = f"{CNFOOD_BASE}/electronic?qdate={date}&index={index}"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = await resp.text()
        image = re.search(
            r'<a href="(https://cnfood\.cn:9000/spbao/\d+/' + stamp + r'/[^"]+)"[^>]*>\s*<img[^>]+alt="([^"]*)"',
            html,
        )
        if not image:
            break
        if image.group(1) in {page[2] for page in pages}:
            # 超出最后一版后站点会回绕到第 1 版。
            break
        label = re.sub(r"^\d{4}-\d{2}-\d{2}\s*", "", unescape(image.group(2))).strip()
        number = re.search(r"第(\d+)版[：:]\s*(.*)", label)
        title = (
            f"{int(number.group(1)):02d} {number.group(2).strip()}".strip()
            if number
            else (label or f"第{index + 1:02d}版")
        )
        titles = []
        for match in re.finditer(r'<a\b[^>]*title="([^"]*)"[^>]*class="electronic-hotspot"', html):
            article = " ".join(unescape(match.group(1)).split())
            if article and article not in titles:
                titles.append(article)
        pages.append((title, titles, image.group(1)))
    return pages or None


async def downloadCnfood(d):
    await downloadImageEdition(d, "中国食品报", "cnfood", lambda session, day: cnfoodPages(session, day))


RMYDB_BASE = "https://rmydb.cnii.com.cn"


async def rmydbPages(session, d):
    """人民邮电：data.json 给出各版整版图与文章标题。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    url = f"{RMYDB_BASE}/html/{d.year:04}/{stamp}/data.json"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in sorted(data or [], key=lambda page: str(page.get("pageNo") or "")):
        image = page.get("pageImg")
        if not image:
            continue
        number = str(page.get("pageNo") or "").strip()
        name = (page.get("pageName") or "").strip()
        label = " ".join(part for part in (number, name) if part) or "版面"
        titles = []
        for article in page.get("onePageArticleList") or []:
            title = " ".join((article.get("mainTitle") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((label, titles, urljoin(url, image)))
    return pages or None


async def downloadRmydb(d):
    # 站点证书链不完整，仅该来源关闭证书校验。
    await downloadImageEdition(
        d, "人民邮电", "rmydb", lambda session, day: rmydbPages(session, day), ssl_context=False
    )


ZMDXW_BASE = "https://www.zmdxw.com"


async def zmdxwPages(session, d):
    """中煤地质报：日期页列出各版链接，每版页面含整版 PDF。"""
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    url = f"{ZMDXW_BASE}/index/index/index.html?markdate={date}"
    async with session.get(url) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    links = []
    for match in re.finditer(r'href="(/index/index/index\.html\?release_id=\d+&(?:amp;)?paper_id=\d+)"', html):
        link = match.group(1).replace("&amp;", "&")
        if link not in links:
            links.append(link)
    if not links:
        links = [None]
    pages = []
    seen = set()
    for link in links:
        if link is None:
            page_html = html
        else:
            async with session.get(ZMDXW_BASE + link) as resp:
                if resp.status != 200:
                    continue
                page_html = await resp.text()
        pdf = re.search(r"(/data/attached/pdf/[^\"' ]+\.pdf)", page_html)
        if not pdf or pdf.group(1) in seen:
            continue
        seen.add(pdf.group(1))
        number = re.search(r"第(\d+)版", page_html)
        order = int(number.group(1)) if number else len(pages) + 1
        pages.append((order, f"第{order:02d}版", urljoin(ZMDXW_BASE + "/", pdf.group(1))))
    pages.sort()
    return [(label, [], url) for _, label, url in pages] or None


NTFABU_BASE = "https://nginx-ntfb.ntfabu.com/ntfb/zgnt"


async def ntfabuPages(session, d, paper):
    """南通日报/江海晚报：版面页之间没有相互链接，按 node_A01、A02… 顺序探测，每版取 PDF。"""
    base = f"{NTFABU_BASE}/{paper}/pc"
    stamp = f"{d.year:04}{d.month:02}/{d.day:02}"
    pages = []
    seen = set()
    for number in range(1, 101):
        url = f"{base}/layout/{stamp}/node_A{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            resp.raise_for_status()
            html = await resp.text()
        # data-pdfUrl 恒为首页 PDF，真实地址在注释中的 href 里，优先取 href。
        pdf = re.search(r'href="([^"]+\.pdf)"', html) or re.search(r'data-pdfUrl="([^"]+\.pdf)"', html)
        if not pdf or pdf.group(1) in seen:
            continue
        seen.add(pdf.group(1))
        name = re.search(r"第([A-Z]\d+)版[：:\s]*([^<]*)", html)
        if name:
            label = f"{name.group(1)} {name.group(2).strip()}".strip()
        else:
            title_match = re.search(r"<title>([^<]*)</title>", html, re.S)
            title = " ".join(title_match.group(1).split()) if title_match else ""
            label = f"A{number:02d} {title}".strip() if title else f"第A{number:02d}版"
        pages.append((label, [], urljoin(url, pdf.group(1))))
    return pages or None


async def downloadNtrb(d):
    await downloadPdfEdition(d, "南通日报", lambda session, day: ntfabuPages(session, day, "ntrbszb"))


async def downloadJhwb(d):
    await downloadPdfEdition(d, "江海晚报", lambda session, day: ntfabuPages(session, day, "jhwbszb"))


async def downloadZmdxw(d):
    await downloadPdfEdition(d, "中煤地质报", lambda session, day: zmdxwPages(session, day))


WHNEWS_LIST = "https://www.whnews.cn/news/node_34286.htm"


async def whnewsPages(session, d):
    """威海日报：掌上日报栏目每天一个条目，条目页内是各版整版图，拼接为 PDF。"""
    target = f"{d.year:04}-{d.month:02}-{d.day:02}"
    async with session.get(WHNEWS_LIST) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    link = None
    for match in re.finditer(
        r'<a href="([^"]+)"[^>]*>\s*<img[^>]*>\s*<div[^>]*>\s*<h3>\s*威海日报\s*(\d{4}-\d{2}-\d{2})\s*</h3>',
        html,
        re.S,
    ):
        if match.group(2) == target:
            link = match.group(1)
            break
    if link is None:
        return None
    content_url = urljoin(WHNEWS_LIST, link)
    async with session.get(content_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        content = await resp.text()
    body = content.split("<!--enpcontent-->", 1)[-1]
    images = []
    for match in re.finditer(r'<img[^>]+src="([^"]+)"', body):
        source = match.group(1)
        if "attachement" not in source:
            continue
        image = urljoin(content_url, source)
        if image not in images:
            images.append(image)
    if not images:
        return None
    return [(f"第{index:02d}版", [], image) for index, image in enumerate(images, 1)]


FOUNDERFX_API = "https://www.founderfx.cn/web/ebook"


async def ybPages(session, d, baozhi_id="110"):
    """宜宾日报（方正电子报刊云）：期刊列表按期，getOneEpaper 给出各版图片与目录。"""
    async with session.get(
        f"{FOUNDERFX_API}/baozhi/getEpapersByBaoZhiId", params={"id": baozhi_id, "yearStr": d.year}
    ) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        listing = await resp.json(content_type=None)
    target = f"{d.year:04}{d.month:02}{d.day:02}"
    issue = None
    for entry in (listing or {}).get("data") or []:
        millis = entry.get("publishDate")
        if not isinstance(millis, (int, float)):
            continue
        when = datetime.datetime.fromtimestamp(
            millis / 1000, datetime.timezone(datetime.timedelta(hours=8))
        ).date()
        if when == d:
            issue = entry
            break
    if issue is None:
        return None
    async with session.get(f"{FOUNDERFX_API}/epaper/getOneEpaper", params={"id": issue.get("id")}) as resp:
        resp.raise_for_status()
        one = await resp.json(content_type=None)
    data = (one or {}).get("data") or {}
    path = data.get("path") or ""
    page_number = int(data.get("pageNumber") or 0)
    if not path or not page_number:
        return None
    if path.startswith("//"):
        path = "https:" + path
    catalog = data.get("catalog") or {}
    if isinstance(catalog, str):
        try:
            catalog = json.loads(catalog)
        except ValueError:
            catalog = {}
    labels = {}
    for group in (catalog or {}).get("catalogList") or []:
        for item in group.get("children") or []:
            page = item.get("page")
            label = " ".join((item.get("label") or "").split())
            if isinstance(page, int) and label:
                labels.setdefault(page, []).append(label)
    async with session.get(
        f"{FOUNDERFX_API}/epaper/getDaYangByEpaperId", params={"id": issue.get("id"), "module": "epaper"}
    ) as resp:
        resp.raise_for_status()
        dayang = await resp.json(content_type=None)
    entries = sorted((dayang or {}).get("data") or [], key=lambda e: int(e.get("pageNo") or 0))
    if not any(labels.values()):
        # catalog 为空时，逐版用 getEpaperXYList 的文章标题。
        for entry in entries:
            dayang_id = entry.get("id")
            if not dayang_id:
                continue
            async with session.get(
                f"{FOUNDERFX_API}/epaperXY/getEpaperXYList", params={"dayangId": dayang_id}
            ) as resp:
                if resp.status != 200:
                    continue
                xy = await resp.json(content_type=None)
            number = int(entry.get("pageNo") or 0)
            for item in (xy or {}).get("data") or []:
                title = " ".join((item.get("title") or "").split())
                if title and title not in labels.setdefault(number, []):
                    labels[number].append(title)
    pages = []
    for entry in entries:
        number = int(entry.get("pageNo") or 0)
        pdf = (entry.get("pdfFile") or "").strip()
        pic = (entry.get("picFile") or "").strip()
        if pdf:
            resource = "https://img.founderfx.cn/" + pdf.lstrip("/")
        elif pic:
            resource = pic if pic.startswith("http") else "https:" + pic
        else:
            continue
        pages.append((f"第{number:02d}版", labels.get(number, []), resource))
    return pages or None


async def downloadYbrb(d):
    await downloadImageEdition(d, "宜宾日报", "ybrb_yb", lambda session, day: ybPages(session, day))


async def downloadWhrb(d):
    await downloadImageEdition(d, "威海日报", "whrb", lambda session, day: whnewsPages(session, day))


NANCHONG_BASE = "http://www.cnncw.cn"


async def nanchongPages(session, d, host, paper):
    """南充日报/南充晚报：{date}-{pageno}.json 给出各版 PDF、整版图与文章标题。

    PDF 不可下载时回退 pageimage。
    """
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    root = f"http://{host}/upload/{paper}/{stamp}"

    async def fetch(pageno):
        url = f"{root}/{stamp}-{pageno}.json"
        async with session.get(url) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            return await resp.json(content_type=None)

    first = await fetch("A1")
    if not first:
        return None
    layouts = first.get("layoutlist") or []
    pages = []
    pdf_ok = None
    for layout in layouts:
        pageno = (layout.get("pageno") or "").strip()
        name = (layout.get("pagename") or "").strip()
        if not pageno:
            continue
        data = first if pageno == "A1" else await fetch(pageno)
        items = ((data or {}).get("infolist") or {}).get("list") or []
        if not items:
            continue
        pdf = items[0].get("pdf") or ""
        image = items[0].get("pageimage") or ""
        if pdf and pdf_ok is None:
            async with session.head(urljoin(root + "/", pdf)) as resp:
                pdf_ok = resp.status == 200
        resource = pdf if (pdf and pdf_ok) else image
        if not resource:
            continue
        titles = []
        for item in items:
            title = " ".join((item.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        pages.append((name or pageno, titles, urljoin(root + "/", resource)))
    return pages or None


async def downloadNanchongDaily(d):
    await downloadImageEdition(
        d, "南充日报", "ncrb_sc", lambda session, day: nanchongPages(session, day, "xncrb.cnncw.cn", "ncrb")
    )


async def downloadNanchongEvening(d):
    await downloadImageEdition(
        d, "南充晚报", "ncwb_sc", lambda session, day: nanchongPages(session, day, "xncwb.cnncw.cn", "ncwb")
    )


CQLIVING_API = "https://gatewayapi.cqliving.com/cqliving-boot-zwy-pcnews/news/paper"
CQLIVING_EX_API = "https://exapi.cqliving.com/news/paper"


async def cqlivingPost(session, api, endpoint, data):
    async with session.post(f"{api}/{endpoint}", data=data) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        return await resp.json(content_type=None)


async def cqlivingPages(session, d, app_id, api=CQLIVING_API, suffix=""):
    """cqliving 平台：期刊列表定位当日一期，editions 给出各版 PDF/图片与文章列表。

    接口只返回早于查询日期的期刊，因此用次日查询；列表中没有请求日期时
    视为当日无版面，交给统一的往前回退逻辑处理，保证输出日期与内容一致。
    """
    date = (d + datetime.timedelta(days=1)).isoformat()
    listing = await cqlivingPost(session, api, f"period/list{suffix}", {"appId": app_id, "limit": 10, "date": date})
    periods = (listing or {}).get("data") or []
    if not periods:
        return None
    nearest = next(
        (
            entry
            for entry in periods
            if str(entry.get("periodicalDate"))[:10] == d.isoformat()
        ),
        None,
    )
    if nearest is None:
        return None
    editions = await cqlivingPost(session, api, f"editions{suffix}", {"appId": app_id, "perId": nearest.get("id")})
    pages = []
    for page in sorted(
        (editions or {}).get("data") or [], key=lambda page: int(page.get("pageCode") or 0)
    ):
        image = page.get("pdfUrl") or page.get("img")
        if not image:
            continue
        news = await cqlivingPost(session, api, f"newsList{suffix}", {"appId": app_id, "pageId": page.get("id")})
        titles = []
        for item in (news or {}).get("data") or []:
            title = " ".join((item.get("title") or "").split())
            if title and title not in titles:
                titles.append(title)
        label = f"{int(page.get('pageCode') or 0):02d} {(page.get('pageName') or '').strip()}".strip()
        pages.append((label, titles, image))
    return pages or None


async def downloadCqliving(d, paper_name, code, app_id, api=CQLIVING_API, suffix=""):
    await downloadImageEdition(
        d, paper_name, code, lambda session, day: cqlivingPages(session, day, app_id, api, suffix)
    )


RC_BASE = "http://epaper.cqrc.org.cn/web"


async def rcPages(session, d):
    """荣昌报：优先 PDF，PDF 不可用时回退整版图。"""
    index_url = f"{RC_BASE}/{d.year:04}{d.month:02}/{d.day:02}/node_01.html"
    pdf_pages = await layoutNodePages(session, index_url, r'(\.\./\.\./att/[^"<\s]+\.pdf)')
    if pdf_pages is not None:
        try:
            async with session.head(pdf_pages[0][2]) as resp:
                if resp.status == 200:
                    return pdf_pages
        except aiohttp.ClientError:
            pass
    return await layoutNodePages(
        session, index_url, r'src="(\.\./\.\./pic/[^"]+\.jpg[^"]*)"', strip_suffixes=(".1", ".2")
    )


GYRM_BASE = "https://e.gyxww.cn/gyrm"


async def gyrmPages(session, d):
    """广元日报：版面列表页给出当日各版，版面页的 data-pdfUrl 按顺序列出全部 PDF。"""
    index_url = f"{GYRM_BASE}/pc/index.html"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    ymd = f"{d.year:04}{d.month:02}/{d.day:02}"
    nodes = []
    for match in re.finditer(r'href="(column/(\d{6})/(\d{2})/col[A-Z0-9]+\.html)"', html):
        if f"{match.group(2)}/{match.group(3)}" != ymd:
            return None
        nodes.append(urljoin(index_url, match.group(1)))
    pages = []
    for ordinal, node in enumerate(nodes):
        async with session.get(node) as resp:
            if resp.status == 404:
                continue
            resp.raise_for_status()
            page_html = await resp.text()
        pdfs = re.findall(r'data-pdfUrl="([^"]+\.pdf)"', page_html)
        if not pdfs:
            continue
        pdf = pdfs[ordinal] if ordinal < len(pdfs) else pdfs[0]
        pages.append((f"第{ordinal + 1:02d}版", [], pdf))
    return pages or None


async def downloadGyrm(d):
    await downloadPdfEdition(d, "广元日报", lambda session, day: gyrmPages(session, day))


BZGD_BASE = "https://szb.bzgd.com/pc/html"


async def bzrbPages(session, d):
    """巴中日报：各版页面互不链接且内容相同，取 colA01；版面图按文件名序号对应版次。"""
    url = f"{BZGD_BASE}/{d.year:04}{d.month:02}/{d.day:02}/colA01.html"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    editions = []
    for match in re.finditer(r'data-edition="(A\d+)">([^<]+)<', html):
        code = match.group(1)
        name = re.sub(r"^[A-Z]?\d+版[：:]\s*", "", match.group(2).strip())
        editions.append(f"{code} {name}".strip())

    def prefix(image):
        match = re.search(r"/(\d+)_", image)
        return int(match.group(1)) if match else 0

    images = sorted(
        {image for image in re.findall(r"https://szb\.bzgd\.com/pc/pic/[^\"]+\.jpg", html)
         if not image.endswith("_m.jpg")},
        key=prefix,
    )
    pages = []
    for index, image in enumerate(images):
        label = editions[index] if index < len(editions) else f"第{index + 1:02d}版"
        pages.append((label, [], image))
    return pages or None


async def downloadBzrb(d):
    await downloadImageEdition(d, "巴中日报", "bzrb_sc", lambda session, day: bzrbPages(session, day))


async def downloadRcb(d):
    await downloadImageEdition(d, "荣昌报", "rcb", lambda session, day: rcPages(session, day))


CSGYB_BASE = "https://www.csgyb.com.cn"


async def csgybPages(session, d):
    """慈善公益报：首页找电子报入口，往期页按日期选期，期内各版图片拼成 PDF。"""
    async with session.get(f"{CSGYB_BASE}/") as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        home = (await resp.read()).decode("gb18030", errors="replace")
    entry = re.search(r'href="([^"]*/dzb/[^"]+\.htm)"', home)
    if not entry:
        return None
    archive_url = urljoin(CSGYB_BASE + "/", entry.group(1))
    async with session.get(archive_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        archive = (await resp.read()).decode("gb18030", errors="replace")
    target = f"{d.month}月{d.day}日"
    issue_url = None
    for href, label in re.findall(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', archive, re.S):
        label = " ".join(re.sub(r"<[^>]+>", "", label).split())
        if "期" in label and target in label.replace(" ", ""):
            issue_url = urljoin(archive_url, href)
            break
    if issue_url is None:
        return None
    async with session.get(issue_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = (await resp.read()).decode("gb18030", errors="replace")
    pages = []
    seen = set()
    for match in re.finditer(r'<img[^>]+src="([^"]+\.jpg)"', html, re.I):
        image = urljoin(issue_url, match.group(1))
        if image in seen:
            continue
        seen.add(image)
        pages.append((f"第{len(pages) + 1:02d}版", [], image))
    return pages or None


async def downloadCsgyb(d):
    await downloadImageEdition(d, "慈善公益报", "csgyb", lambda session, day: csgybPages(session, day))


XMB_BASE = "https://szb.farmer.com.cn/xmb/zgxmsyb"
YYB_BASE = "https://szb.farmer.com.cn/yyb/zgyyb"


async def farmerPages(session, d, base):
    """中国畜牧兽医报：data.json 给出每版 PDF 与版名（pageImg 仅 390×559 缩略图）。"""
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    data_url = f"{base}/html/{d.year:04}/{stamp}/data.json"
    async with session.get(data_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for index, page in enumerate(data or [], 1):
        pdf = page.get("pdfHref")
        if not pdf:
            continue
        number = int(page.get("pageNo") or index)
        href = page.get("pageHref")
        page_url = (
            f"{base}/html/{d.year:04}/{stamp}/{stamp}_{number}/{href}" if href else data_url
        )
        titles = []
        for item in page.get("onePageArticleList") or []:
            title = " ".join((item.get("mainTitle") or "").split())
            if title and title not in titles:
                titles.append(title)
        name = (page.get("pageName") or "").strip()
        pages.append((f"{number:02d} {name}".strip(), titles, urljoin(page_url, pdf)))
    return pages or None


SXRB_BASE = "https://epaper.sxrb.com"


async def sxrbPages(session, d, paper):
    """山西日报/山西晚报：方正 PC 版面。

    版面标题与新闻标题取自 HTML（h3.h3Class 与 ul.ulClass），资源优先每版 PDF，
    PDF 不可用时回退整版图。
    """
    index_url = f"{SXRB_BASE}/{paper}/pc/column/{d.year:04}{d.month:02}/{d.day:02}/col01.html"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    images = []
    for match in re.finditer(rf'src="(https://epaper\.sxrb\.com/{paper}/pc/pic/[^"]+\.jpg)"', html):
        if match.group(1).endswith(("_m.jpg", "_s.jpg")):
            continue
        if match.group(1) not in images:
            images.append(match.group(1))
    entries = []
    for block in re.finditer(
        r'<h3 class="h3Class" data-pdfUrl="([^"]+)">(.*?)</h3>\s*<ul[^>]*>(.*?)</ul>', html, re.S
    ):
        pdf, title_html, list_html = block.groups()
        title = " ".join(unescape(re.sub(r"<[^>]+>", " ", title_html)).split())
        number = re.match(r"(\d+)版[：:]\s*(.*)", title)
        label = f"{int(number.group(1)):02d} {number.group(2).strip()}" if number else title
        titles = []
        for span in re.findall(r"<span>(.*?)</span>", list_html, re.S):
            article = " ".join(unescape(re.sub(r"<[^>]+>", " ", span)).split())
            if article and article not in titles:
                titles.append(article)
        entries.append((label, titles, pdf))
    if not entries:
        return None
    async with session.head(entries[0][2]) as resp:
        if resp.status != 200:
            entries = [
                (label, titles, images[index] if index < len(images) else "")
                for index, (label, titles, _) in enumerate(entries)
            ]
            entries = [entry for entry in entries if entry[2]]
    return entries or None


async def downloadTianshuiDaily(d):
    # 版面页的 PDF 链接目前 404，取整版图。
    await downloadIssueIndexEdition(
        d, "天水日报", "tsrb",
        lambda day: f"http://dzb.tsrb.com.cn/epaper/tsrb/content/{day.year:04}{day.month:02}{day.day:02}/IssueIndex.htm",
        images=True,
    )


async def downloadYiliDaily(d):
    # 版面页的 PDF 链接目前 404，取整版图。
    await downloadIssueIndexEdition(
        d, "伊犁日报", "ylrb",
        lambda day: f"https://www.ylxw.com.cn/epaper/ylrb/content/{day.year:04}{day.month:02}{day.day:02}/IssueIndex.htm",
        images=True,
    )


async def weifangPages(session, d, host):
    """潍坊日报/晚报：IssueIndex → 头版；头版 HTML 的版次目录给出各版名称，逐版取 PDF。

    版面页没有文章列表，因此只生成一级书签。
    """
    base = f"http://{host}.wfnews.com.cn/content/{d.year:04}{d.month:02}{d.day:02}"
    index_url = f"{base}/IssueIndex.htm"
    async with session.get(index_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    refresh = re.search(r"URL=([^\"'>]+)", html, re.I)
    if not refresh:
        return None
    first_url = urljoin(index_url, refresh.group(1))
    async with session.get(first_url) as resp:
        resp.raise_for_status()
        first_html = await resp.text()
    pages = []
    seen = set()
    for anchor in re.finditer(
        r'<a[^>]+href="(Page\d+[A-Za-z]*\.htm)"[^>]*>\s*(\d+)版[：:]\s*([^<]*)</a>',
        first_html,
    ):
        href, number, name = anchor.groups()
        page_url = urljoin(first_url, href)
        async with session.get(page_url) as resp:
            if resp.status == 404:
                continue
            resp.raise_for_status()
            page_html = await resp.text()
        pdf = re.search(r'href="([^"]+\.pdf)"', page_html)
        if not pdf:
            continue
        pdf_url = urljoin(page_url, pdf.group(1))
        if pdf_url in seen:
            continue
        seen.add(pdf_url)
        titles = []
        for anchor in re.finditer(r'<a[^>]*class="overlink"[^>]*>', page_html):
            tag = anchor.group(0)
            title = re.search(r'\btitle="([^"]*)"', tag) or re.search(r'\bneirong="([^"]*)"', tag)
            if not title:
                continue
            article = " ".join(unescape(re.sub(r"<[^>]+>", " ", title.group(1))).split())
            if article and article not in titles:
                titles.append(article)
        pages.append((f"{int(number):02d} {name.strip()}".strip(), titles, pdf_url))
    return pages or None


async def downloadWeifangDaily(d):
    await downloadPdfEdition(d, "潍坊日报", lambda session, day: weifangPages(session, day, "wfrb"))


async def downloadWeifangEvening(d):
    await downloadPdfEdition(d, "潍坊晚报", lambda session, day: weifangPages(session, day, "wfwb"))


async def downloadShanxiDaily(d):
    await downloadImageEdition(
        d, "山西日报", "sxrb", lambda session, day: sxrbPages(session, day, "sxrb")
    )


async def downloadShanxiEvening(d):
    await downloadImageEdition(
        d, "山西晚报", "sxwb", lambda session, day: sxrbPages(session, day, "sxwb")
    )


async def xmbPages(session, d):
    return await farmerPages(session, d, XMB_BASE)


async def yybPages(session, d):
    return await farmerPages(session, d, YYB_BASE)


async def downloadYyb(d):
    await downloadPdfEdition(d, "中国渔业报", lambda session, day: yybPages(session, day))


async def downloadXmb(d):
    await downloadPdfEdition(d, "中国畜牧兽医报", lambda session, day: xmbPages(session, day))


WORKER_BASE = "https://www.workercn.cn/papers/grrb"


def _worker_section(html, section_id):
    match = re.search(rf'<ul id="{section_id}">(.*?)</ul>', html, re.S)
    return match.group(1) if match else ""


def _worker_news_titles(html):
    titles = []
    for anchor in re.finditer(r'<a\b[^>]*href="[^"]*/news-\d+\.html"[^>]*>(.*?)</a>', _worker_section(html, "pageTitle"), re.S):
        title = " ".join(unescape(re.sub(r"<[^>]+>", "", anchor.group(1))).split())
        if title and title not in titles:
            titles.append(title)
    return titles


async def workerPages(session, d):
    """工人日报：版面页 #pageUrl 列出全天各版 PDF，#pageTitle 列出本版文章标题。"""
    base = f"{WORKER_BASE}/{d.year:04}/{d.month:02}/{d.day:02}"

    async def fetch(url):
        async with session.get(url) as resp:
            if resp.status == 404 or resp.status >= 500:
                return None
            resp.raise_for_status()
            return await resp.text()

    html = await fetch(f"{base}/1/page.html")
    editions = []
    seen = set()
    if html is not None:
        for item in re.finditer(r"<li>(.*?)</li>", _worker_section(html, "pageUrl"), re.S):
            chunk = item.group(1)
            pdf = re.search(r'href="([^"]+\.pdf)"', chunk)
            page = re.search(r'href="([^"]+page\.html)"[^>]*>\s*(\d+)\s*<', chunk)
            if not pdf:
                continue
            pdf_url = urljoin(f"{base}/1/page.html", pdf.group(1))
            if pdf_url in seen:
                continue
            seen.add(pdf_url)
            label = page.group(2) if page else f"{len(editions) + 1:02d}"
            page_url = urljoin(f"{base}/1/page.html", page.group(1)) if page else None
            editions.append((label, pdf_url, page_url))
    if not editions:
        stamp = f"{d.year:04}{d.month:02}{d.day:02}"
        return await probePages(session, f"{base}/{{page}}/grrb{stamp}{{page}}.pdf")
    pages = []
    for position, (label, pdf_url, page_url) in enumerate(editions):
        page_html = html if position == 0 else (await fetch(page_url) if page_url else None)
        pages.append((f"{label}版", _worker_news_titles(page_html) if page_html else [], pdf_url))
    return pages


WORKER_MAIL = re.compile(r"mail|@|\.com|http", re.I)
WORKER_PUNCT = "·•・（）()《》〈〉「」『』【】"


def _workerHeaderItems(page):
    """首页顶部文字及其坐标：报头（版名、日期、版号、责编）都在页面最上方。"""
    top = float(page.mediabox.top)
    items = []

    def visitor(text, cm, tm, font_dict, font_size):
        text = (text or "").strip()
        if not text:
            return
        y = tm[5] * cm[3] + tm[4] * cm[1] + cm[5]
        x = tm[4] * cm[0] + tm[5] * cm[2] + cm[4]
        if y >= top - 150:
            items.append((y, x, text))

    page.extract_text(visitor_text=visitor)
    if not items:
        return items
    # 以日期行为锚点，取同一水平线上的元素；没有日期时取最上面一行。
    anchor = None
    for index, (y, x, text) in enumerate(items):
        if text == "年" and index and re.fullmatch(r"\d{4}", items[index - 1][2]):
            anchor = y
            break
    if anchor is None:
        for y, x, text in items:
            if text.startswith("星期"):
                anchor = y
                break
    if anchor is not None:
        items = [item for item in items if abs(item[0] - anchor) <= 12]
    else:
        max_y = max(item[0] for item in items)
        items = [item for item in items if item[0] >= max_y - 15]
    return items


def _workerPdfLabel(path):
    """从首页 PDF 文字中取报头版名（网站 HTML 不提供版名）。"""
    ascent_filter = DuplicateAscentWarningFilter()
    pdf_logger = logging.getLogger("pypdf.generic._data_structures")
    pdf_logger.addFilter(ascent_filter)
    try:
        reader = PdfReader(path)
        items = _workerHeaderItems(reader.pages[0])
    except Exception:
        return None
    finally:
        pdf_logger.removeFilter(ascent_filter)
    items.sort(key=lambda item: item[1])
    tokens = [text for _, _, text in items]
    xs = [x for _, x, _ in items]
    kept = []
    has_date = has_number = False
    duty_x = None
    for index, (text, x) in enumerate(zip(tokens, xs)):
        if re.fullmatch(r"\d{1,4}", text):
            has_number = True
            if index + 1 < len(tokens) and tokens[index + 1] in ("年", "月", "日"):
                has_date = True
            continue
        if text in ("年", "月", "日"):
            has_date = True
            continue
        if text.startswith("星期"):
            has_date = True
            continue
        if "责任编辑" in text:
            duty_x = x
            continue
        if duty_x is not None and 0 <= x - duty_x < 60:
            continue
        if WORKER_MAIL.search(text):
            continue
        if text in ("E", "－", "-") and any(WORKER_MAIL.search(t) for t in tokens[index + 1:index + 4]):
            continue
        if re.search(r"[\u4e00-\u9fff]", text) or text in WORKER_PUNCT:
            kept.append(text)
    label = "".join(kept).strip()
    if not label or len(label) > 14 or not (has_date or has_number):
        return None
    if re.search(r"[，。！？；]", label):
        return None
    return label


async def _workerPageTitle(page_title, pdf_path):
    label = await asyncio.to_thread(_workerPdfLabel, pdf_path)
    if not label:
        return page_title
    return f"{page_title.split('版')[0]} {label}"


async def downloadWorkerDaily(d):
    await downloadPdfEdition(d, "工人日报", workerPages, label_pages=_workerPageTitle)


async def xinminPages(session, d):
    ymd = f"{d.year:04}-{d.month:02}-{d.day:02}"
    mmdd = f"{d.month:02}{d.day:02}"
    pages = []
    for number in range(1, 101):
        url = f"https://paper.xinmin.cn/html/xmwb/{ymd}/{number}/"
        async with session.get(url) as resp:
            if resp.status != 200:
                break
            html = await resp.text()
        pdf_match = re.search(rf'href="(//img1\.xinmin\.cn/xmwb/{ymd}/{number}{mmdd}\.pdf)"', html)
        if not pdf_match:
            break
        title_match = re.search(rf"第\s*{number}\s*版[：:]\s*([^<\">]+)", html)
        title = f"{number:02d} {title_match.group(1).strip()}" if title_match else f"第{number:02d}版"
        pages.append((title, _content_titles(html), "https:" + pdf_match.group(1)))
    return pages or None


async def downloadXinmin(d):
    await downloadPdfEdition(d, "新民晚报", xinminPages)


async def cnstockPages(session, d):
    ym = f"{d.year:04}-{d.month:02}"
    ymd = f"{d.year:04}{d.month:02}{d.day:02}"
    return await probePages(
        session,
        f"https://paper.cnstock.com/images_new/3/{ym}/{d.day:02}/{{page}}/{ymd}{{page}}_pdf.pdf",
    )


async def downloadCnstock(d):
    await downloadPdfEdition(d, "上海证券报", cnstockPages)


async def hunanPages(session, d):
    ym = f"{d.year:04}-{d.month:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    index_url = f"https://epaper.voc.com.cn/hnrb/html/{ym}/{d.day:02}/node_201.htm"
    async with session.get(index_url) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    entries = {}
    for match in re.finditer(r"node_(\d+)\.htm[^>]*>\s*第(\d+)版[：:]([^<]+)", html):
        node_number = int(match.group(1))
        entries.setdefault(node_number, (match.group(2), match.group(3).strip()))
    pages = []
    for node_number in sorted(entries):
        page_no, section = entries[node_number]
        node_url = f"https://epaper.voc.com.cn/hnrb/html/{ym}/{d.day:02}/node_{node_number}.htm"
        async with session.get(node_url) as resp:
            if resp.status != 200:
                continue
            page_html = await resp.text()
        pdf_url = (
            f"https://epaper.voc.com.cn/hnrb/images/{ym}/{d.day:02}/"
            f"{page_no}/{stamp}{page_no}_pdf.pdf"
        )
        pages.append((f"{page_no} {section}", _content_titles(page_html), pdf_url))
    return pages or None


async def downloadHunanDaily(d):
    await downloadPdfEdition(d, "湖南日报", hunanPages)


VOC_BASE = "https://epaper.voc.com.cn"


async def vocPages(session, d, paper, cache):
    """湖南日报系子报：period.xml 给出日期→头版 node，版面页列出各版。

    每版优先取 images/{ym}/{dd}/{版}/{stamp}{版}_pdf.pdf，不存在时用 _brief.jpg。
    """
    ym = f"{d.year:04}-{d.month:02}"
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    if ym not in cache:
        async with session.get(f"{VOC_BASE}/{paper}/html/{ym}/period.xml") as resp:
            if resp.status != 200:
                return None
            cache[ym] = await resp.text()
    xml = cache[ym]
    front = None
    for match in re.finditer(
        r"<period_name>([^<]+)</period_name>.*?<front_page>([^<]+)</front_page>", xml, re.S
    ):
        if match.group(1).strip() == date:
            front = match.group(2).strip()
            break
    if front is None:
        return None
    node_url = f"{VOC_BASE}/{paper}/html/{ym}/{d.day:02}/{front}"
    async with session.get(node_url) as resp:
        if resp.status != 200:
            return None
        html = await resp.text()
    editions = []
    seen = set()
    for match in re.finditer(
        r"node_(\d+)\.htm[^>]*>\s*第([A-Za-z0-9]+)版[：:]\s*([^<]*)", html
    ):
        number = match.group(2)
        if number in seen:
            continue
        seen.add(number)
        name = match.group(3).strip()
        label = f"第{number}版" + (f" {name}" if name else "")
        editions.append((number, label))
    pages = []
    for number, label in editions:
        pdf = f"{VOC_BASE}/{paper}/images/{ym}/{d.day:02}/{number}/{stamp}{number}_pdf.pdf"
        async with session.get(pdf, headers={"Range": "bytes=0-0"}) as resp:
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if resp.status in (200, 206) and content_type.startswith("application/pdf"):
                await resp.content.read(1)
                pages.append((label, [], pdf))
                continue
        pages.append(
            (label, [], f"{VOC_BASE}/{paper}/images/{ym}/{d.day:02}/{number}/{stamp}{number}_brief.jpg")
        )
    return pages or None


async def downloadVoc(d, paper, name, prefix):
    # 部分子报出刊不规律（如大湘菜报），放宽回退范围。
    cache = {}
    await downloadImageEdition(
        d, name, prefix, lambda session, day: vocPages(session, day, paper, cache), days=45
    )


async def tibetPages(session, d):
    ym = f"{d.year:04}{d.month:02}"
    pages = []
    for number in range(1, 101):
        url = f"https://e.xzxw.com/xzrb/{ym}/{d.day:02}/node_{number:02d}.html"
        async with session.get(url) as resp:
            if resp.status == 404:
                break
            if resp.status != 200:
                return None
            html = await resp.text()
        pdf_match = re.search(r'href="([^"]+\.pdf)"', html)
        if not pdf_match:
            break
        title_match = re.search(r"第\d+版[：:]\s*([^<]+)", html)
        title = f"{number:02d} {title_match.group(1).strip()}" if title_match else f"第{number:02d}版"
        pages.append((title, _content_titles(html), pdf_match.group(1)))
    return pages or None


async def downloadTibetDaily(d):
    await downloadPdfEdition(d, "西藏日报", tibetPages)


# 版面列表页直接列出每版 PDF：code、名称、文件名前缀、地址模板
LISTED_EDITIONS = (
    ("qdrb", "青岛日报", "qdrb", "https://epaper.qingdaonews.com/qdrb/html/{ym}/{day}/node_1.htm"),
    ("hljrb", "黑龙江日报", "hljrb", "http://epaper.hljnews.cn/hljrb/pc/layout/{stamp}/node_01.html"),
    ("tjrb", "天津日报", "tjrb", "https://epaper.tianjinwe.com/tjrb/html/{ym}/{day}/node_1.htm"),
    ("jwb", "今晚报", "jwb", "http://jinwanbaoepaper.enorth.com.cn/jwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("nmgrb", "内蒙古日报", "nmgrb", "http://szb.northnews.cn/nmgrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("bfxb", "北方新报", "bfxb", "https://szb.northnews.cn/bfxb/html/{ym}/{day}/node_1.htm?v=1"),
    ("zqbao", "中国企业报", "zqbao", "http://epaper.zqbao.com.cn/content/{ym}/{day}/node_2.htm"),
    ("harb", "海南日报", "hainrb", "https://news.hndaily.cn/html/{ym}/{day}/node_1.htm"),
    ("hnrb", "河南日报", "hnrb", "https://newpaper.dahe.cn/hnrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("ahrb", "安徽日报", "ahrb", "https://szb.ahnews.com.cn/ahrb/layout/{stamp}/node_01.html"),
    ("gzrb", "贵州日报", "gzzrb", "https://szb.eyesnews.cn/pc/layout/{stamp}/node_01.html"),
    ("gzjyb", "贵州教育报", "gzjyb", "https://gzjyb.eyesnews.cn/pc/layout/{stamp}/node_01.html"),
    ("lnrb", "辽宁日报", "lnrb", "https://epaper.lnd.com.cn/lnrbepaper/pc/layout/{stamp}/node_01.html"),
    ("xhrb", "新华日报", "xhrb", "https://xh.xhby.net/pc/layout/{stamp}/node_1.html"),
    ("jcrb", "检察日报", "jcrb", "https://newspaper.jcrb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yzwb", "扬子晚报", "yzwb", "https://epaper.yzwb.net/pc/layout/{stamp}/node_A01.html"),
    ("xptb", "新普陀报", "xptb", "http://xptb.shpt.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hongkouweekly", "虹口报", "hongkouweekly", "http://hongkouweekly.xinmin.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("fxdzb", "奉贤报", "fxdzb", "http://fxdzb.fengxian.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("yongchuanwang", "渝西都市报", "yongchuanwang", "https://epaper.yongchuanwang.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zzxw", "忠州日报", "zzxw", "http://epaper.zzxw.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("wlrb", "武隆日报", "wlrb", "http://wlrb.cqwulong.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("wsb_2", "万盛日报", "wsb_2", "http://wsb.cqwsnews.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("xdjtb", "现代家庭报", "xdjtb", "http://xdjtb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hyqss", "衡阳日报", "hyqss", "http://epaper.hyqss.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("szb_7", "平凉日报", "szb_7", "http://szb.plxww.com/paper/s1/t1/plrb/{ymd}/01/t1_page.html"),
    ("chinateacher", "中国教师报", "chinateacher", "http://chinateacher.jyb.cn/zgjsb/html/{ym}/{day}/node_22.htm"),
    ("yqb", "延庆报", "yqb", "http://yqb.bjyq.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("smnews", "新三门", "smnews", "http://epaper.smnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ahscb_2", "市场星报", "ahscb_2", "http://www.ahscb.com/html/{ym}/{day}/node_2.htm"),
    ("zzwb", "郑州晚报", "zzwb", "https://zzwb.zynews.cn/html/{ym}/{day}/node_102.htm"),
    ("cnepaper", "鄞州日报", "cnepaper", "https://www.cnepaper.com/yzrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("chinatradenews", "中国贸易报", "chinatradenews", "https://www.chinatradenews.com.cn/epaper/content/{ym}/{day}/node_2.htm"),
    ("zqrb", "证券日报", "zqrb", "http://epaper.zqrb.cn/html/{ym}/{day}/node_2.htm"),
    ("dianzibao", "中国经营报", "dianzibao", "http://dianzibao.cb.com.cn/html/{ym}/{day}/node_1.htm"),
    ("szb", "重庆法治报", "szb", "https://szb.cqfzb.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("ribao", "信阳日报", "ribao", "http://ribao.xyxww.com.cn/html/{ym}/{day}/node_2.htm"),
    ("wanbao", "信阳晚报", "wanbao", "http://wanbao.xyxww.com.cn/html/{ym}/{day}/node_47.htm"),
    ("szb_2", "西部晨风", "szb_2", "http://szb.ismx.cn/xbcf/html/{ym}/{day}/node_1.htm"),
    ("szb_3", "三门峡日报", "szb_3", "http://szb.ismx.cn/smxrb/html/{ym}/{day}/node_17.htm"),
    ("rb", "漯河日报", "rb", "http://rb.lhrb.com.cn/html/{ym}/{day}/node_2.htm"),
    ("01ny", "南阳日报", "01ny", "http://epaper.01ny.cn/http_rb/html/{ym}/{day}/node_5.htm"),
    ("01ny_2", "南阳晚报", "01ny_2", "http://epaper.01ny.cn/http_wb/html/{ym}/{day}/node_21.htm"),
    ("01ny_3", "南都晨报", "01ny_3", "http://epaper.01ny.cn/http_cb/html/{ym}/{day}/node_181.htm"),
    ("pdsxww", "平顶山日报", "pdsxww", "http://epaper.pdsxww.com/pdsrb/html/{ym}/{day}/node_2.htm"),
    ("pdsxww_2", "平顶山晚报", "pdsxww_2", "http://epaper.pdsxww.com/pdswb/html/{ym}/{day}/node_42.htm"),
    ("szb_4", "咸宁日报", "szb_4", "http://szb.xnnews.com.cn/xnrb/html/{ym}/{day}/node_5.htm"),
    ("szb_5", "香城都市报", "szb_5", "http://szb.xnnews.com.cn/newb/html/{ym}/{day}/node_53.htm"),
    ("zgsyb_2", "中国水运报", "zgsyb_2", "http://epaper.zgsyb.com/html/{ym}/{day}/node_2.htm"),
    ("zjfzb", "浙江法制报", "zjfzb", "http://zjfzb.zjol.com.cn/html/{ym}/{day}/node_2958.htm"),
    ("msb", "美术报", "msb", "http://msb.zjol.com.cn/html/{ym}/{day}/node_199.htm"),
    ("zjlnb", "浙江老年报", "zjlnb", "http://zjlnb.zjol.com.cn/html/{ym}/{day}/node_36.htm"),
    ("daily", "宁波日报", "daily", "http://daily.cnnb.com.cn/nbrb/html/{ym}/{day}/node_2.htm"),
    ("qjwb", "钱江晚报", "qjwb", "http://qjwb.thehour.cn/html/{ym}/{day}/node_77.htm"),
    ("jnyb", "江南游报", "jnyb", "http://jnyb.zjol.com.cn/html/{ym}/{day}/node_2617.htm"),
    ("zjjyb", "浙江教育报", "zjjyb", "http://www.zjjyb.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zjfzb_2", "浙江法治报", "zjfzb_2", "http://zjfzb.zjol.com.cn/html/{ym}/{day}/node_2958.htm"),
    ("xyjb", "仙游今报", "xyjb", "http://xyjb.ptxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("dzb", "海西晨报", "dzb", "http://dzb.sunnews.cn/html/{ym}/{day}/node_2.htm"),
    ("jyb", "家庭医生报", "jyb", "http://jyb.ncrbw.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("222", "泰山晚报", "222", "http://222.132.157.151:9989/html/{ym}/{day}/node_69.htm"),
    ("zjwb_2", "珠江晚报", "zjwb_2", "http://zjwb.hizh.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("news", "证券导报", "news", "http://news.zqdb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zyrb_2", "遵义日报", "zyrb_2", "http://zyrb.zunyiol.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("bsrb", "保山日报", "bsrb", "http://bsrb.xepaper.com/epaper/html/{ym}/{day}/node_1.htm?v=1"),
    ("geermurb", "格尔木日报", "geermurb", "http://www.geermurb.com/html/{ym}/{day}/node_2.htm"),
    ("shangyu", "上虞日报", "shangyu", "https://www.xepaper.com/shangyu/html/{ym}/{day}/node_1.htm?v=1"),
    ("ksrb", "昆山日报", "ksrb", "https://epaper.ksrmtzx.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("tcrb", "太仓日报", "tcrb", "https://www.taicangdaily.cn/tcrbszb/html/{ym}/{day}/node_1.htm"),
    ("jlwb", "金陵晚报", "jlwb", "http://jlwb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jssb", "江苏商报", "jssb", "http://jssb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("qdwb", "青岛晚报", "qdwb", "https://epaper.qingdaonews.com/qdwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("qdzb", "青岛早报", "qdzb", "https://epaper.qingdaonews.com/qdzb/html/{ym}/{day}/node_1.htm?v=1"),
    ("ngdsb", "南国都市报", "ngdsb", "https://szb.ngdsb.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("cjrb", "长江日报", "cjrb", "http://cjrb.cjn.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zzrb", "郑州日报", "zzrb", "http://zzrb.zynews.cn/html/{ym}/{day}/node_3.htm"),
    ("whwb", "武汉晚报", "whwb", "https://whwb.cjn.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("fsrb", "佛山日报", "fsrb", "http://epaper.fsonline.com.cn/fsrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dhb", "大河报", "dhb", "https://newpaper.dahe.cn/dhb/html/{ym}/{day}/node_1.htm?v=1"),
    ("tjb", "团结报", "tjb", "http://paper.tuanjiewang.cn/tjb/html/{ym}/{day}/node_1.htm"),
    ("hnsb", "河南商报", "hnsb", "https://newpaper.dahe.cn/hnsb/html/{ym}/{day}/node_1.htm?v=1"),
    ("sanyarb", "三亚日报", "sanyarb", "http://epaper.sanyarb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hntqb", "海南特区报", "hntqb", "http://www.hntqb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("myrb", "绵阳日报", "myrb", "https://myrbepaper.myxwcm.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zyrb", "资阳日报", "zyrb", "http://paper.zyrb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zhdaily", "珠海特区报", "zhdaily", "http://www.zhuhaidaily.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zjwb", "湛江晚报", "zjwb", "http://www.zjwb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),    ("dyrb", "东阳日报", "dyrb", "http://dyrb.dynews.zj.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("cxrb", "慈溪日报", "cxrb", "http://epaper.cxnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("dtrb", "大同日报", "dtrb", "http://epaper.dtnews.cn/dtrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dtwb", "大同晚报", "dtwb", "http://epaper.dtnews.cn/dtwb/html/{ym}/{day}/node_1.htm"),
    ("btrb_bt", "包头日报", "btrb_bt", "https://btrb.baotounews.com.cn/paper/pc/layout/{stamp}/node_01.html"),
    ("btwb_bt", "包头晚报", "btwb_bt", "https://btwb.baotounews.com.cn/paper/pc/layout/{stamp}/node_01.html"),
    ("hhrb", "红河日报", "hhrb", "http://epaper.hh.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hywb", "衡阳晚报", "hywb", "http://epaper.hyqss.cn/hywb/html/{ym}/{day}/node_1.htm?v=1"),
    ("czrb", "长治日报", "czrb", "http://epaper.ichangzhi.com.cn/czrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("sdwb", "上党晚报", "sdwb", "http://epaper.ichangzhi.com.cn/sdwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("smrb", "三明日报", "smrb", "http://epaper.smnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ssrb", "石狮日报", "ssrb", "http://epaper.ssrb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("sznews_sz", "今日嵊州", "sznews_sz", "http://epaper.sznews.zj.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tyrb", "太原日报", "tyrb", "http://epaper.tyrbw.com/tyrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("tywb", "太原晚报", "tywb", "http://epaper.tyrbw.com/tywb/html/{ym}/{day}/node_1.htm?v=1"),
    ("yqrb", "阳泉日报", "yqrb", "http://epaper.yqnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("yqwb", "阳泉晚报", "yqwb", "http://epaper.yqnews.com.cn/yqwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("ggrb", "贵港日报", "ggrb", "http://ggrb.ggnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jrdz", "今日儋州", "jrdz", "http://jrdz.danzhoudaily.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qdh", "今日千岛湖", "qdh", "http://paper.qdhnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("qzrb", "衢州日报", "qzrb", "http://qzrb.qz828.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qzwb", "衢州晚报", "qzwb", "http://qzwb.qz828.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("bjrb_bj", "毕节日报", "bjrb_bj", "http://rb.bjsyqw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("snrb", "遂宁日报", "snrb", "http://snrb.snxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("mzrb", "湄洲日报", "mzrb", "http://szb.ptxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yyb", "酉阳报", "yyb", "http://szb.yyxww.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("zgtyb", "中国体育报", "zgtyb", "http://www.chinasportsdaily.cn/tyb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dfcxb", "东方城乡报", "dfcxb", "http://www.dfcxb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("hsrb", "黄山日报", "hsrb", "http://www.hsdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("lyb", "联谊报", "lyb", "http://www.lybs.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ncrb", "南昌日报", "ncrb", "http://www.ncrbw.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tzrb", "滕州日报", "tzrb", "http://www.tzdaily.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zywb", "遵义晚报", "zywb", "http://zywb.zunyiol.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("syrb", "沈阳日报", "syrb", "https://epaper.syd.com.cn/syrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("sywb", "沈阳晚报", "sywb", "https://epaper.syd.com.cn/sywb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dftobacco", "东方烟草报", "dftobacco", "https://paper.eastobacco.com/html/{ym}/{day}/node_1.htm"),
    ("psrb", "彭水日报", "psrb", "https://szb.cqps.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tlrb", "铜梁报", "tlrb", "https://www.xepaper.com/tlrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("hnrbncb", "河南日报农村版", "hnrbncb", "https://newpaper.dahe.cn/hnrbncb/html/{ym}/{day}/node_1.htm?v=1"),
    ("jrab", "河南法治报", "jrab", "https://newpaper.dahe.cn/jrab/html/{ym}/{day}/node_1.htm?v=1"),
    ("dhjkb", "大河健康报", "dhjkb", "https://newpaper.dahe.cn/dhjkb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dhmsb", "大河美术报", "dhmsb", "https://newpaper.dahe.cn/dhmsb/html/{ym}/{day}/node_1.htm?v=1"),
    ("fydaily", "富阳日报", "fydaily", "https://fydaily.xepaper.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("lssb", "中国绿色时报", "lssb", "http://www.greentimes.com/greentimepaper/html/{ym}/{day}/node_2.htm"),
    ("jxrb_zj", "嘉兴日报", "jxrb_zj", "https://jxrb.cnjxol.com/jxrbPaper/pc/layout/{stamp}/node_01.html"),
    ("xwcb_gd", "中国新闻出版广电报", "xwcb_gd", "https://epaper.chinaxwcb.com/epaper/{ym}/{day}/node_1.html"),
    ("xcrb", "许昌日报", "xcrb", "https://epaper.ourxuchang.com/{ym}/{day}/node_1.html"),
    ("xzrb_sx", "忻州日报", "xzrb_sx", "https://szb.xzrbw.com/epaper/{ym}/{day}/node_1.html"),
    ("jryh", "今日玉环", "jryh", "http://jryh.yhrmt.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qntv", "黔南日报", "qntv", "http://paper.qntv.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("zghjb", "中国黄金报", "zghjb", "http://epaper.gold.org.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hyrb", "河源日报", "hyrb", "http://epaper.hyrbnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("xbfzb", "西部法治报", "xbfzb", "http://esb.xbfzb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("htrb", "和田日报", "htrb", "http://htrb.xjmty.com/html/{ym}/{day}/node_1.htm?v=2"),
    ("gjlydsb", "国际旅游岛商报", "gjlydsb", "http://paper.hndnews.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yxrb", "宜兴日报", "yxrb", "http://paper.tdcm.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("gnrb", "赣南日报", "gnrb", "http://szb.gnrbs.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("fzsb", "法治时报", "fzsb", "http://szb.hnfazhi.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("pxrb", "萍乡日报", "pxrb", "http://szb.pxnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hzrb", "菏泽日报", "hzrb", "http://www.heze.cn/hzrb/pc/layout/{stamp}/node_A1.html"),
    ("mdwb", "牡丹晚报", "mdwb", "http://www.heze.cn/mdwb/pc/layout/{stamp}/node_A01.html"),
    ("ncwb", "南昌晚报", "ncwb", "http://www.ncwbw.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("yhcb", "余杭时报", "yhcb", "http://yhcb.eyh.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ytrb", "鹰潭日报", "ytrb", "http://ytpaper.ytnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("altrb", "阿勒泰日报", "altrb", "https://alt-szb.xjmty.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("hainingrb", "海宁日报", "hainingrb", "https://hnrb.cnepaper.com/hnrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("xsrb", "萧山日报", "xsrb", "https://xsrb.xsnet.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jmrb", "荆门日报", "jmrb", "http://paper.jmnews.cn/jmrb/html/{ym}/{day}/node_3.htm"),
    ("jmwb", "荆门晚报", "jmwb", "http://paper.jmnews.cn/jmwb/html/{ym}/{day}/node_35.htm"),
    ("jzrb", "晋中日报", "jzrb", "http://paper.jzxww.com.cn/jzrb/html/{ym}/{day}/node_2.htm"),
    ("jb", "晶报", "jb", "http://jb.sznews.com/PC/layout/{stamp}/node_01.html"),
    ("bsb", "璧山报", "bsb", "http://bsszb.bswxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("zzb", "忠州报", "zzb", "http://epaper.zzxw.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("wlb", "武隆报", "wlb", "http://wlrb.cqwulong.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("wsb", "万盛报", "wsb", "http://wsb.cqwsnews.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("xhb", "徐汇报", "xhb", "http://www.xuhuibao.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yzb", "渝中报", "yzb", "http://yzb.cqyznews.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qjrb_cq", "綦江日报", "qjrb_cq", "https://qjszb.cqqjnews.cn/pc/{stamp}/node_01.html"),
    ("hnrb_hn", "淮南日报", "hnrb_hn", "https://hnrb.huainannet.com/{stamp}/node_01.html"),
    ("hhzb", "淮河早报", "hhzb", "https://hhzb.huainannet.com/{stamp}/node_01.html"),
    ("mnrb", "闽南日报", "mnrb", "http://zzxww.com/{stamp}/node_01.html"),
    ("zzrb_zz", "枣庄日报", "zzrb_zz", "http://www.zzrbw.com/zzrbPaper/PC/layout/{stamp}/node_01.html"),
    ("qjrb", "曲靖日报", "qjrb", "http://epaper.qjrb.cn/column/{stamp}/col01.html"),
    ("szqb", "深圳侨报", "szqb", "http://www.sz-qb.com/PC/layout/{stamp}/node_A01.html"),
    ("cqcb", "重庆晨报", "cqcb", "https://epaper.cqcb.com/html/{stamp}/node_001.html"),
    ("sxrb_2", "绍兴日报", "sxrb_2", "http://epaper.shaoxing.com.cn/sxrb/pc/column/{stamp}/node_01.html"),
    ("sxwb_2", "绍兴晚报", "sxwb_2", "http://epaper.shaoxing.com.cn/sxwb/pc/column/{stamp}/node_01.html"),
    ("ycrb_yc", "宜春日报", "ycrb_yc", "https://epaper.newsyc.com:9443/ycrb/pc/{stamp}/node_01.html"),
    ("lzwb", "兰州晚报", "lzwb", "http://lzwb.lzbs.com.cn/column/{stamp}/node_A01.html"),
    ("nmgdlb", "内蒙古电力报", "nmgdlb", "https://www.impc.com.cn/paper/pc/layout/{stamp}/node_01.html"),
    ("jsjjb", "江苏经济报", "jsjjb", "http://jsjjb.xhby.net/pc/layout/{stamp}/node_A01.html"),
    ("jsfzb", "江苏法治报", "jsfzb", "http://jsfzb.xhby.net/pc/layout/{stamp}/node_A01.html"),
    ("jnsb", "江南时报", "jnsb", "http://jnsb.xhby.net/pc/layout/{stamp}/node_A01.html"),
    ("xzrb_xz", "徐州日报", "xzrb_xz", "https://szb.cnxz.com.cn/xzrb/pc/layout/{stamp}/node_01.html"),
    ("dscb", "都市晨报", "dscb", "https://szb.cnxz.com.cn/dscb/pc/layout/{stamp}/node_01.html"),
    ("zgtssb", "中国出版传媒商报", "zgtssb", "https://dzzy.cbbr.com.cn/szb/html/{ym}/{day}/node_1.htm"),
    ("hzrb_gx", "贺州日报", "hzrb", "http://szb.gxhzxw.cn/paper/s1/t1/hzrb/{ymd}/01/t1_page.html"),
    ("lfrb", "临汾日报", "lfrb", "https://www.xepaper.com/lfrb/html/{ym}/{day}/node_1.htm"),
    ("xzwb", "忻州晚报", "xzwb", "https://szb.xzrbw.com/xzwb/{ym}/{day}/node_1.html"),
    ("lnlnb", "辽宁老年报", "lnlnb", "https://epaper.lnd.com.cn/lnbepaper/pc/layout/{stamp}/node_01.html"),
    ("slrb", "商洛日报", "slrb", "http://eslrb.slrbs.com/slrb/{ymd}/html/index.htm"),
    ("czrb_chi", "池州日报", "czrb_chi", "http://czrb.chiznews.com:8081/czrb/{ymd}/html/index.htm"),
    ("lbwb", "鲁北晚报", "lbwb", "https://lbwb.binzhouw.com/lbwb/{ymd}/html/index.htm"),
    ("dxrb", "定西日报", "dxrb", "http://dxs-szb.gansujsl.com:8887/paper/s1/t2/dxrb/{ymd}/01/t2_page.html"),
    ("zjrb_gd", "湛江日报", "zjrb_gd", "https://paper.gdzjdaily.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tcrb_tc", "铜川日报", "tcrb_tc", "https://szb.tcsrm.cn/tcrb/{ymd}/html/index.htm"),
    ("hzrb_hz", "汉中日报", "hzrb_hz", "https://epaper.hanzhongnews.cn/hzrb/{ymd}/html/index.htm"),
    ("bhwb", "北海晚报", "bhwb", "https://epaper.gxbhxww.cn/bhrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("klmyrb", "克拉玛依日报", "klmyrb", "https://szb.kelamayi.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("btl", "博尔塔拉报", "btl", "https://epaper.boznews.cn/html/{ym}/{day}/node_1.htm?v=1"),
)

# 版面页逐版列出资源：code、名称、前缀、地址模板、资源正则、解析选项
NODE_EDITIONS = (
    ("xyrb_xy", "咸阳日报", "xyrb_xy", "https://epaper.sxxynews.com.cn/xyrb/{ymd}/html/index.htm",
     r'src="(page_\d+\.jpg)"', {"images": True, "single_page": True}),
    ("zwrb", "中卫日报", "zwrb", "https://zwrb-szb.ytzwapp.cn/pad/column/{stamp}/col1.html",
     r'src="(https://zwrb-szb\.ytzwapp\.cn/pad/pic/[^"]+\.jpg)"',
     {"images": True, "single_page": True, "skip_suffixes": ("_s.jpg",)}),
    ("dhtjb", "德宏团结报", "dhtjb", "http://www.dhtjb.com/content/{stamp}/col01.html",
     r'src="(https://www\.dhtjb\.cn/pic/[^"]+\.jpg)"',
     {"images": True, "single_page": True, "skip_suffixes": ("_l.jpg",)}),
    ("ylrb_gx", "玉林日报", "ylrb_gx", "http://www.gxylnews.com.cn:8003/PC/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("dxalrb", "大兴安岭日报", "dxalrb", "http://paper.dxalrb.org.cn/dxalrb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("tlrb_nm", "通辽日报", "tlrb_nm", "https://epaper.tongliaowang.com/paper/pc/layout/{stamp}/node_1B.html",
     r'href="([^"]+\.pdf)"', {}),
    ("njrb_sc", "内江日报", "njrb_sc", "http://epaper.scnjnews.com/pc/{stamp}/node_01.html",
     r'src="([^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("lcrb_lc", "临沧日报", "lcrb_lc", "http://www.lcdaily.cn/pc/html/{stamp}/col01.html",
     r'src="(https://lcdaily\.lincangnews\.cn/pc/pic/[^"]+\.jpg)"', {"images": True}),
    ("hdrb_qh", "海东日报", "hdrb_qh", "http://epaper.haidongrbs.cn/html/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hbrb_huaibei", "淮北日报", "hbrb_huaibei", "http://epaper.hbnews.net/epaper/hbrb/PC/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("tzrb_zj", "台州日报", "tzrb_zj", "http://paper.taizhou.com.cn/taizhou/tzrb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("tzwb_tz", "台州晚报", "tzwb_tz", "http://paper.taizhou.com.cn/taizhou/tzwb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lyrb", "临沂日报", "lyrb", "http://lyrb.langya.cn/paper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zjjrb", "张家界日报", "zjjrb", "http://paper.zjjnews.cn:8081/zjjrbpc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ztrb", "昭通日报", "ztrb", "https://dubao.ztnews.net/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ycrb_yun", "运城日报", "ycrb_yun", "https://epaper.yunchengdaily.cn/rbpaper/pc/column/{stamp}/node_01.html",
     r'src="(https://epaper\.yunchengdaily\.cn/rbpaper/pc/pic/[^"]+\.jpg)"',
     {"images": True, "skip_suffixes": ("_m.jpg", "_s.jpg")}),
    ("ycwb_yun", "运城晚报", "ycwb_yun", "https://epaper.yunchengdaily.cn/wbpaper/pc/column/{stamp}/node_01.html",
     r'src="(https://epaper\.yunchengdaily\.cn/wbpaper/pc/pic/[^"]+\.jpg)"',
     {"images": True, "skip_suffixes": ("_m.jpg", "_s.jpg")}),
    ("hbrb", "河北日报", "hbrb", "https://hbrb.hebnews.cn/pc/paper/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jlrb", "吉林日报", "jlrb", "http://jlrbszb.dajilin.com/pc/paper/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nxrb", "宁夏日报", "nxrb", "https://szb.nxrb.cn/nxrb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("qhrb", "青海日报", "qhrb", "https://epaper.tibet3.com/qhrb/html/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("gsrb", "甘肃日报", "gsrb", "https://szb.gansudaily.com.cn/gsrb/pc/layout/{stamp}/col01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lzxqb", "兰州新区报", "lzxqb", "https://szb.gansudaily.com.cn/lzxqb/pc/layout/{stamp}/col01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zglyb", "中国旅游报", "zglyb", "https://www.ctnews.com.cn/paper/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nfrb", "南方日报", "nfrb", "http://epaper.southcn.com/nfdaily/html/{stamp}/node_A01.html",
     r'src="([^"]+/res/[^"]+\.jpg[^"]*)"',
     {"images": True, "strip_suffixes": (".2",)}),
    ("zjgrrb", "浙江工人日报", "zjgrrb", "https://www.zjgrrb.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("nfgb", "南方工报", "nfgb", "https://epaper.nfgb.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("zgshkx", "中国社会科学报", "zgshkx", "https://epaper.csstoday.cn/sscp/epaper/pc/column/{stamp}/colA01.html",
     r'src="([^"]+/pic/[^"]+\.jpg)"', {"images": True, "skip_suffixes": ("_m.jpg", "_s.jpg")}),
    ("btrb", "兵团日报", "btrb", "http://epaper.bingtuannet.com/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("gzdaily", "广州日报", "gzrb", "http://gzdaily.dayoo.com/pc/html/{ym}/{day}/node_1.htm?v=1",
     r'src="([^"]+/resfile/[^"]+\.jpg)"',
     {"images": True, "strip_suffixes": ("_s",), "sort_nodes": False}),
    ("fjrb", "福建日报", "fjrb", "https://fjrb.fjdaily.com/pc/col/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"',
     {"images": True, "strip_suffixes": (".1", ".2")}),
    ("xyrb", "襄阳日报", "xyrb", "https://xyrb.hj.cn/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xywb_xy", "襄阳晚报", "xywb_xy", "https://xywb.hj.cn/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cdm", "China Daily", "cdm", "https://mobile.chinadaily.com.cn/html5/{ym}/{day}/node_1.htm",
     r'src="([^"]+/resfile/[^"]+\.jpg)"', {"images": True}),
    ("nbrb", "宁波日报", "nbrb", "http://epaper.cnnb.com.cn/nbrb/pc/layout/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nbwb", "宁波晚报", "nbwb", "http://epaper.cnnb.com.cn/nbwb/pc/layout/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xdjb", "现代金报", "xdjb", "http://epaper.cnnb.com.cn/xdjb/pc/layout/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lcrb", "聊城日报", "lcrb", "https://lcrb.lcxw.cn/paper/pc/layout/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lcwb", "聊城晚报", "lcwb", "https://lcrb.lcxw.cn/lcwb/pc/layout/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("dnzb", "东南早报", "dnzb", "http://szb.qzwb.com/dnzb/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("qzwb_qz", "泉州晚报", "qzwb_qz", "http://szb.qzwb.com/qzwb/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("qzsb", "泉州商报", "qzsb", "http://szb.qzwb.com/qzsb/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("sxrb_3", "三峡日报", "sxrb_3", "https://epaper1.cn3x.com.cn/sxrb/column/{stamp}/index.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("sxsb", "三峡商报", "sxsb", "https://epaper1.cn3x.com.cn/sxsb/column/{stamp}/index.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("esrb", "恩施日报", "esrb", "https://szb.enshi.cn/esrb/column/{stamp}/index.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("eswb", "恩施晚报", "eswb", "https://szb.enshi.cn/eswb/column/{stamp}/index.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("yicai", "第一财经日报", "yicai", "https://www.yicai.com/epaper/pc/{stamp}/node_A01.html",
     r'src="([^"]+/images/[^"]+\.jpg[^"]*)"',
     {"images": True, "strip_suffixes": (".1", ".2")}),
    ("hxdsb_fj", "海峡都市报", "hxdsb_fj", "https://hxdsb.fjdaily.com/pc/col/{stamp}/index.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"',
     {"images": True, "strip_suffixes": (".1", ".2")}),
    ("fjwsb", "福建卫生报", "fjwsb", "https://fjwsb.fjdaily.com/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jjjjb", "晋江经济报", "jjjjb", "https://jjjjb.fjdaily.com/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hssb", "海丝商报", "hssb", "https://hssb.fjdaily.com/pc/col/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ycwb", "羊城晚报", "ycwb", "https://ep.ycwb.com/epaper/ycwb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+/resfile/[^"]+\.pdf)"', {}),
    ("xhdsb", "西海都市报", "xhdsb", "https://epaper.tibet3.com/xhdsb/html/{stamp}/node_A1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xxxb", "新消息报", "xxxb", "https://szb.nxrb.cn/xxxb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nxfzb", "宁夏法治报", "nxfzb", "https://szb.nxrb.cn/nxfzb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("fzb_ah", "安徽法治报", "fzb_ah", "https://szb.ahnews.com.cn/fzb/pc/layout/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jhsb", "江淮时报", "jhsb", "https://szb.ahnews.com.cn/jhsb/pc/layout/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ahsb", "安徽商报", "ahsb", "https://ahsbszb.ahnews.com.cn/pc/layout/{stamp}/node_1.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".2", ".1")}),
    ("xzsb", "西藏商报", "xzsb", "https://e.xzxw.com/xzsb/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xzfzb", "西藏法制报", "xzfzb", "https://e.xzxw.com/fzb/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("njrb", "南京日报", "njrb", "http://njrb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("lswb", "辽沈晚报", "lswb", "https://epaper.lnd.com.cn/lswbepaper/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cwb", "大连晚报", "cwb", "https://epaper.lnd.com.cn/cwbpaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lnfzb", "辽宁法治报", "lnfzb", "https://epaper.lnd.com.cn/lnfzbpaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("szwb", "深圳晚报", "szwb", "http://wb.sznews.com/PC/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("szsb", "深圳商报", "szsb", "http://szsb.sznews.com/PC/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("sztqb", "深圳特区报", "sztqb", "http://sztqb.sznews.com/PC/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("sjzrb", "石家庄日报", "sjzrb", "http://sjzrb.sjzdaily.com.cn/sjzrbpaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nnwb", "南宁晚报", "nnwb", "http://nnwb.nnnews.net/pc/column/{stamp}/index.html",
     r'href="([^"]+\.pdf)"', {}),
    ("sanqin", "三秦都市报", "sanqin", "https://epaper.sanqin.com/html/{stamp}/node_A01.html",
     r'src="([^"]+/pc/pic/[^"]+\.jpg)"', {"images": True, "single_page": True, "skip_suffixes": ("_l.jpg", "_m.jpg", "_s.jpg")}),
    ("xzrbzw", "西藏日报藏文版", "xzrbzw", "https://e.xzxw.com/xzrbzw/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("rmrbzw", "人民日报藏文版", "rmrbzw", "https://e.xzxw.com/rmrbzw/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("qhzwb", "青海藏文报", "qhzwb", "https://epaper.tibet3.com/qhzwb/html/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hxdb", "海峡导报", "hxdb", "http://epaper.taihainet.com/pc/col/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lsrb", "拉萨日报", "lsrb", "https://www.lasaribao.com/lsrb/pc/layout/{stamp}/col01.html",
     r'(\.\./\.\./\.\./att/[^"<\s]+\.pdf)', {}),
    ("akrb", "安康日报", "akrb", "https://sjk.akxw.cn/pad/layout/{stamp}/node_01.html",
     r'src="(https://sjk\.akxw\.cn/pad/pic/[^"]+\.jpg)"', {"images": True, "single_page": True, "skip_suffixes": ("_m.jpg", "_s.jpg")}),
    ("gyrb", "固原日报", "gyrb", "https://szb.gyxww.net/html/{stamp}/node_1.html",
     r'src="(https://szb\.gyxww\.net/pic/[^"]+\.jpg)"', {"images": True, "skip_suffixes": ("_m.jpg", "_s.jpg")}),
    ("gsjjrb", "甘肃经济日报", "gsjjrb", "https://szb.gansudaily.com.cn/gsjjrb/pc/layout/{stamp}/col01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cena", "中国电子报", "cena", "http://epaper.cena.com.cn/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xxrb", "新乡日报", "xxrb", "http://rb.xxrb.com.cn/epaper/{ym}/{day}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hngrrb", "河南工人日报", "hngrrb", "http://www.hngrrb.cn/paper/{ym}/{day}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("mm111", "茂名日报", "mm111", "https://www.mm111.net/mpaper/{ym}/{day}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("yyrb", "岳阳日报", "yyrb", "https://papers.803.com.cn/yyrb/{ym}/{day}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cjxxb", "岳阳晚报", "cjxxb", "https://papers.803.com.cn/cjxxb/{ym}/{day}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("stcn", "证券时报", "stcn", "https://epaper.stcn.com/col/{stamp}/node_A001.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zgnyb", "中国能源报", "zgnyb", "http://paper.people.com.cn/zgnyb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("wyb", "文艺报", "wyb", "https://wyb.chinawriter.com.cn/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("szb_6", "邵阳日报", "szb_6", "https://szb.shaoyangnews.net/szb/syrb/html/{ym}/{day}/node_3.htm", r'href="([^"]+\.pdf)"', {}),
    ("gongyishibao", "公益时报", "gongyishibao", "http://www.gongyishibao.com/newdzb/html/{ym}/{day}/node_1.htm", r'href="([^"]+\.pdf)"', {}),
    ("222_2", "南宁日报", "222_2", "http://222.84.252.8/html/{ym}/{day}/node_102.htm", r'href="([^"]+\.pdf)"', {}),
    ("rarb", "瑞安日报", "rarb", "http://www.rarb.cn/html/{ym}/{day}/node_2.htm",
     r'href="?([^"\s>]+\.pdf)"?', {}),
    ("tzrb_tz", "泰州日报", "tzrb_tz", "https://sz.tznews.cn/tzrb/pc/layout/{stamp}/node_A01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("tzwb", "泰州晚报", "tzwb", "https://sz.tznews.cn/tzwb/pc/layout/{stamp}/node_A01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("czrb_cz", "常州日报", "czrb_cz", "https://epaper.cz001.com.cn/czrbpaper/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xdkb", "现代快报", "xdkb", "https://szb.xdplus.cn/xdkb/pc/column/{stamp}/node_A1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("njcb", "南京晨报", "njcb", "http://njcb.xhby.net/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("gxqb", "常州高新区报", "gxqb", "https://epaper.cz001.com.cn/gxqbpaper/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jjrb_jj", "靖江日报", "jjrb_jj", "https://www.xepaper.com/jjrb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("zggyb", "中国工业报", "zggyb", "https://dzb.cinn.cn/zggyb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("zgcbb", "中国船舶报", "zgcbb", "https://zgcbb.cnepaper.com/zgcbb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("zgggb", "中国改革报", "zgggb", "http://www.cfgw.net.cn/epaper/{stamp}/node_01.htm",
     r'href="([^"]+\.pdf)"', {}),
    ("qnzj", "中国青年作家报", "qnzj", "https://qnzj.cyol.com/pc/layout/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("ldbs", "劳动报", "ldbs", "https://www.xepaper.com/ldbs/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("jnwb_wx", "江南晚报", "jnwb_wx", "http://szb.wxbyjt.cn/jnwb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("wxrb", "无锡日报", "wxrb", "http://szb.wxbyjt.cn/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xsdb", "学生导报", "xsdb", "http://www.why.com.cn/epublish/xsdb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("lhsb", "联合时报", "lhsb", "https://www.xepaper.com/lhsb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("shfzb", "上海法治报", "shfzb", "http://www.shfzb.com.cn/shfzb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("zlnsb", "中老年时报", "zlnsb", "http://jinwanbaoepaper.enorth.com.cn/zlnsb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("gaoyou", "高邮日报", "gaoyou", "https://epaper.gytoday.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("yfdzb", "盐阜大众报", "yfdzb", "https://paper.ycnews.cn/rb/pc/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ycrb", "盐城晚报", "ycrb", "https://paper.ycnews.cn/wb/pc/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("czwb", "常州晚报", "czwb", "https://epaper.cz001.com.cn/czwbpaper/pc/layout/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("yzrb", "扬州日报", "yzrb", "http://www.yzrb.com/yzrb2/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("gjsb", "国际商报", "gjsb", "https://epa.comnews.cn/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ctax", "中国税务报", "ctax", "https://www.ctaxnews.net.cn/paper/pc/layout/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("cfsn", "中国食品安全报", "cfsn", "http://paper.cfsn.cn/content/{ym}/{day}/node_2.htm",
     r'href="?([^"\s>]+\.pdf)"?', {}),
    ("xyshjj", "中国县域经济报", "xyshjj", "https://www.xyshjj.cn/szb/pc/column/{stamp}/col01.html",
     r'href="([^"]+/attachment/[^"]+\.pdf)"', {"single_page": True}),
    ("zhgnj", "农村金融时报", "zhgnj", "https://www.zhgnj.com/szb/pc/column/{stamp}/col01.html",
     r'href="([^"]+/attachment/[^"]+\.pdf)"', {"single_page": True}),
    ("xcgbb", "乡村干部报", "xcgbb", "http://epaper.dxscg.com.cn/pc/layout/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jnwb", "济宁晚报", "jnwb", "http://epaper.jn001.com/paperwb/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zswb", "舟山晚报", "zswb", "https://epaper.zhoushan.cn/zswb/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jhrb", "金华日报", "jhrb", "https://epaper.jhnews.com.cn/jhrb/jhrbpaper/pc/layout/{stamp}/node_01.html",
     r'src="([^"]+/pc/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("jrwb", "金华晚报", "jrwb", "https://epaper.jhnews.com.cn/jrwb/jhwbpaper/pc/layout/{stamp}/node_01.html",
     r'src="([^"]+/pc/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("lzrb", "兰州日报", "lzrb", "http://lzby.lzep.cn:8088/lzrb/{stamp}/node_01.html",
     r'src="([^"]+/lzrb/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".2", ".1")}),
    ("ncb", "安徽农村版", "ncb", "https://szb.ahnews.com.cn/ncb/pc/layout/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lnb", "辽宁农民报", "lnb", "https://epaper.lnd.com.cn/lnbepaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("mbrb", "闽北日报", "mbrb", "https://mbrb.greatwuyi.com/column/{stamp}/col1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lzrb_gx", "柳州日报", "lzrb_gx", "https://nginx-lzrm.lzdaily.com.cn/lzrm/epaper/lzrb/pc/column/{stamp}/col01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lzwb_gx", "柳州晚报", "lzwb_gx", "https://nginx-lzrm.lzdaily.com.cn/lzrm/epaper/lzwb/pc/column/{stamp}/col01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("gzzrb", "甘孜日报", "gzzrb", "http://paper.kbcmw.com/pc/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("trrb", "铜仁日报", "trrb", "http://szb.tongren.gov.cn/trrb/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zyrb_gs", "张掖日报", "zyrb_gs", "http://www.gs-zy.com/{stamp}/node_ZYRB01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nhwb", "南湖晚报", "nhwb", "http://nhwb.cnjxol.com/nhwbPaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hfrb", "合肥日报", "hfrb", "http://newspaper.hf365.com/hfrb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hfwb", "合肥晚报", "hfwb", "http://newspaper.hf365.com/hfwb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jhcb", "江淮晨报", "jhcb", "http://newspaper.hf365.com/jhcb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("chck", "巢湖晨刊", "chck", "http://newspaper.hf365.com/chck/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("nqnews", "滁州日报南谯新闻", "nqnews", "http://szbk.chuzhou.cn/czrb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("czdaily", "潮州日报", "czdaily", "https://www.chaozhoudaily.com/upload/column/{stamp}/col01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("dlrb", "大理日报", "dlrb", "https://dalidaily.dlzrm.cn/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ayrbs", "安阳日报", "ayrbs", "https://www.ayrbs.com/szb/pad/column/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True}),
    ("sqrb_hn", "商丘日报", "sqrb_hn", "https://epaper.sqrb.com.cn/sqrb/pad/col/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True}),
    ("lbnews", "来宾日报", "lbnews", "https://epaper.lbnews.com.cn/pad/col/{stamp}/node_01.html",
     r'src="([^"]+/pic/[^"]+\.jpg[^"]*)"', {"images": True}),
    ("czrb_hb", "沧州日报", "czrb_hb", "http://czrb.bohaitoday.com/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hebirb", "鹤壁日报", "hebirb", "https://hbrb.hebiw.com/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zbrb", "淄博日报", "zbrb", "http://paper.zbnews.net/zbrb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zbwb", "淄博晚报", "zbwb", "http://paper.zbnews.net/zbwb/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ykrb", "营口日报", "ykrb", "http://www.ykd.com.cn/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cswb", "城市晚报", "cswb", "http://www.cswbszb.com/cswb/pad/paper/layout/{stamp}/node_A01.html",
     r'src="([^"]+/p/[^"]+\.jpg[^"]*)"', {"images": True}),
    ("ytwb", "烟台晚报", "ytwb", "https://www.shm.com.cn/szb/ytwb/paper/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ytrb_yt", "烟台日报", "ytrb_yt", "https://www.shm.com.cn/szb/ytrb/paper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hxjb", "华夏酒报", "hxjb", "https://www.shm.com.cn/szb/hxjb/paper/pc/layout/{stamp}/node_JB01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zzrb_hun", "株洲日报", "zzrb_hun", "https://zzrb.zznews.gov.cn/{stamp}/node01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lzrb_sc", "泸州日报", "lzrb_sc", "https://lzby.lzep.cn/lzrb/{stamp}/node_01.html",
     r'src="([^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("cjdsb", "川江都市报", "cjdsb", "https://lzby.lzep.cn/cjdsb/{stamp}/node_01.html",
     r'src="([^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("zzxb", "浙中新报", "zzxb", "https://epaper.jhnews.com.cn/zzxb/zzxbpaper/pc/layout/{stamp}/node_01.html",
     r'src="([^"]+/pc/pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("kmrb", "昆明日报", "kmrb", "https://kmrb-paper.kmdaily.kmrmt.cn/epaper_pc/paper-{ymd}.html",
     r'src="(https://e-newspaper-vcdn\.ynkmit\.cn/e_paper/kmrb/[^"]+\.jpg)"',
     {"images": True, "single_page": True}),
    ("dssb", "都市时报", "dssb", "https://dssb-paper.kmdaily.kmrmt.cn/epaper_pc/paper-{ymd}.html",
     r'src="(https://e-newspaper-vcdn\.ynkmit\.cn/e_paper/dssb/[^"]+\.jpg)"',
     {"images": True, "single_page": True}),
    ("qhfzb", "青海法治报", "qhfzb", "https://epaper.tibet3.com/qhfzb/html/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cqsb", "重庆商报", "cqsb", "https://e.chinacqsb.com/html/{stamp}/node_001.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ceic", "国家能源集团报", "ceic", "https://epaper.ceic.com/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("rkb", "中国人口报", "rkb", "https://rkb.jkb.com.cn/pc/layout/{stamp}/node_01版.html",
     r'href="([^"]+\.pdf)"', {}),
    ("rmtd", "人民铁道报", "rmtd", "https://www.peoplerail.com/newszb/html/{ym}/{day}/node_1.htm",
     r'src="(\.\./\.\./\.\./resfile/[^"]+_s\.jpg)"', {"images": True, "strip_suffixes": ("_s",)}),
    ("bhrb", "北海日报", "bhrb", "https://epaper.gxbhxww.cn/bhrb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("qlwb", "齐鲁晚报", "qlwb", "https://epaper.qlwb.com.cn/qlwb/content/{ymd}/PageArticleIndexLB.htm",
     r'href="([^"]+\.pdf)"', {"single_page": True}),
    ("shb", "生活报", "shb", "http://epaper.hljnews.cn/shb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lnrb_hlj", "老年日报", "lnrb_hlj", "http://epaper.hljnews.cn/lnrb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hebxbqb", "哈尔滨新区报", "hebxbqb", "http://epaper.hljnews.cn/hebxqb/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xzb_xt", "邢州报", "xzb_xt", "http://xtrbs.xtxcm.com/epaper/ncwb/pc/col/{stamp}/col_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xtrb", "邢台日报", "xtrb", "http://xtrbs.xtxcm.com/epaper/xtrb/pc/col/{stamp}/col_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("cdrb_hb", "承德日报", "cdrb_hb", "https://paper.hehechengde.cn/cdrb/pc/col/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("abrb", "阿坝日报", "abrb", "https://www.abadaily.com/abrbs/abrb/{stamp}/col01.html",
     r'(https://www\.abadaily\.com/abrbs/abrb/\d{6}/\d{2}/[^"<\s]+\.pdf)', {}),
    ("zgmdb", "中国煤炭报", "zgmdb", "http://paper.ccoalnews.com/{stamp}/colm1.html",
     r'src="(\.\./\.\./pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("tsgb", "图书馆报", "tsgb", "http://www.cnepaper.com/tsgb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("yzwb_zy", "燕赵晚报", "yzwb_zy", "http://yzwb.sjzdaily.com.cn/yzwbpaper/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("bzrb_sly", "巴音郭楞日报", "bzrb_sly", "https://rb-sly.loulannews.com/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("yzlnb", "燕赵老年报", "yzlnb", "http://yzlnb.sjzdaily.com.cn/yzlnbpaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("czwb_hb", "沧州晚报", "czwb_hb", "http://czwb.bohaitoday.com/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("wzsb", "万州时报", "wzsb", "http://dpaper.sxcm.net/wzsb/html/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("sxdsb", "三峡都市报", "sxdsb", "http://dpaper.sxcm.net/sxdsb/html/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("jjwb", "京九晚报", "jjwb", "https://epaper.sqrb.com.cn/jjwb/pc/col/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("dqrb", "大庆日报", "dqrb", "https://epaper.dqdaily.com/rb/pc/layout/{stamp}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("dqwb", "大庆晚报", "dqwb", "https://epaper.dqdaily.com/wb/pad/layout/{stamp}/node_1.html",
     r'src="(\.\./\.\./\.\./pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("strb", "汕头日报", "strb", "https://strbmob.strtv.cn/col/{stamp}/col01.html",
     r'src="(\.\./\.\./\.\./pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("tqqnb", "特区青年报", "tqqnb", "https://strbmob.strtv.cn/qnbmob/col/{stamp}/col01.html",
     r'src="(\.\./\.\./\.\./pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("yzwb_yz", "扬州晚报", "yzwb_yz", "http://www.yznews.com.cn/yzwb2/pc/layout/{stamp}/node_A01.html",
     r'src="(\.\./\.\./\.\./pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("ymwb", "沂蒙晚报", "ymwb", "https://ymwb.langya.cn/paper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("xss", "新苏商", "xss", "http://xinsushang.xhby.net/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("yinchao", "银潮", "yinchao", "https://yc.xhby.net/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("hrsk", "华人时刊", "hrsk", "http://hrsk.xhby.net/pc/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zzwb_sd", "枣庄晚报", "zzwb_sd", "http://www.zzrbw.com/zzwbPaper/PC/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("srb", "上饶日报", "srb", "http://paper.srxww.com/pc/column/{stamp}/node_01.html",
     r'(\.\./\.\./\.\./att/[^"<\s]+\.pdf)', {}),
    ("zkrb", "周口日报", "zkrb", "http://epaper.zhld.com/zkrb/{ym}/{day}/node_1.html",
     r'href="(https://static\.zkwbw\.com\.cn/[^"]+\.pdf)"', {}),
    ("zkwb", "周口晚报", "zkwb", "http://epaper.zhld.com/zkwb/{ym}/{day}/node_1.html",
     r'href="(https://static\.zkwbw\.com\.cn/[^"]+\.pdf)"', {}),
    ("gmxw", "光明新闻", "gmxw", "https://gmxw.sznews.com/PC/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("szjy", "南方教育时报", "szjy", "https://szjy.sznews.com/PC/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("barb", "宝安日报", "barb", "https://barb.sznews.com/PC/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("lhxw", "龙华新闻", "lhxw", "https://lhxw.sznews.com/PC/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("mmwb", "茂名晚报", "mmwb", "https://www.mm111.net/mmwb/{ym}/{day}/node_1.html",
     r'href="([^"]+\.pdf)"', {}),
    ("zjrb_zj", "镇江日报", "zjrb_zj", "https://zjrb.jrzjapp.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("jjwb_zj", "京江晚报", "jjwb_zj", "https://jjwb.jrzjapp.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("djwb", "大江晚报", "djwb", "https://epaper.wuhunews.cn/pc/djwb/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("whrb_wuhu", "芜湖日报", "whrb_wuhu", "https://epaper.wuhunews.cn/pc/whrb/layout/{stamp}/node_A01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("szb_cq", "石柱报", "szb_cq", "http://www.cnepaper.com/szb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("kmb", "夔门报", "kmb", "http://www.cnepaper.com/kmb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("lpb", "梁平日报", "lpb", "https://www.xepaper.com/lpb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("djb", "垫江日报", "djb", "http://paper.djxww.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("spbb", "沙坪坝报", "spbb", "https://cnepaper.com/spbb/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("byrb", "巴渝都市报", "byrb", "https://epaper.fulingwx.cn/PC/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("ljxq", "两江时报", "ljxq", "http://epaper.cqljxqnews.cn/html/{ym}/{day}/node_1.htm?v=1",
     r'href="([^"]+\.pdf)"', {}),
    ("hcb", "合川报", "hcb", "https://szb.jrhcw.com/hcb/pc/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
    ("kzrb", "开州日报", "kzrb", "https://enewspaper.kzrmt.cn/kzrb/{ymd}/html/index.htm",
     r'href="(/kzrb/\d{8}/\d+\.pdf)"', {"single_page": True}),
    ("fxb", "拂晓报", "fxb", "http://www.zgfxnews.com/mp/fxb/pc/layout/{stamp}/node_01.html",
     r'src="(\.\./\.\./\.\./pic/[^"]+\.jpg[^"]*)"', {"images": True, "strip_suffixes": (".1", ".2")}),
    ("yzdsb", "燕赵都市报", "yzdsb", "https://yzdsb.hbfzb.com/yzdsbpaper/pc/layout/{stamp}/node_01.html",
     r'href="([^"]+\.pdf)"', {}),
)


async def jfjbPages(session, d, code="jfjb"):
    url = f"http://www.81.cn/_szb/{code}/{d.year:04}/{d.month:02}/{d.day:02}/index.json"
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in sorted(data.get("paperInfo") or [], key=lambda page: str(page.get("paperNumber") or "")):
        number = str(page.get("paperNumber") or "").strip()
        section_title = " ".join(
            part for part in (number, (page.get("paperBk") or "").strip()) if part
        ) or f"第{number}版"
        news_titles = []
        for item in page.get("xyList") or []:
            title = " ".join((item.get("title") or "").split())
            if title and title not in news_titles:
                news_titles.append(title)
        pdf = page.get("paperPDF")
        if pdf:
            pages.append((section_title, news_titles, urljoin(url, pdf)))
    return pages or None


async def downloadJfjbFamily(d, paper_name, code):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(paper_name, lambda day: jfjbPages(session, day, code), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    page_titles = [page[0] for page in pages]
    pdf_urls = [page[2] for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(pdf_urls, page_titles, [[] for _ in pages], day_dir)
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)

async def bjnewsPages(session, d):
    url = (
        f"https://epaper.bjnews.com.cn/html/{d.year:04}/"
        f"{d.year:04}{d.month:02}{d.day:02}/data.json"
    )
    async with session.get(url) as resp:
        # 当日未出报时 data.json 会 301 到首页（HTML），交给 _recentPages 回退。
        if resp.status == 404 or "json" not in (resp.headers.get("Content-Type") or "").lower():
            return None
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    pages = []
    for page in sorted(data, key=lambda page: page.get("pageNo") or ""):
        title = " ".join(
            part for part in ((page.get("pageNo") or "").strip(), (page.get("pageName") or "").strip()) if part
        )
        news_titles = []
        for article in page.get("onePageArticleList") or []:
            article_title = " ".join((article.get("mainTitle") or "").split())
            if article_title and article_title not in news_titles:
                news_titles.append(article_title)
        image = page.get("pageImg")
        if image:
            pages.append((title or f"第{page.get('pageNo')}版", news_titles, urljoin(url, image)))
    return pages or None


async def downloadBjnews(d):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages("新京报", lambda day: bjnewsPages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, "bjn")
    await mergeFiles(os.path.join(day_dir, _editionPdf("新京报", day)), files)

async def scjjrbPages(session, d):
    """四川经济日报：从当期 mdid 逐期回退到目标日期，再取各版 PDF。"""
    base = "http://epaper.scjjrb.com"
    async with session.get(base + "/") as resp:
        resp.raise_for_status()
        html = await resp.text()
        md_match = re.search(r"/mdid/(\d+)\.html", str(resp.url))
    if not md_match:
        return None
    mdid = md_match.group(1)
    for _ in range(15):
        async with session.get(f"{base}/Home/Page/index/mdid/{mdid}.html") as resp:
            if resp.status != 200:
                return None
            html = await resp.text()
        post = re.search(r'"postdate":"(\d+)"', html)
        if not post:
            return None
        issue_day = datetime.datetime.fromtimestamp(int(post.group(1))).date()
        if issue_day == d:
            break
        if issue_day < d:
            return None
        async with session.post(
            f"{base}/Home/Page/getnext",
            data={"mediadateid": mdid, "mediaid": "192", "type": "1"},
        ) as resp:
            data = await resp.json(content_type=None)
        entries = data.get("id") or []
        if data.get("state") != 1 or not entries:
            return None
        mdid = str(entries[0].get("mediadateid"))
    else:
        return None
    page_ids = []
    for entry in re.finditer(r'href="/Page/index/pageid/(\d+)\.html', html):
        if entry.group(1) not in page_ids:
            page_ids.append(entry.group(1))
    pages = []
    for page_id in page_ids:
        async with session.get(f"{base}/Page/index/pageid/{page_id}.html") as resp:
            if resp.status != 200:
                continue
            page_html = await resp.text()
        pdf = re.search(r'href="(https://epaper\.oss-cn-hangzhou\.aliyuncs\.com/scjjrb/[^"]+\.pdf)"', page_html)
        if not pdf:
            continue
        title = re.search(r'第\s*(\d+)\s*版[：:]\s*([^<]*)', page_html)
        label = (
            f"第{int(title.group(1)):02}版 {title.group(2).strip()}".strip()
            if title
            else f"第{len(pages) + 1:02}版"
        )
        pages.append((label, [], pdf.group(1)))
    return pages or None

async def downloadScjjrb(d):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages("四川经济日报", lambda day: scjjrbPages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    page_titles = [page[0] for page in pages]
    pdf_urls = [page[2] for page in pages]
    files = await download_all_files(pdf_urls, page_titles, [[] for _ in pages], day_dir)
    await mergeFiles(os.path.join(day_dir, _editionPdf("四川经济日报", day)), files)

EPAPER_PAPERS = (
    ("lb", "国家电网-亮报", "lb", "https://epaper.sgcctop.com/lb/{stamp}/"),
    ("gjdwb", "国家电网-国家电网报", "gjdwb", "https://epaper.sgcctop.com/{stamp}/"),
)


def _epaperParse(html, url):
    marker = re.search(r"epaperObject\s*=\s*", html)
    if not marker:
        return None
    data, _ = json.JSONDecoder().raw_decode(html, marker.end())
    prefix = data.get("imgPrefix") or url
    pages = []
    for key in sorted(
        (key for key in data if re.fullmatch(r"page_\d+", key)),
        key=lambda key: int(key.split("_")[1]),
    ):
        page = data[key]
        number = int(key.split("_")[1])
        alias = (page.get("alias") or "").strip()
        title = f"{number:02d} {alias}".strip()
        news_titles = []
        for article in page.get("data") or []:
            article_title = " ".join((article.get("title") or "").split())
            if article_title and article_title not in news_titles:
                news_titles.append(article_title)
        pdf = (page.get("pdf_url") or "").strip()
        image = (page.get("img_url") or "").strip()
        if pdf and pdf.lower() != "null":
            resource = pdf
        elif image:
            resource = urljoin(url, urljoin(prefix, image))
        else:
            continue
        pages.append((title, news_titles, resource))
    return pages or None


async def epaperPages(session, url):
    """国家电网系报刊：epaperObject 内嵌每版 PDF/整版图与文章标题。"""
    async with session.get(url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    return _epaperParse(html, url)


async def downloadEpaperPaper(d, paper_name, prefix, template):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(
            paper_name, lambda day: epaperPages(session, _template_url(template, day)), d
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    pdf_pages = [page for page in pages if page[2].lower().endswith(".pdf")]
    image_pages = [page for page in pages if not page[2].lower().endswith(".pdf")]
    buckets = {}
    if pdf_pages:
        files = await download_all_files(
            [page[2] for page in pdf_pages],
            [page[0] for page in pdf_pages],
            [page[1] for page in pdf_pages],
            day_dir,
        )
        for title, news, path in files:
            buckets.setdefault(title, []).append((news, path))
    if image_pages:
        files = await downloadImagePages(image_pages, day_dir, prefix)
        for title, news, path in files:
            buckets.setdefault(title, []).append((news, path))
    files = []
    for title, _, _ in pages:
        bucket = buckets.get(title)
        if bucket:
            news, path = bucket.pop(0)
            files.append((title, news, path))
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)

BJD_PAPERS = [
    ("bjrb", "北京日报", "www.bjd.com.cn"),
    ("bjwb", "北京晚报", "bjrbdzb.bjd.com.cn"),
    ("fzxb", "北京城市副中心报", "bjrbdzb.bjd.com.cn"),
    ("bjqn", "北京青年报", "bqbdzb.bjd.com.cn"),
]


async def bjdPages(session, d, paper_code, host):
    stamp = f"{d.year:04}{d.month:02}{d.day:02}"
    page_url = f"https://{host}/{paper_code}/mobile/{d.year:04}/{stamp}/{stamp}_m.html"
    async with session.get(page_url) as resp:
        if resp.status == 404:
            return None
        resp.raise_for_status()
        html = await resp.text()
    titles = {}
    for anchor in re.finditer(r'<a[^>]+href="\./(\d{8}_\d{3})/[^"]+"[^>]*>(.*?)</a>', html, re.S):
        page_id = anchor.group(1)
        title = " ".join(re.sub(r"<[^>]+>", "", anchor.group(2)).split())
        if title:
            bucket = titles.setdefault(page_id, [])
            if title not in bucket:
                bucket.append(title)
    pages = []
    for entry in re.finditer(
        r'<span class="img-title">\s*([^<]*?)\s*</span>\s*<img src="(\./[^"]+\.jpg)"', html, re.S
    ):
        name = entry.group(1).strip()
        image_url = urljoin(page_url, entry.group(2))
        page_match = re.search(r"(\d{8}_\d{3})", image_url)
        if not page_match:
            continue
        page_id = page_match.group(1)
        number = page_id.rsplit("_", 1)[1]
        pages.append((f"{int(number):02d} {name}".strip(), titles.get(page_id, []), image_url))
    return pages or None


async def downloadBjd(d, paper_code, paper_name, host):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages(
            paper_name, lambda day: bjdPages(session, day, paper_code, host), d
        )
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    files = await downloadImagePages(pages, day_dir, paper_code)
    await mergeFiles(os.path.join(day_dir, _editionPdf(paper_name, day)), files)

STDAILY_API = "https://epaper.stdaily.com/stdailynewspaperapi"
STDAILY_SITE_ID = "811c18b08cf04e79be3b67d6902ee1a7"


async def stdailyRequest(session, path, body):
    headers = {
        "Content-Type": "application/json",
        "x-requested-with": "XMLHttpRequest",
        "Origin": "https://epaper.stdaily.com",
        "Referer": "https://epaper.stdaily.com/statics/technology-site/index.html",
    }
    async with session.post(f"{STDAILY_API}/uv/{path}", json=body, headers=headers) as resp:
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    if data.get("status") != 200:
        raise RuntimeError(f"科技日报 API 错误: {data.get('msg') or data.get('status')}")
    return data


async def stdailyPages(session, d):
    date = f"{d.year:04}-{d.month:02}-{d.day:02}"
    data = await stdailyRequest(
        session,
        "article/period/periodTime",
        {"code": "KJRB", "periodTime": date, "siteId": STDAILY_SITE_ID},
    )
    editions = sorted(
        (data.get("obj") or {}).get("editionList") or [],
        key=lambda edition: edition.get("weight") or 0,
    )
    pages = []
    for edition in editions:
        news_titles = []
        try:
            articles = await stdailyRequest(
                session,
                "article/article/editionId",
                {"siteId": STDAILY_SITE_ID, "id": edition["id"]},
            )
            for article in articles.get("list") or []:
                title = " ".join(re.sub(r"<[^>]+>", "", article.get("title") or "").split())
                if title and title not in news_titles:
                    news_titles.append(title)
        except Exception as error:
            print(f"Failed to fetch titles for {edition.get('editionName')}: {error}")
        image = edition.get("editionImg") or ""
        if image.startswith("http"):
            pages.append((edition.get("editionName") or f"第{edition.get('editionCode')}版", news_titles, image[:-3] + "pdf"))
    return pages or None


async def downloadStdaily(d):
    async with aiohttp.ClientSession(headers={"User-Agent": BROWSER_USER_AGENT}, trust_env=True) as session:
        day, pages = await _recentPages("科技日报", lambda day: stdailyPages(session, day), d)
    day_dir = _dateDir(day)
    os.makedirs(day_dir, exist_ok=True)
    page_titles = [page[0] for page in pages]
    pdf_urls = [page[2] for page in pages]
    for title, pdf_url in zip(page_titles, pdf_urls):
        print(title, pdf_url)
    files = await download_all_files(pdf_urls, page_titles, [[] for _ in pages], day_dir)
    await mergeFiles(os.path.join(day_dir, _editionPdf("科技日报", day)), files)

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


def positive_int(value):
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"无效线程数: {value}") from error
    if number < 1:
        raise argparse.ArgumentTypeError("线程数至少为 1")
    return number


# 菜单按省别分组排序：全国 → 各省 → 港澳台/海外
PROVINCE_GROUPS = (
    ("全国", ('rmrb', 'rmrbhwb', 'cdglobal', 'jjrb', 'jfjb', 'kjrb', 'gmrb', 'zhdsb', 'wzb', 'zqb', 'jcrb', 'zgtyb', 'dftobacco', 'zglyb', 'cena', 'zgwhb', 'mrdx', 'grrb', 'rmrbzw', 'zghjb', 'lssb', 'zgjjsb', 'xwcb_gd', 'xfrb', 'fcyym', 'zgcsb', 'zgnyb', 'zgdyb', 'xyshjj', 'zhgnj', 'zggfb', 'zgxfz', 'jjckb', 'rmfyb', 'cfsn', 'cnpharm', 'wyb', 'qxb', 'zgsb', 'tjb', 'zscqb', 'zgxxb', 'zgsyb', 'zgtdjzb', 'zggyb', 'zgcbb', 'ctax', 'qnzj', 'zgggb', 'cmrnn', 'rmzxb', 'zgyz', 'gjsb', 'fzrb', 'zgkxb', 'yxkxb', 'chinatradenews', 'zqrb', 'dianzibao', 'szb_2', '01ny_3', 'zgsyb_2', 'ahscb', 'jyb', 'gongyishibao', 'xptb', 'hongkouweekly', 'fxdzb', 'yongchuanwang', 'zzxw', 'wlrb', 'wsb_2', 'xdjtb', 'voc', 'hyqss', 'szb_7', 'chinateacher', 'yqb', 'smnews', 'ahscb_2', 'zzwb', 'cnepaper', 'lb', 'gjdwb', 'jjjcb', 'jswmb', 'cdm', 'zgzyyb', 'zzrsb', 'cannews', 'kpsb', 'cgpnews', 'cenews', 'zhhz', 'zrzyb', 'zqbao', 'zgtssb', 'zgfnb', 'nyrb', 'zgyjglb', 'jkb', 'lnjkb', 'xsjkb', 'zhgssb', 'xxsb', 'ceic', 'mzyfz', 'zgladb', 'rkb', 'rmtd', 'zyhyb', 'mzb', 'zgmhb', 'cnfood', 'rmydb', 'zmdxw', 'zgmdb', 'tsgb', 'csgyb', 'zgxmsyb', 'zgkyb', 'zgzqb', 'yyb_cn', 'zgysb', 'zgzlb', 'nshw', 'zgnz', 'qiushi', 'cgp_ip', 'cjb_ip', 'zgshb', 'zgjyb', 'zgshb_sh', 'rmga', 'jtaqzk', 'zgshkx')),
    ("北京", ('bjnews', 'bjrb', 'bjwb', 'fzxb', 'bjsb', 'bjqn', 'bjmtgnews')),
    ("天津", ('tjrb', 'jwb', 'zlnsb')),
    ("河北", ('hsrb_heng', 'hswb_heng', 'hbrb', 'sjzrb', 'czrb_hb', 'hbqn', 'yzdsb', 'yzwb_zy', 'czwb_hb', 'yzlnb', 'xzb_xt', 'xtrb', 'cdrb_hb', 'bdrb_bd', 'bdwb_bd', 'hdrb', 'hdwb')),
    ("山西", ('thai', 'lfrb', 'xzwb', 'ycrb_yun', 'ycwb_yun', 'llrb', 'llwb', 'sxrb', 'dtrb', 'czrb', 'sdwb', 'tyrb', 'tywb', 'yqrb', 'yqwb', 'jzrb', 'sxqnb', 'xzrb_sx', 'sxwb', 'dtwb')),
    ("内蒙古", ('bynerb', 'bynewb', 'tlrb_nm', 'eeds', 'rysb', 'nmgrb', 'bfxb', 'hhhtrb', 'xcgbb', 'nmgfzb', 'nmgdlb', 'btrb_bt', 'btwb_bt')),
    ("辽宁", ('bdcb', 'lnlnb', 'lnrb', 'dlrb_dl', 'lswb', 'cwb', 'lnfzb', 'lnb', 'syrb', 'sywb', 'ykrb')),
    ("吉林", ('jlrb', 'ccrb', 'ybrb', 'cswb', 'ccwb_cc')),
    ("黑龙江", ('dxalrb', 'qqhrrb', 'qqhrwb', 'xwb', 'hljrb', 'hrb', 'shb', 'lnrb_hlj', 'hebxbqb', 'dqrb', 'dqwb')),
    ("上海", ('jiefang', 'cnstock', 'xmwb', 'dfcxb', 'xhb', 'qnb', 'ldbs', 'xsdb', 'lhsb', 'shxwcb', 'shfzb', 'dfsports', 'pudong', 'jtzk', 'xmzk', 'yicai', 'whb', 'whxdx')),
    ("江苏", ('xhrb', 'njrb', 'yzwb', 'jjrb_jj', 'yxrb', 'gaoyou', 'yfdzb', 'jlwb', 'jssb', 'ycrb', 'czwb', 'yzrb', 'jsgrb', 'jsjyb', 'tcrb', 'wjrb', 'sqrb', 'jyrb', 'hmrb', 'dtdaily', 'jnwb_wx', 'wxrb', 'dyrb_dy', 'csrb', 'wujin', 'czrb_cz', 'xdkb', 'gxqb', 'tzrb_tz', 'tzwb', 'ksrb', 'njcb', 'jsjjb', 'jsfzb', 'jnsb', 'xzrb_xz', 'dscb', 'harb_ha', 'ntrb', 'jhwb', 'yzwb_yz', 'ymwb', 'xss', 'yinchao', 'hrsk', 'zjrb_zj', 'jjwb_zj')),
    ("浙江", ('tzrb_zj', 'tzwb_tz', 'dyrb', 'fydaily', 'cxrb', 'sznews_sz', 'qdh', 'qzrb', 'qzwb', 'lyb', 'jhrb', 'jrwb', 'yhcb', 'hainingrb', 'xsrb', 'nbrb', 'nbwb', 'xdjb', 'jxrb_zj', 'zjrb', 'jryh', 'zswb', 'wzrb', 'wzwb', 'wzdsb', 'dtxw', 'shangyu', 'rarb', 'zjfzb', 'msb', 'zjlnb', 'daily', 'qjwb', 'jnyb', 'zjjyb', 'zjfzb_2', 'sxrb_2', 'sxwb_2', 'nhwb', 'zzxb', 'hzdaily', 'dskb', 'mrsb', 'zjgrrb')),
    ("安徽", ('czrb_chi', 'aqrb', 'aqwb', 'fyrb', 'yzwb_fy', 'bzb', 'hbrb_huaibei', 'djwb', 'whrb_wuhu', 'ahrb', 'ahsb', 'jhsb', 'fzb_ah', 'ncb', 'hsrb', 'hnrb_hn', 'hhzb', 'hfrb', 'hfwb', 'jhcb', 'chck', 'nqnews', 'fxb', 'masrb', 'wjwb')),
    ("福建", ('fjrb', 'xmrb', 'xmwb_xm', 'syzk', 'hxdsb_fj', 'fjwsb', 'jjjjb', 'hssb', 'fzrb_fz', 'fzwb', 'dnzb', 'qzwb_qz', 'qzsb', 'smrb', 'ssrb', 'mzrb', 'hxdb', 'xyjb', 'dzb', 'mnrb', 'mbrb')),
    ("江西", ('jgsb', 'fzrb_jx', 'xyrb_jx', 'jjrb_jiu', 'ncrb', 'jxrb', 'jndsb', 'jxfzb', 'gnrb', 'pxrb', 'ncwb', 'ytrb', 'ycrb_yc', 'jjwb_jx', 'srb', 'xywb')),
    ("山东", ('lbwb', 'ytrb_yt', 'hxjb', 'lyrb', 'qdrb', 'qdwb', 'qdzb', 'dzrb', 'dzrb_dz', 'lcrb', 'lcwb', 'tzrb', 'bzrb', 'hzrb', 'mdwb', 'jjdb_sd', 'jnwb', 'tarb', 'lhrb', '222', 'zzrb_zz', 'zbrb', 'zbwb', 'ytwb', 'jnrb_jn', 'qlwb', 'jinanrb', 'jinansb', 'ddjkb', 'rkjkb', 'whrb', 'wfrb_wf', 'wfwb_wf', 'zzwb_sd')),
    ("河南", ('lyrb_ly', 'hnrb', 'hnsb', 'dhb', 'hnrbncb', 'jrab', 'dhjkb', 'dhmsb', 'zzrb', 'xxrb', 'hngrrb', 'xcrb', 'ribao', 'wanbao', 'szb_3', 'rb', '01ny', '01ny_2', 'pdsxww', 'pdsxww_2', 'ayrbs', 'sqrb_hn', 'hebirb', 'zmdrb', 'tzwb_zmd', 'jjwb', 'zkrb', 'zkwb', 'kfrb', 'blwb')),
    ("湖北", ('cjrb', 'whwb', 'hbrb_hb', 'ctdsb', 'ncxb', 'xyrb', 'sxrb_3', 'sxsb', 'esrb', 'hgrb', 'jzrb_hb', 'hsrb_hs', 'dcwb', 'jmrb', 'jmwb', 'szb_4', 'szb_5', 'xywb_xy', 'eswb', 'jzwb_hb', 'syrb_sy', 'sywb_sy', 'szrb_sui')),
    ("湖南", ('cdrb_cd', 'cdwb_cd', 'yiyang', 'yyrb', 'czrb_hun', 'fzrb_hn', 'dxcb', 'dzwsb', 'kjxb', 'wcb', 'yzrb_yong', 'zzrb_hun', 'zjjrb', 'hywb', 'yyrb', 'cjxxb', 'hunanrb', 'cswb_cs', 'szb_6', 'xxcb', 'hscb')),
    ("广东", ('zjrb_gd', 'mzrb_mz', 'xxsb_gz', 'fsrb', 'zhdaily', 'zjwb', 'jb', 'szwb', 'szsb', 'sztqb', 'nfrb', 'nd', 'gzdaily', 'ycwb', 'mm111', 'gdkjb', 'hyrb', 'stcn', 'cnfund', 'zjwb_2', 'szqb', 'czdaily', 'nfgb', 'szdaily', 'gmxw', 'lhxw', 'mmwb', 'szjy', 'barb', 'strb', 'tqqnb', 'swrb')),
    ("广西", ('bhwb', 'ylrb_gx', 'zjb_zuo', 'wzrb_gx', 'ggrb', 'nnwb', 'gxrb', 'news', '222_2', 'lzrb_gx', 'lbnews', 'ngzb', 'ddshb', 'ngjb', 'ngcb', 'bhrb', 'hzrb_gx', 'glrb', 'glwb', 'hcwb', 'lzwb_gx')),
    ("海南", ('harb', 'hkrb', 'sanyarb', 'hntqb', 'ngdsb', 'jrdz', 'gjlydsb', 'fzsb')),
    ("重庆", ('psrb', 'tlrb', 'bsb', 'zzb', 'wlb', 'wsb', 'yzb', 'yyb', 'szb', 'qjrb_cq', 'cqcb', 'cqrb', 'cqsb', 'wzsb', 'sxdsb', 'szb_cq', 'kmb', 'lpb', 'djb', 'spbb', 'byrb', 'ljxq', 'wushan', 'bnrb', 'ddk', 'csrb_cq', 'wldsb', 'hcb', 'fdrb', 'bbb', 'kzrb', 'jlb', 'rcb')),
    ("四川", ('zgrb', 'njrb_sc', 'lzrb_sc', 'cjdsb', 'scrb', 'cdrb', 'myrb', 'zyrb', 'snrb', 'hxdsb', 'scgrrb', 'scfzb', 'jydb', 'gzzrb', 'scjjrb', 'cdsb', 'abrb', 'ncrb_sc', 'ncwb_sc', 'ybrb_yb', 'dyrb_sc', 'gyrb_sc', 'bzrb_sc')),
    ("贵州", ('qdnrb', 'gzrb', 'gyrb_gy', 'gywb', 'bjrb_bj', 'zywb', 'fzshb', 'qntv', 'zyrb_2', 'trrb', 'gzjyb')),
    ("云南", ('dhtjb', 'lcrb_lc', 'ztrb', 'ynrb', 'hhrb', 'ccwb', 'mzsb', 'bsrb', 'qjrb', 'dlrb', 'kmrb', 'dssb', 'dzxqb', 'ynlnb')),
    ("西藏", ('xzrb', 'xzrbzw', 'xzsb', 'xzfzb', 'lsrb')),
    ("陕西", ('xyrb_xy', 'tcrb_tc', 'hzrb_hz', 'hsb', 'slrb', 'sxrb_sn', 'sanqin', 'sxworker', 'akrb', 'gjdb', 'xbfzb', 'xarb', 'xawb', 'csjjdb', 'xdbjb')),
    ("甘肃", ('byrb_by', 'dxrb', 'jqrb', 'gsrb', 'gsjjrb', 'lzrb', 'lzwb', 'zyrb_gs', 'lzxqb', 'tsrb_ts')), 
    ("青海", ('glb_qh', 'hdrb_qh', 'qhrb', 'qhzwb', 'xhdsb', 'geermurb', 'qhfzb', 'xnwb')),
    ("宁夏", ('zwrb', 'nxrb', 'xxxb', 'nxfzb', 'gyrb', 'yinchuanrb', 'yinchuanwb')),
    ("新疆", ('klmyrb', 'btl', 'btrb', 'xjrb', 'htrb', 'altrb', 'bzrb_sly', 'wlmqwb', 'ylrb_yl')), 
    ("香港", ('chinadailyhk', 'tkp', 'wwp', 'hkcd')),
    ("澳门", ('amrb', 'exmoo', 'mdt', 'chengpou')),
    ("台湾", ('cla', 'journalist', 'ydn')),
    ("海外", ('zg', 'wj-sf', 'wj-la', 'wj-ny', 'wj-nj', 'wj-dc', 'wj-bo', 'wj-at', 'wj-ch', 'wj-tx', 'wj-se', 'wj-nw', 'wj-lw', 'wj-sw', 'ht', 'ttindia', 'tkp_os', 'wwp_os', 'qbrb', 'mxtzb', 'zgxw')),
)
PROVINCE_ORDER = tuple(province for province, _ in PROVINCE_GROUPS)
SOURCE_PROVINCES = {code: province for province, codes in PROVINCE_GROUPS for code in codes}


PINYIN_INITIALS = {
    'H': 'h\n',
    'T': 't\n',
    '万': 'w\n',
    '三': 's\n',
    '上': 's\n',
    '世': 's\n',
    '东': 'd\n',
    '中': 'z\n',
    '丹': 'd\n',
    '乡': 'x\n',
    '云': 'y\n',
    '京': 'j\n',
    '人': 'r\n',
    '今': 'j\n',
    '仙': 'x\n',
    '余': 'y\n',
    '佛': 'f\n',
    '保': 'b\n',
    '信': 'x\n',
    '光': 'g\n',
    '公': 'g\n',
    '兰': 'l\n',
    '兵': 'b\n',
    '内': 'n\n',
    '农': 'n\n',
    '劳': 'l\n',
    '北': 'b\n',
    '医': 'y\n',
    '华': 'h\n',
    '南': 'n\n',
    '台': 't\n',
    '各': 'g\n',
    '吉': 'j\n',
    '吴': 'w\n',
    '和': 'h\n',
    '咸': 'x\n',
    '嘉': 'j\n',
    '四': 's\n',
    '团': 't\n',
    '固': 'g\n',
    '国': 'g\n',
    '大': 'd\n',
    '天': 't\n',
    '太': 't\n',
    '奉': 'f\n',
    '学': 'x\n',
    '宁': 'n\n',
    '安': 'a\n',
    '宜': 'y\n',
    '家': 'j\n',
    '宿': 's\n',
    '富': 'f\n',
    '山': 's\n',
    '岳': 'y\n',
    '工': 'g\n',
    '巴': 'b\n',
    '市': 's\n',
    '常': 'c\n',
    '平': 'p\n',
    '广': 'g\n',
    '延': 'y\n',
    '彭': 'p\n',
    '徐': 'x\n',
    '忠': 'z\n',
    '忻': 'x\n',
    '慈': 'c\n',
    '扬': 'y\n',
    '拉': 'l\n',
    '教': 'j\n',
    '文': 'w\n',
    '新': 'x\n',
    '无': 'w\n',
    '昆': 'k\n',
    '春': 'c\n',
    '晋': 'j\n',
    '晶': 'j\n',
    '格': 'g\n',
    '检': 'j\n',
    '武': 'w\n',
    '毕': 'b\n',
    '民': 'm\n',
    '江': 'j\n',
    '沈': 's\n',
    '河': 'h\n',
    '法': 'f\n',
    '泰': 't\n',
    '洞': 'd\n',
    '济': 'j\n',
    '浙': 'z\n',
    '浦': 'p\n',
    '海': 'h\n',
    '消': 'x\n',
    '深': 's\n',
    '渝': 'y\n',
    '温': 'w\n',
    '湄': 'm\n',
    '湖': 'h\n',
    '湛': 'z\n',
    '滕': 't\n',
    '滨': 'b\n',
    '漯': 'l\n',
    '牡': 'm\n',
    '现': 'x\n',
    '珠': 'z\n',
    '瑞': 'r\n',
    '璧': 'b\n',
    '甘': 'g\n',
    '盐': 'y\n',
    '石': 's\n',
    '福': 'f\n',
    '科': 'k\n',
    '红': 'h\n',
    '经': 'j\n',
    '绵': 'm\n',
    '羊': 'y\n',
    '美': 'm\n',
    '联': 'l\n',
    '舟': 'z\n',
    '茂': 'm\n',
    '荆': 'j\n',
    '菏': 'g\n',
    '萍': 'p\n',
    '萧': 'x\n',
    '虹': 'h\n',
    '衡': 'h\n',
    '衢': 'q\n',
    '西': 'x\n',
    '解': 'j\n',
    '许': 'x\n',
    '讽': 'f\n',
    '证': 'z\n',
    '贵': 'g\n',
    '资': 'z\n',
    '赣': 'g\n',
    '辽': 'l\n',
    '遂': 's\n',
    '遵': 'z\n',
    '邵': 's\n',
    '郑': 'z\n',
    '鄞': 'y\n',
    '酉': 'y\n',
    '重': 'z\n',
    '金': 'j\n',
    '钱': 'q\n',
    '铜': 't\n',
    '长': 'c\n',
    '阳': 'y\n',
    '阿': 'a\n',
    '陕': 's\n',
    '青': 'q\n',
    '靖': 'j\n',
    '香': 'x\n',
    '高': 'g\n',
    '鹰': 'y\n',
    '黄': 'h\n',
    '黑': 'h\n',
    '黔': 'q',
}


SOURCES = (
    [
        ("rmrb", "人民日报", lambda d, o: downloadRMRB(d, o)),
        ("rmrbhwb", "人民日报海外版", lambda d, o: downloadRMRB_HWB(d, o)),
        ("fcyym", "讽刺与幽默", lambda d, o: downloadFcyym(d)),
        ("zgtdjzb", "中国铁道建筑报", lambda d, o: downloadZgtdjzb(d)),
        ("zgcsb", "中国城市报", lambda d, o: downloadZgcsb(d)),
    ]
    + [
        (
            source_id,
            name,
            lambda d, o, pub=pub, name=name, prefix=prefix: downloadChinaDaily(d, pub, name, prefix),
        )
        for source_id, pub, name, prefix in CHINADAILY_PUBLICATIONS
    ]
    + [
        ("jiefang", "解放日报", lambda d, o: downloadJiefangDaily(d)),
        ("whb", "文汇报", lambda d, o: downloadWenhui(d)),
        ("whxdx", "文汇新读写", lambda d, o: downloadWhxdx(d)),
        ("zgfnb", "中国妇女报", lambda d, o: downloadZgfnb(d)),
        ("jjrb", "经济日报", lambda d, o: downloadJingjiDaily(d)),
        ("jfjb", "解放军报", lambda d, o: downloadJfjbFamily(d, "解放军报", "jfjb")),
        ("zggfb", "中国国防报", lambda d, o: downloadJfjbFamily(d, "中国国防报", "zggfb")),
        ("bjnews", "新京报", lambda d, o: downloadBjnews(d)),
        ("kjrb", "科技日报", lambda d, o: downloadStdaily(d)),
    ]
    + [
        (
            code,
            name,
            lambda d, o, code=code, name=name, host=host: downloadBjd(d, code, name, host),
        )
        for code, name, host in BJD_PAPERS
    ]
    + [
        (
            code,
            name,
            lambda d, o, code=code, name=name, tpl=tpl: downloadAmucPaper(d, code, name, tpl),
        )
        for code, name, tpl in IMAGE_PAPERS
    ]
    + [
        (code.lower(), name, lambda d, o, code=code, name=name: downloadWeiboo(d, code, name))
        for code, name in WEIBOO_PUBLICATIONS
    ]
    + [
        (
            f"wj-{code.lower()}",
            f"世界日报（{name}）",
            lambda d, o, code=code, name=name: downloadWorldJournal(d, code, name),
        )
        for code, name in WORLDJOURNAL_EDITIONS
    ]
    + [
        (
            f"wj-{code.lower()}",
            f"世界周刊（{name}）",
            lambda d, o, code=code, name=name: downloadWorldJournal(d, code, name, "世界周刊"),
        )
        for code, name in WORLDJOURNAL_WEEKLIES
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, prefix=prefix, template=template: downloadListedEdition(
                d, name, prefix, lambda day: _template_url(template, day)
            ),
        )
        for code, name, prefix, template in LISTED_EDITIONS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, prefix=prefix, template=template, regex=regex, options=options: downloadNodeEdition(
                d, name, prefix, lambda day: _template_url(template, day), regex, **options
            ),
        )
        for code, name, prefix, template, regex, options in NODE_EDITIONS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, code=code, paper=paper: downloadXiancn(d, name, code, paper),
        )
        for code, name, paper in XIANCN_PAPERS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, code=code, paper=paper: downloadFznews(d, name, code, paper),
        )
        for code, name, paper in FZNEWS_PAPERS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, code=code, paper=paper, number=number: downloadHzdaily(
                d, name, code, paper, number
            ),
        )
        for code, name, paper, number in HZDAILY_PAPERS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, code=code, paper=paper: downloadYinchuan(d, name, code, paper),
        )
        for code, name, paper in YINCHUAN_PAPERS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, code=code, host=host, first=first: downloadHubei(
                d, name, code, host, first
            ),
        )
        for code, name, host, first in HUBEI_PAPERS
    ]
    + [
        (
            code,
            name,
            lambda d, o, name=name, prefix=prefix, template=template: downloadEpaperPaper(
                d, name, prefix, template
            ),
        )
        for code, name, prefix, template in EPAPER_PAPERS
    ]
    + [
        ("scrb", "四川日报", lambda d, o: downloadSichuanDaily(d)),
        ("ynrb", "云南日报", lambda d, o: downloadYunnanDaily(d)),
        ("zgwhb", "中国文化报", lambda d, o: downloadCcmedaily(d)),
        ("dzrb", "大众日报", lambda d, o: downloadDazhongDaily(d)),
        ("fzrb", "法治日报", lambda d, o: downloadFazhiDaily(d)),
        ("mrdx", "新华每日电讯", lambda d, o: downloadXinhuaTelegraph(d)),
        ("hxdsb", "华西都市报", lambda d, o: downloadHxdsb(d)),
        ("jjdb_sd", "经济导报", lambda d, o: downloadJjdbSd(d)),
        ("zgjjsb", "中国经济时报", lambda d, o: downloadJjsb(d)),
        ("scjjrb", "四川经济日报", lambda d, o: downloadScjjrb(d)),
        ("wzrb", "温州日报", lambda d, o: downloadWendu(d, "温州日报", "wzrb")),
        ("wzwb", "温州晚报", lambda d, o: downloadWendu(d, "温州晚报", "wzwb")),
        ("wzdsb", "温州都市报", lambda d, o: downloadWendu(d, "温州都市报", "wzdsb")),
        ("dtxw", "洞头新闻", lambda d, o: downloadWendu(d, "洞头新闻", "dtxw")),
        ("lhrb", "联合日报", lambda d, o: downloadLianheDaily(d)),
        ("xfrb", "消费日报", lambda d, o: downloadXfrb(d)),
        ("tkp", "大公报", lambda d, o: downloadWenweipo(d, "大公报", "tkp")),
        ("wwp", "香港文汇报", lambda d, o: downloadWenweipo(d, "香港文汇报", "wwp")),
        ("tkp_os", "大公报海外版", lambda d, o: downloadWenweipo(d, "大公报海外版", "tkp-os")),
        ("wwp_os", "文汇报海外版", lambda d, o: downloadWenweipo(d, "文汇报海外版", "wwp-os")),
        ("hkcd", "香港商报", lambda d, o: downloadHkcd(d)),
        ("amrb", "澳门日报", lambda d, o: downloadMacaodaily(d)),
        ("exmoo", "澳门力报", lambda d, o: downloadExmoo(d)),
        ("mdt", "澳門每日時報", lambda d, o: downloadMdt(d)),
        ("chengpou", "正報", lambda d, o: downloadChenpou(d)),
        ("ydn", "台湾青年日报", lambda d, o: downloadYdn(d)),
        ("xxcb", "潇湘晨报", lambda d, o: downloadXxcb(d)),
        ("cdsb", "成都商报", lambda d, o: downloadCdsb(d)),
        ("sxrb_sn", "陕西日报", lambda d, o: downloadSxrbSn(d)),
        ("szdaily", "shenzhenDaily", lambda d, o: downloadSzdaily(d)),
        ("dzrb_dz", "德州日报", lambda d, o: downloadDezhou(d)),
        ("harb_ha", "淮安日报", lambda d, o: downloadHuai(d)),
        ("jswmb", "精神文明报", lambda d, o: downloadJswmb(d)),
        ("zgzyyb", "中国中医药报", lambda d, o: downloadZgzyyb(d)),
        ("zhhz", "中华合作时报", lambda d, o: downloadBzPlatform(d, "中华合作时报", "zhhz", "http://szb.zh-hz.com")),
        ("zrzyb", "中国自然资源报", lambda d, o: downloadBzPlatform(d, "中国自然资源报", "zrzyb", "https://szb.iziran.net")),
        ("zzrsb", "中国组织人事报", lambda d, o: downloadZzrsb(d)),
        ("cannews", "中国航空报", lambda d, o: downloadCannews(d)),
        ("kpsb", "科普时报", lambda d, o: downloadKpsb(d)),
        ("cgpnews", "中国政府采购报", lambda d, o: downloadCgpnews(d)),
        ("hsrb_hs", "黄石日报", lambda d, o: downloadHashFlipbook(d, "黄石日报", "hsrb_hs", "http://epaper.6537777.com/hsrb/")),
        ("dcwb", "东楚晚报", lambda d, o: downloadHashFlipbook(d, "东楚晚报", "dcwb", "http://epaper.6537777.com/dcwb/")),
        ("cenews", "中国环境报", lambda d, o: downloadHashFlipbook(d, "中国环境报", "cenews", "http://epaper.cenews.com.cn/")),
        ("gyrb_gy", "贵阳日报", lambda d, o: downloadGuiyang(d, "贵阳日报", "gyrb_gy", "rb.gywb.cn", "gyrb")),
        ("gywb", "贵阳晚报", lambda d, o: downloadGuiyang(d, "贵阳晚报", "gywb", "wb.gywb.cn", "gywb")),
        ("zgdyb", "中国电影报", lambda d, o: downloadZgdyb(d)),
        ("jydb", "教育导报", lambda d, o: downloadJydb(d)),
        ("zgxfz", "中国消费者报", lambda d, o: downloadZgxfz(d)),
        ("jjckb", "经济参考报", lambda d, o: downloadJjckb(d)),
        ("cnpharm", "中国医药报", lambda d, o: downloadCnpharm(d)),
        ("qxb", "中国气象报", lambda d, o: downloadQxb(d)),
        ("jjjcb", "中国纪检监察报", lambda d, o: downloadJjjcb(d)),
        ("ccrb", "长春日报", lambda d, o: downloadCcrb(d)),
        ("ccwb_cc", "长春晚报", lambda d, o: downloadCcwb(d)),
        ("hdrb", "邯郸日报", lambda d, o: downloadInsecureNodeEdition(d, "邯郸日报", "hdrb", "https://szb.handannews.com.cn/rbpaper/pc/layout/{stamp}/node_01.html")),
        ("hdwb", "邯郸晚报", lambda d, o: downloadInsecureNodeEdition(d, "邯郸晚报", "hdwb", "https://szb.handannews.com.cn/wbpaper/pc/layout/{stamp}/node_01.html")),
        ("cdrb", "成都日报", lambda d, o: downloadCdrb(d)),
        ("jndsb", "江南都市报", lambda d, o: downloadJndsb(d)),
        ("jxfzb", "新法治报", lambda d, o: downloadJxfzb(d)),
        ("hrb", "哈尔滨日报", lambda d, o: downloadHarbinDaily(d)),
        ("xwb", "新晚报", lambda d, o: downloadXwb(d)),
        ("bjsb", "北京商报", lambda d, o: downloadBbt(d)),
        ("cswb_cs", "长沙晚报", lambda d, o: downloadChangshaEvening(d)),
        ("wlmqwb", "乌鲁木齐晚报", lambda d, o: downloadWulumuqiEvening(d)),
        ("xmrb", "厦门日报", lambda d, o: downloadXmrb(d)),
        ("xmwb_xm", "厦门晚报", lambda d, o: downloadXmwb(d)),
        ("syzk", "COMMONTALK WEEKLY", lambda d, o: downloadCommonTalk(d)),
        ("dlrb_dl", "大连日报", lambda d, o: downloadDalianDaily(d)),
        ("xmzk", "新民周刊", lambda d, o: downloadXmzk(d)),
        ("jtzk", "新民晚报-家庭周刊", lambda d, o: downloadJtzk(d)),
        ("zmdrb", "驻马店日报", lambda d, o: downloadZmdrb(d)),
        ("cqrb", "重庆日报", lambda d, o: downloadCqrb(d)),
        ("nyrb", "农民日报", lambda d, o: downloadNyrb(d)),
        ("zgyjglb", "中国应急管理报", lambda d, o: downloadAqsc(d)),
        ("jkb", "健康报", lambda d, o: downloadJkb(d)),
        ("lnjkb", "老年健康报", lambda d, o: downloadJkbPaper(d, "老年健康报", "lnjkb", "jkwz")),
        ("xsjkb", "学生健康报", lambda d, o: downloadJkbPaper(d, "学生健康报", "xsjkb", "xsjkb")),
        ("zhgssb", "中华工商时报", lambda d, o: downloadCbt(d)),
        ("xxsb", "学习时报", lambda d, o: downloadStudytimes(d)),
        ("mzyfz", "民主与法制时报", lambda d, o: downloadMzyfz(d)),
        ("zgladb", "中国劳动保障报", lambda d, o: downloadClssn(d)),
        ("zyhyb", "中国远洋海运报", lambda d, o: downloadCosco(d)),
        ("mzb", "中国民族报", lambda d, o: downloadReaderIp(d, "中国民族报", "mzb", "https://www.mzb.com.cn", "epaper")),
        ("hscb", "华声晨报", lambda d, o: downloadHscb(d)),
        ("tzwb_zmd", "天中晚报", lambda d, o: downloadTzwbZmd(d)),
        ("jnrb_jn", "济宁日报", lambda d, o: downloadJnrb(d)),
        ("hbqn", "河北青年报", lambda d, o: downloadHbqn(d)),
        ("zgsb", "中国商报", lambda d, o: downloadZgsb(d)),
        ("zscqb", "中国知识产权报", lambda d, o: downloadZscqb(d)),
        ("zgxxb", "中国信息报", lambda d, o: downloadZgxxb(d)),
        ("rmzxb", "人民政协报", lambda d, o: downloadRmzxb(d)),
        ("cnfund", "中国基金报", lambda d, o: downloadChnfund(d)),
        ("qnb", "青年报", lambda d, o: downloadQnb(d)),
        ("shxwcb", "新闻晨报", lambda d, o: downloadShxwcb(d)),
        ("dfsports", "东方体育日报", lambda d, o: downloadDfsports(d)),
        ("pudong", "浦东时报", lambda d, o: downloadPudong(d)),
        ("ybrb", "延边日报", lambda d, o: downloadYbrb(d)),
        ("jsgrb", "江苏工人报", lambda d, o: downloadJsgWorker(d)),
        ("jsjyb", "江苏教育报", lambda d, o: downloadJsEducation(d)),
        ("wjrb", "吴江日报", lambda d, o: downloadWujiangDaily(d)),
        ("sqrb", "宿迁日报", lambda d, o: downloadSuqianDaily(d)),
        ("jyrb", "江阴日报", lambda d, o: downloadJiangyinDaily(d)),
        ("hmrb", "海门日报", lambda d, o: downloadHaimenDaily(d)),
        ("dtdaily", "东台日报", lambda d, o: downloadDongtaiDaily(d)),
        ("dyrb_dy", "丹阳日报", lambda d, o: downloadDanyangDaily(d)),
        ("csrb", "常熟日报", lambda d, o: downloadChangshuDaily(d)),
        ("wujin", "武进日报", lambda d, o: downloadWujinDaily(d)),
        ("zgkxb", "中国科学报", lambda d, o: downloadZgkxb(d)),
        ("yxkxb", "医学科学报", lambda d, o: downloadYxkxb(d)),
        ("cmrnn", "中国市场监管报", lambda d, o: downloadCmrnn(d)),
        ("qbrb", "侨报日报", lambda d, o: downloadQbrb(d)),
        ("mxtzb", "美西电子报", lambda d, o: downloadUschinapress(d)),
        ("zgxw", "中国新闻", lambda d, o: downloadZgxw(d)),
        ("zgyz", "中国邮政报", lambda d, o: downloadZgyz(d)),
        ("zgsyb", "中国石油报", lambda d, o: downloadZgsyb(d)),
        ("zgshb", "中国石化报", lambda d, o: downloadSinopec(d)),
        ("zgjyb", "中国教育报", lambda d, o: downloadZgjyb(d)),
        ("zgshb_sh", "中国社会报", lambda d, o: downloadShehui(d)),
        ("xxsb_gz", "信息时报", lambda d, o: downloadXxsb(d)),
        ("thai", "太行日报", lambda d, o: downloadThai(d)),
        ("llrb", "吕梁日报", lambda d, o: downloadLuliang(d, "xyllrb", "吕梁日报", "llrb")),
        ("llwb", "吕梁晚报", lambda d, o: downloadLuliang(d, "xyllwb", "吕梁晚报", "llwb")),
        ("eeds", "鄂尔多斯日报", lambda d, o: downloadEeds(d)),
        ("bdcb", "半岛晨报", lambda d, o: downloadBdcb(d)),
        ("wzrb_gx", "梧州日报", lambda d, o: downloadWuzhou(d)),
        ("bzb", "亳州晚报", lambda d, o: downloadBzb(d)),
        ("jjrb_jiu", "九江日报", lambda d, o: downloadJjrb(d)),
        ("xyrb_jx", "新余日报", lambda d, o: downloadXyrbJx(d)),
        ("fzrb_jx", "抚州日报", lambda d, o: downloadFzrb(d)),
        ("zgrb", "自贡日报", lambda d, o: downloadZigong(d)),
        ("jgsb", "井冈山报", lambda d, o: downloadJgsb(d)),
        ("fyrb", "阜阳日报", lambda d, o: downloadFuyang(d, "fyrb", "阜阳日报", "fyrb")),
        ("yzwb_fy", "颍州晚报", lambda d, o: downloadFuyang(d, "yzwb", "颍州晚报", "yzwb_fy")),
        ("hsb", "华商报", lambda d, o: downloadHsb(d)),
        ("mzrb_mz", "梅州日报", lambda d, o: downloadMzrb(d)),
        ("czrb_hun", "郴州日报", lambda d, o: downloadChenzhou(d)),
        ("zjb_zuo", "左江日报", lambda d, o: downloadZuojiang(d)),
        ("hsrb_heng", "衡水日报", lambda d, o: downloadHengshui(d, "hengsrb", "衡水日报", "hsrb_hs")),
        ("hswb_heng", "衡水晚报", lambda d, o: downloadHengshui(d, "hengswb", "衡水晚报", "hswb_hs")),
        ("bynerb", "巴彦淖尔日报", lambda d, o: downloadBayannaoer(d, "bynerb", "巴彦淖尔日报", "bynerb")),
        ("bynewb", "巴彦淖尔晚报", lambda d, o: downloadBayannaoer(d, "bynewb", "巴彦淖尔晚报", "bynewb")),
        ("qqhrrb", "齐齐哈尔日报", lambda d, o: downloadQqhr(d, 15, "齐齐哈尔日报", "qqhrrb")),
        ("qqhrwb", "鹤城晚报", lambda d, o: downloadQqhr(d, 16, "鹤城晚报", "qqhrwb")),
        ("aqrb", "安庆日报", lambda d, o: downloadAnqing(d, 1, "aqrb", "安庆日报", "aqrb")),
        ("aqwb", "安庆晚报", lambda d, o: downloadAnqing(d, 2, "aqwb", "安庆晚报", "aqwb")),
        ("lyrb_ly", "洛阳日报", lambda d, o: downloadLuoyang(d)),
        ("yiyang", "益阳日报", lambda d, o: downloadYiyang(d)),
        ("cdrb_cd", "常德日报", lambda d, o: downloadChangde(d, "cdrb", "常德日报", "cdrb_cd")),
        ("cdwb_cd", "常德晚报", lambda d, o: downloadChangde(d, "cdwb", "常德晚报", "cdwb_cd")),
        ("byrb_by", "白银日报", lambda d, o: downloadBaiyin(d)),
        ("qdnrb", "黔东南日报", lambda d, o: downloadQdnrb(d)),
        ("glb_qh", "果洛报", lambda d, o: downloadGlrb(d)),
        ("yzrb_yong", "永州日报", lambda d, o: downloadYongzhou(d)),
        ("jqrb", "酒泉日报", lambda d, o: downloadJiuquan(d)),
        ("fzrb_hn", "湖南法治报", lambda d, o: downloadVoc(d, "fzzb", "湖南法治报", "fzrb_hn")),
        ("dxcb", "大湘菜报", lambda d, o: downloadVoc(d, "dxcb", "大湘菜报", "dxcb")),
        ("dzwsb", "大众卫生报", lambda d, o: downloadVoc(d, "dzwsb", "大众卫生报", "dzwsb")),
        ("kjxb", "科教新报", lambda d, o: downloadVoc(d, "kjxb", "科教新报", "kjxb")),
        ("voc", "三湘都市报", lambda d, o: downloadVoc(d, "sxdsb", "三湘都市报", "voc")),
        ("wcb", "文萃报", lambda d, o: downloadVoc(d, "wcb", "文萃报", "wcb")),
        ("rysb", "乳业时报", lambda d, o: downloadRysb(d)),
        ("rmga", "人民公安报", lambda d, o: downloadCpd(d, "rmga", "人民公安报", "rmga")),
        ("jtaqzk", "交通安全周刊", lambda d, o: downloadCpd(d, "jtaqzk", "交通安全周刊", "jtaqzk")),
        ("rmfyb", "人民法院报", lambda d, o: downloadRmfyb(d)),
        ("zjrb", "浙江日报", lambda d, o: downloadZhejiangDaily(d)),
        ("tarb", "泰安日报", lambda d, o: downloadTaianDaily(d)),
        ("bjmtgnews", "京西时报", lambda d, o: downloadJingxiTimes(d)),
        ("cnstock", "上海证券报", lambda d, o: downloadCnstock(d)),
        ("hunanrb", "湖南日报", lambda d, o: downloadHunanDaily(d)),
        ("xzrb", "西藏日报", lambda d, o: downloadTibetDaily(d)),
        ("xmwb", "新民晚报", lambda d, o: downloadXinmin(d)),
        ("grrb", "工人日报", lambda d, o: downloadWorkerDaily(d)),
        ("jxrb", "江西日报", lambda d, o: downloadJiangxiDaily(d)),
        ("gxrb", "广西日报", lambda d, o: downloadGuangxiDaily(d)),
        ("ngzb", "南国早报", lambda d, o: downloadGxrbFamily(d, "南国早报", "ngzb")),
        ("ddshb", "当代生活报", lambda d, o: downloadGxrbFamily(d, "当代生活报", "ddshb")),
        ("ngjb", "南国今报", lambda d, o: downloadGxrbFamily(d, "南国今报", "ngjb")),
        ("ngcb", "南国城报", lambda d, o: downloadGxrbFamily(d, "南国城报", "ngcb")),
        ("glrb", "桂林日报", lambda d, o: downloadGuilinDaily(d)),
        ("glwb", "桂林晚报", lambda d, o: downloadGuilinEvening(d)),
        ("xnwb", "西宁晚报", lambda d, o: downloadXiningEvening(d)),
        ("zgysb", "中国艺术报", lambda d, o: downloadZgysb(d)),
        ("zgmhb", "中国民航报", lambda d, o: downloadCaac(d)),
        ("cnfood", "中国食品报", lambda d, o: downloadCnfood(d)),
        ("rmydb", "人民邮电", lambda d, o: downloadRmydb(d)),
        ("zmdxw", "中煤地质报", lambda d, o: downloadZmdxw(d)),
        ("sxrb", "山西日报", lambda d, o: downloadShanxiDaily(d)),
        ("wfrb_wf", "潍坊日报", lambda d, o: downloadWeifangDaily(d)),
        ("tsrb_ts", "天水日报", lambda d, o: downloadTianshuiDaily(d)),
        ("ylrb_yl", "伊犁日报", lambda d, o: downloadYiliDaily(d)),
        ("wfwb_wf", "潍坊晚报", lambda d, o: downloadWeifangEvening(d)),
        ("sxwb", "山西晚报", lambda d, o: downloadShanxiEvening(d)),
        ("wushan", "巫山报", lambda d, o: downloadCqliving(d, "巫山报", "wushan", "2")),
        ("gyrb_sc", "广元日报", lambda d, o: downloadGyrm(d)),
        ("bzrb_sc", "巴中日报", lambda d, o: downloadBzrb(d)),
        ("masrb", "马鞍山日报", lambda d, o: downloadMasrb(d)),
        ("wjwb", "皖江晚报", lambda d, o: downloadWjwb(d)),
        ("xywb", "浔阳晚报", lambda d, o: downloadXywb(d)),
        ("kfrb", "开封日报", lambda d, o: downloadKfrb(d)),
        ("blwb", "汴梁晚报", lambda d, o: downloadBlwb(d)),
        ("jjwb_jx", "经济晚报", lambda d, o: downloadCnjjwb(d)),
        ("bdrb_bd", "保定日报", lambda d, o: downloadBaoding(d, "保定日报", 1)),
        ("bdwb_bd", "保定晚报", lambda d, o: downloadBaoding(d, "保定晚报", 2)),
        ("szrb_sui", "随州日报", lambda d, o: downloadSuizhou(d)),
        ("bnrb", "巴南日报", lambda d, o: downloadCqliving(d, "巴南日报", "bnrb", "34")),
        ("ddk", "大渡口", lambda d, o: downloadCqliving(d, "大渡口", "ddk", "39")),
        ("csrb_cq", "长寿日报", lambda d, o: downloadCqliving(d, "长寿日报", "csrb_cq", "6")),
        ("wldsb", "武陵都市报", lambda d, o: downloadCqliving(d, "武陵都市报", "wldsb", "26")),
        ("fdrb", "丰都日报", lambda d, o: downloadCqliving(d, "丰都日报", "fdrb", "31")),
        ("bbb", "北碚报", lambda d, o: downloadCqliving(d, "北碚报", "bbb", "15", CQLIVING_EX_API, ".html")),
        ("jlb", "九龙报", lambda d, o: downloadCqliving(d, "九龙报", "jlb", "33")),
        ("rcb", "荣昌报", lambda d, o: downloadRcb(d)),
        ("csgyb", "慈善公益报", lambda d, o: downloadCsgyb(d)),
        ("zgxmsyb", "中国畜牧兽医报", lambda d, o: downloadXmb(d)),
        ("zgzlb", "中国质量报", lambda d, o: downloadZgzlb(d)),
        ("nshw", "中国农村信用合作报", lambda d, o: downloadNshw(d)),
        ("cgp_ip", "中国政府采购报", lambda d, o: downloadCgpIp(d)),
        ("cjb_ip", "中国财经报", lambda d, o: downloadCjbIp(d)),
        ("qiushi", "求是", lambda d, o: downloadQs(d)),
        ("yyb_cn", "中国渔业报", lambda d, o: downloadYyb(d)),
        ("ntrb", "南通日报", lambda d, o: downloadNtrb(d)),
        ("jhwb", "江海晚报", lambda d, o: downloadJhwb(d)),
        ("swrb", "汕尾日报", lambda d, o: downloadShanweiDaily(d)),
        ("zgzqb", "中国证券报", lambda d, o: downloadZgzqb(d)),
        ("whrb", "威海日报", lambda d, o: downloadWhrb(d)),
        ("ncrb_sc", "南充日报", lambda d, o: downloadNanchongDaily(d)),
        ("ncwb_sc", "南充晚报", lambda d, o: downloadNanchongEvening(d)),
        ("ybrb_yb", "宜宾日报", lambda d, o: downloadYbrb(d)),
        ("dyrb_sc", "德阳日报", lambda d, o: downloadDeyangDaily(d)),
        ("jinanrb", "济南日报", lambda d, o: downloadJnsbFamily(d, "济南日报", "jnrb", "jinanrb")),
        ("jinansb", "济南时报", lambda d, o: downloadJnsbFamily(d, "济南时报", "jnsb", "jinansb")),
        ("ddjkb", "当代健康报", lambda d, o: downloadJnsbFamily(d, "当代健康报", "ddjkb", "ddjkb")),
        ("rkjkb", "人口健康报", lambda d, o: downloadJnsbFamily(d, "人口健康报", "rkjkb", "rkjkb")),
        ("hcwb", "河池日报", lambda d, o: downloadBzPlatform(d, "河池日报", "hcwb", "http://szbh5.hcwang.cn")),
        ("zgkyb", "中国矿业报", lambda d, o: downloadBzPlatform(d, "中国矿业报", "zgkyb", "https://szb.zgkyb.com")),
        ("zgnz", "中国农资", lambda d, o: downloadBzPlatform(d, "中国农资", "zgnz", "http://szb.zh-hz.com", 2)),
        ("ccwb", "春城晚报", lambda d, o: downloadChunchengEvening(d)),
        ("nmgfzb", "内蒙古法制报", lambda d, o: downloadNmgfzb(d)),
        ("sxqnb", "山西青年报", lambda d, o: downloadSxqnb(d)),
        ("scfzb", "四川法治报", lambda d, o: downloadSichuanLegalDaily(d)),
        ("ht", "Hindustan Times", lambda d, o: downloadHT(d)),
        ("ttindia", "Telegraph India", lambda d, o: downloadTTIndia(d)),
        ("gjdb", "各界导报", lambda d, o: downloadGjdb(d)),
        ("fzshb", "贵州法治报", lambda d, o: downloadFzshb(d)),
        ("mzsb", "民族时报", lambda d, o: downloadMzsb(d)),
        ("dzxqb", "滇中新区报", lambda d, o: downloadDzxqb(d)),
        ("ynlnb", "云南老年报", lambda d, o: downloadYnlnb(d)),
        ("scgrrb", "四川工人日报", lambda d, o: downloadScgrrb(d)),
        ("sxworker", "陕西工人报", lambda d, o: downloadSxworker(d)),
        ("bzrb", "滨州日报", lambda d, o: downloadBzrb(d)),
        ("gdkjb", "广东科技报", lambda d, o: downloadGdkjb(d)),
        ("nd", "南方都市报", lambda d, o: downloadNandu(d)),
        ("hhhtrb", "呼和浩特日报", lambda d, o: downloadHhhtrb(d)),
        ("hkrb", "海口日报", lambda d, o: downloadHkrb(d)),
        ("hgrb", "黄冈日报", lambda d, o: downloadHgrb(d)),
        ("jzrb_hb", "荆州日报", lambda d, o: downloadJzrbHb(d)),
        ("jzwb_hb", "荆州晚报", lambda d, o: downloadJzwbHb(d)),
        ("syrb_sy", "十堰日报", lambda d, o: downloadShiyanDaily(d)),
        ("sywb_sy", "十堰晚报", lambda d, o: downloadShiyanEvening(d)),
        ("xjrb", "新疆日报", lambda d, o: downloadXjrb(d)),
    ]
)
SOURCES = tuple(sorted(
    SOURCES,
    key=lambda entry: (
        PROVINCE_ORDER.index(SOURCE_PROVINCES.get(entry[0], "海外")),
        PINYIN_INITIALS.get(entry[1][0], "z"),
    ),
))


def parseSourceList(value):
    codes = [code for code, _, _ in SOURCES]
    result = []
    for item in re.split(r"[,，]", value):
        item = item.strip()
        if item == "all":
            result.extend(codes)
        elif item in codes:
            result.append(item)
        else:
            raise argparse.ArgumentTypeError(
                f"无效来源: {item}（可选: {', '.join(codes)} 或 all）"
            )
    return result


def _display_width(text):
    return sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def menuLines(entries, terminal_width=80):
    """把菜单条目按列优先排成多列（每列宽度独立），列数随终端宽度自动调整。"""
    if not entries:
        return []
    narrowest = min(_display_width(entry) for entry in entries) + 2
    max_columns = max(1, min(len(entries), terminal_width // narrowest))
    for columns in range(max_columns, 0, -1):
        rows = -(-len(entries) // columns)
        widths = [
            max((_display_width(entry) for entry in entries[column * rows:(column + 1) * rows]), default=0) + 2
            for column in range(columns)
        ]
        if columns > 1 and sum(widths) > terminal_width:
            continue
        lines = []
        for row in range(rows):
            line = ""
            for column in range(columns):
                index = column * rows + row
                if index >= len(entries):
                    continue
                entry = entries[index]
                line += entry + " " * (widths[column] - _display_width(entry))
            lines.append(line.rstrip())
        return lines
    return []


def printSourceMenu():
    """按省份/直辖市分区打印菜单。"""
    width = shutil.get_terminal_size().columns
    grouped = {}
    for index, (code, label, _) in enumerate(SOURCES, 1):
        province = SOURCE_PROVINCES.get(code, "海外")
        grouped.setdefault(province, []).append(f"{index}) {label}（{code}）")
    for province in PROVINCE_ORDER:
        entries = grouped.get(province)
        if not entries:
            continue
        header = f"【{province}】"
        print(header + "─" * max(10, width - _display_width(header)))
        for line in menuLines(entries, width):
            print("  " + line)
    print("【全部】")
    print("  0) 全部")


def selectSources(requested):
    """requested: --source 解析出的列表；为空时在终端打印菜单。"""
    all_codes = [code for code, _, _ in SOURCES]
    if requested:
        selected = {code for group in requested for code in group}
    elif sys.stdin.isatty():
        print("请选择要下载的报纸：")
        printSourceMenu()
        raw = input("输入编号（逗号分隔可多选，支持 n-m 区间，直接回车或 0 表示全部）：").strip()
        if not raw or raw == "0":
            selected = set(all_codes)
        else:
            selected = set()
            for token in re.split(r"[,，\s]+", raw):
                if not token:
                    continue
                if token == "0":
                    selected = set(all_codes)
                    break
                span = re.fullmatch(r"(\d+)-(\d+)", token)
                if span:
                    start, end = sorted((int(span.group(1)), int(span.group(2))))
                    if not 1 <= start <= end <= len(SOURCES):
                        raise SystemExit(f"无效区间: {token}")
                    selected.update(SOURCES[number - 1][0] for number in range(start, end + 1))
                elif token.isdigit() and 1 <= int(token) <= len(SOURCES):
                    selected.add(SOURCES[int(token) - 1][0])
                elif token in all_codes:
                    selected.add(token)
                else:
                    raise SystemExit(f"无效选择: {token}")
            if not selected:
                selected = set(all_codes)
    else:
        selected = set(all_codes)
    return [entry for entry in SOURCES if entry[0] in selected]


PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
DOMESTIC_SOURCES = {"rmrb", "rmrbhwb", "xptb", "hongkouweekly", "fxdzb", "yongchuanwang", "zzxw", "wlrb", "wsb_2", "xdjtb", "voc", "hyqss", "szb_7", "chinateacher", "yqb", "smnews", "ahscb_2", "zzwb", "cnepaper", "szb_6", "chinatradenews", "zqrb", "dianzibao", "szb", "ribao", "wanbao", "szb_2", "szb_3", "rb", "01ny", "01ny_2", "01ny_3", "pdsxww", "pdsxww_2", "szb_4", "szb_5", "zgsyb_2", "zjfzb", "msb", "zjlnb", "daily", "qjwb", "jnyb", "zjjyb", "zjfzb_2", "xyjb", "dzb", "jyb", "222", "zjwb_2", "news", "zyrb_2", "bsrb", "geermurb", "gongyishibao", "222_2", "fcyym", "zgtdjzb", "zgcsb", "jiefang", "jjrb", "qdrb", "hljrb", "jfjb", "zggfb", "bjnews", "bjrb", "bjwb", "fzxb", "bjsb", "bjqn", "kjrb", "gmrb", "zhdsb", "wzb", "zqb", "tjrb", "jwb", "nmgrb", "bfxb", "hhhtrb", "hkrb", "harb", "harb_ha", "hnrb", "ahrb", "gzrb", "gyrb_gy", "gywb", "hbrb", "jlrb", "nxrb", "yinchuanrb", "yinchuanwb", "qhrb", "sxrb", "sxrb_sn", "xarb", "xawb", "csjjdb", "xdbjb", "nfrb", "nd", "hbrb_hb", "ctdsb", "ncxb", "xyrb", "sxrb_3", "sxsb", "esrb", "hgrb", "jzrb_hb", "hsrb_hs", "dcwb", "yicai", "btrb", "gzdaily", "nfgb", "scrb", "ynrb", "zgwhb", "lnrb", "xhrb", "dzrb", "dzrb_dz", "lcrb", "lcwb", "mrdx", "gsrb", "fjrb", "hxdsb_fj", "fjwsb", "jjjjb", "hssb", "fzrb_fz", "fzwb", "zglyb", "jcrb", "ycwb", "yzwb", "hxdsb", "cnstock", "xmwb", "grrb", "hunanrb", "xxcb", "qdwb", "qdzb", "ngdsb", "xhdsb", "xxxb", "nxfzb", "fzb_ah", "jhsb", "ahsb", "jxrb", "gxrb", "xzrb", "zhdaily", "zjwb", "ncb", "mzsb", "lnb", "dyrb", "cxrb", "dtrb", "hhrb", "hywb", "czrb", "sdwb", "smrb", "ssrb", "sznews_sz", "tyrb", "tywb", "yqrb", "yqwb", "ggrb", "jrdz", "qdh", "qzrb", "qzwb", "dnzb", "qzwb_qz", "qzsb", "bjrb_bj", "snrb", "mzrb", "yyb", "zgtyb", "dfcxb", "hsrb", "lyb", "ncrb", "tzrb", "zywb", "syrb", "sywb", "dftobacco", "psrb", "jjrb_jj", "tlrb", "bsb", "zzb", "wlb", "wsb", "xhb", "yzb", "gyrb", "stcn", "zgnyb", "wyb", "cfsn", "xyshjj", "zhgnj", "hnrbncb", "jrab", "jmrb", "jmwb", "jzrb", "gsjjrb", "cena", "xxrb", "hngrrb", "mm111", "yyrb", "cjxxb", "scgrrb", "sxworker", "bzrb", "gdkjb", "jb", "xcgbb", "xjrb", "qhzwb", "dhjkb", "dhmsb", "fydaily", "lssb", "jjdb_sd", "zgjjsb", "jxrb_zj", "jnwb", "zjrb", "zjgrrb", "tarb", "xwcb_gd", "xcrb", "xzrb_sx", "wzrb", "wzwb", "wzdsb", "dtxw", "lhrb", "xfrb", "hzdaily", "dskb", "mrsb", "tkp", "wwp", "tkp_os", "wwp_os", "hkcd", "amrb", "exmoo", "zgdyb", "jydb", "zgxfz", "jjckb", "cnpharm", "qxb", "zgsb", "zscqb", "zgxxb", "zgsyb", "zgshb", "zgjyb", "zgshb_sh", "zggyb", "cmrnn", "rmzxb", "zgxw", "zgtssb", "zgyz", "cnfund", "zgkxb", "yxkxb", "qnb", "shxwcb", "shfzb", "dfsports", "pudong", "ybrb", "zgcbb", "ctax", "qnzj", "zgggb", "tjb", "rmfyb", "zghjb", "hyrb", "xbfzb", "htrb", "gjlydsb", "yxrb", "gnrb", "fzsb", "pxrb", "hzrb", "mdwb", "ncwb", "yhcb", "ytrb", "altrb", "hainingrb", "xsrb", "nbrb", "nbwb", "xdjb", "jhrb", "jrwb", "dhb", "qjrb_cq", "hnrb_hn", "hhzb", "mnrb", "zzrb_zz", "qjrb", "szqb", "cqcb", "sxrb_2", "sxwb_2", "ycrb_yc", "lzwb", "mbrb", "lzrb_gx", "gzzrb", "trrb", "zyrb_gs", "nhwb", "hfrb", "hfwb", "jhcb", "chck", "nqnews", "czdaily", "dlrb", "ayrbs", "sqrb_hn", "lbnews", "nmgdlb", "jsjjb", "jsfzb", "jnsb", "xzrb_xz", "dscb", "czrb_hb", "hebirb", "zbrb", "zbwb", "ykrb", "cswb", "ytwb", "zzxb", "kmrb", "dssb", "scjjrb", "qhfzb", "lb", "gjdwb", "jjjcb", "jswmb", "cdm", "zgzyyb", "zzrsb", "cannews", "kpsb", "cgpnews", "cenews", "zhhz", "zrzyb", "zqbao", "ccrb", "cdrb", "cdsb", "jndsb", "jxfzb", "hrb", "cswb_cs", "wlmqwb", "xmrb", "xmwb_xm", "syzk", "dlrb_dl", "xmzk", "jtzk", "zmdrb", "tzwb_zmd", "jnrb_jn", "hbqn", "zgfnb", "cqrb", "cqsb", "nyrb", "zgyjglb", "jkb", "lnjkb", "xsjkb", "zhgssb", "xxsb", "ceic", "mzyfz", "zgladb", "rkb", "rmtd", "zyhyb", "mzb", "whb", "whxdx", "hscb", "ngzb", "ddshb", "ngjb", "ngcb", "bhrb", "hzrb_gx", "glrb", "glwb", "qlwb", "hcwb", "jinanrb", "jinansb", "ddjkb", "rkjkb", "shb", "lnrb_hlj", "hebxbqb", "abrb", "xnwb", "zgmhb", "cnfood", "rmydb", "zmdxw", "zgmdb", "tsgb", "lzxqb", "ntrb", "jhwb", "gzjyb", "fxb", "yzdsb", "yzwb_zy", "yzlnb", "czwb_hb", "whrb", "wzsb", "sxdsb", "szb_cq", "kmb", "lpb", "djb", "spbb", "byrb", "ljxq", "wushan", "bnrb", "ddk", "csrb_cq", "wldsb", "hcb", "fdrb", "bbb", "kzrb", "jlb", "rcb", "dzxqb", "ynlnb", "xtrb", "cdrb_hb", "bdrb_bd", "bdwb_bd", "jjwb", "gyrb_sc", "dqrb", "dqwb", "ccwb_cc", "yzwb_yz", "ymwb", "xss", "yinchao", "hrsk", "hdrb", "hdwb", "bzrb_sc", "zjrb_zj", "jjwb_zj", "djwb", "whrb_wuhu", "masrb", "wjwb", "zzwb_sd", "jjwb_jx", "zkrb", "zkwb", "srb", "xywb", "kfrb", "blwb", "szdaily", "gmxw", "lhxw", "mmwb", "szrb_sui", "xywb_xy", "eswb", "jzwb_hb", "syrb_sy", "sywb_sy", "szjy", "barb", "szrb_sui", "strb", "tqqnb", "swrb", "lzwb_gx", "zgkyb", "zgzqb", "yyb_cn", "zgysb", "zgzlb", "nshw", "zgnz", "qiushi", "cgp_ip", "cjb_ip", "rmga", "jtaqzk", "xxsb_gz", "xwb", "lfrb", "xzwb", "ycrb_yun", "ycwb_yun", "thai", "llrb", "llwb", "eeds", "bdcb", "rysb", "lnlnb", "tzrb_zj", "tzwb_tz", "lyrb", "zjjrb", "ztrb", "wzrb_gx", "hdrb_qh", "slrb", "hbrb_huaibei", "bzb", "jjrb_jiu", "xyrb_jx", "fzrb_jx", "jgsb", "fyrb", "yzwb_fy", "hsb", "ytrb_yt", "hxjb", "zzrb_hun", "lzrb_sc", "cjdsb", "mzrb_mz", "njrb_sc", "lcrb_lc", "qdnrb", "glb_qh", "yzrb_yong", "jqrb", "fzrb_hn", "dxcb", "dzwsb", "kjxb", "wcb", "czrb_hun", "zjb_zuo", "hsrb_heng", "hswb_heng", "tlrb_nm", "bynerb", "bynewb", "qqhrrb", "qqhrwb", "dxalrb", "zgrb", "zwrb", "aqrb", "aqwb", "czrb_chi", "lbwb", "ylrb_gx", "dxrb", "lyrb_ly", "yyrb", "yiyang", "zjrb_gd", "cdrb_cd", "cdwb_cd", "tcrb_tc", "hzrb_hz", "byrb_by", "bhwb", "klmyrb", "btl", "dhtjb", "xyrb_xy"}


async def main():
    parser = argparse.ArgumentParser(description="下载并合并指定日期的报纸 PDF")
    parser.add_argument("date", nargs="?", type=parse_date, help="日期：YYYYMMDD 或 YYYY-MM-DD，默认为今天")
    parser.add_argument("--source", "-s", action="append", type=parseSourceList, metavar="NAME",
                        help="只下载指定来源（可重复或逗号分隔），可选 all")
    parser.add_argument("--proxy", help="HTTP 代理地址，例如 http://127.0.0.1:7890；不指定时不使用代理（忽略环境变量）")
    parser.add_argument("--threads", "-t", type=positive_int, default=os.cpu_count() or 1, metavar="N",
                        help="并发下载线程数（默认 CPU 核数）；中国纪检监察报最多 3")
    args = parser.parse_args()
    global MAX_CONCURRENT_DOWNLOADS
    MAX_CONCURRENT_DOWNLOADS = args.threads
    d = args.date or datetime.date.today()
    # 忽略环境变量中的代理：只有显式 --proxy 才启用代理。
    for key in PROXY_ENV_KEYS:
        os.environ.pop(key, None)
    if args.proxy:
        os.environ["HTTP_PROXY"] = args.proxy
        os.environ["HTTPS_PROXY"] = args.proxy
    output_dir = f"{d.year:04}{d.month:02}{d.day:02}"
    succeeded = 0
    for code, name, download in selectSources(args.source):
        # 国内站点直连：临时移除代理环境变量，结束后恢复。
        saved_proxy = (
            {key: os.environ.pop(key) for key in PROXY_ENV_KEYS if key in os.environ}
            if code in DOMESTIC_SOURCES
            else {}
        )
        try:
            await download(d, output_dir)
            succeeded += 1
        except Exception as error:
            print(f"Failed to download {name}: {error}")
        finally:
            os.environ.update(saved_proxy)
    if not succeeded:
        raise SystemExit(1)


# http://paper.people.com.cn/rmrbhwb/pc/layout/202412/period.xml
# http://paper.people.com.cn/rmrb/pc/layout/202412/period.xml


# https://pypdf.readthedocs.io/en/stable/user/merging-pdfs.html



if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nShutting down...")
