import argparse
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


# http://paper.people.com.cn/rmrbhwb/pc/layout/202412/period.xml
# http://paper.people.com.cn/rmrb/pc/layout/202412/period.xml


# https://pypdf.readthedocs.io/en/stable/user/merging-pdfs.html



if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nShutting down...")
