use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use aes::Aes128;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use chrono::{Datelike, Local, NaiveDate};
use futures_util::future::{join_all, try_join_all};
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressFinish, ProgressStyle};
use lopdf::{Bookmark, Dictionary, Document, Object, ObjectId};
use reqwest::Client;
use scraper::{Html, Selector};
use serde_json::Value;
use tokio::{
    fs,
    io::{AsyncWriteExt, BufWriter},
    sync::Semaphore,
};
use url::Url;

const MAX_CONCURRENT_DOWNLOADS: usize = 16;
const DOWNLOAD_DIR: &str = "downloads";
const DOWNLOAD_WRITE_BUFFER_SIZE: usize = 64 * 1024;

// China Daily HK encrypts its e-paper API bodies with AES-128-CBC (zero
// padding). The key and IV are the fixed values embedded in the site's
// JavaScript bundle.
const CHINA_DAILY_ORIGIN: &str = "https://www.chinadailyhk.com";
const CHINA_DAILY_KEY: &[u8; 16] = b"xingyuxingyu1888";
const CHINA_DAILY_IV: &[u8; 16] = b"xingyukeji888888";
const CHINA_DAILY_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

fn china_daily_encrypt(plaintext: &[u8]) -> String {
    let padded_len = plaintext.len().div_ceil(16) * 16;
    let mut buffer = vec![0u8; padded_len];
    buffer[..plaintext.len()].copy_from_slice(plaintext);
    let encrypted = Aes128CbcEnc::new(CHINA_DAILY_KEY.into(), CHINA_DAILY_IV.into())
        .encrypt_padded_mut::<NoPadding>(&mut buffer, padded_len)
        .expect("zero-padded input is a whole number of AES blocks");
    BASE64.encode(encrypted)
}

fn china_daily_decrypt(encoded: &[u8]) -> Result<Vec<u8>> {
    let mut buffer = BASE64
        .decode(encoded)
        .context("base64-decoding the China Daily API response")?;
    if buffer.is_empty() || buffer.len() % 16 != 0 {
        bail!("China Daily API response is not a whole number of AES blocks");
    }
    let decrypted = Aes128CbcDec::new(CHINA_DAILY_KEY.into(), CHINA_DAILY_IV.into())
        .decrypt_padded_mut::<NoPadding>(&mut buffer)
        .map_err(|_| anyhow!("decrypting the China Daily API response"))?;
    let end = decrypted
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1);
    Ok(decrypted[..end].to_vec())
}

#[derive(Debug)]
struct PageLink {
    url: Url,
    title: String,
}

#[derive(Debug)]
struct PdfLink {
    url: Url,
    section_title: String,
    news_titles: Vec<String>,
}

fn page_links(base_url: &Url, html: &str) -> Result<Vec<PageLink>> {
    let selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid page-link selector: {error:?}"))?;
    let document = Html::parse_document(html);
    let mut pages = Vec::new();

    for anchor in document.select(&selector) {
        let element = anchor.value();
        let is_page_link = element.attr("id") == Some("pageLink")
            || element.classes().any(|class| class == "pageLink");
        if !is_page_link {
            continue;
        }

        let Some(href) = element.attr("href") else {
            continue;
        };
        let url = base_url
            .join(href)
            .with_context(|| format!("invalid page URL: {href}"))?;
        let extension = url.path().to_ascii_lowercase();
        if !(extension.ends_with(".htm") || extension.ends_with(".html")) {
            continue;
        }

        pages.push(PageLink {
            url,
            title: anchor.text().collect::<String>().trim().to_owned(),
        });
    }

    Ok(pages)
}

fn pdf_link(base_url: &Url, html: &str) -> Result<Url> {
    let selector = Selector::parse("a[download][href]")
        .map_err(|error| anyhow!("invalid PDF-link selector: {error:?}"))?;
    let document = Html::parse_document(html);

    for anchor in document.select(&selector) {
        if !anchor.text().collect::<String>().contains("PDF下载") {
            continue;
        }

        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let url = base_url
            .join(href)
            .with_context(|| format!("invalid PDF URL: {href}"))?;
        if url.path().to_ascii_lowercase().ends_with(".pdf") {
            return Ok(url);
        }
    }

    bail!("PDF下载 link not found on {base_url}")
}

fn news_titles(html: &str) -> Result<Vec<String>> {
    let selector = Selector::parse(".news .news-list a")
        .map_err(|error| anyhow!("invalid news-title selector: {error:?}"))?;
    let document = Html::parse_document(html);

    Ok(document
        .select(&selector)
        .map(|anchor| {
            anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|title| !title.is_empty())
        .collect())
}

async fn pdf_urls_for_date(client: &Client, url: Url) -> Result<Vec<PdfLink>> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("requesting edition page {url}"))?
        .error_for_status()
        .with_context(|| format!("edition page returned an error: {url}"))?;
    let html = response.text().await?;
    let pages = page_links(&url, &html)?;
    if pages.is_empty() {
        bail!("no page links found on {url}");
    }

    let requests = pages.into_iter().map(|page| {
        let client = client.clone();
        async move {
            let response = client
                .get(page.url.clone())
                .send()
                .await
                .with_context(|| format!("requesting {}", page.url))?
                .error_for_status()
                .with_context(|| format!("page returned an error: {}", page.url))?;
            let html = response.text().await?;
            let pdf_url = pdf_link(&page.url, &html)?;
            let titles = news_titles(&html)?;
            println!("{} {}", page.title, pdf_url);
            Ok::<PdfLink, anyhow::Error>(PdfLink {
                url: pdf_url,
                section_title: page.title,
                news_titles: titles,
            })
        }
    });

    try_join_all(requests).await
}

fn filename_from_url(url: &Url) -> Result<String> {
    let filename = url
        .path_segments()
        .and_then(|segments| segments.filter(|segment| !segment.is_empty()).next_back())
        .context("URL has no filename")?;
    let filename = if filename.to_ascii_lowercase().ends_with(".pdf") {
        filename.to_owned()
    } else {
        format!("{filename}.pdf")
    };
    Ok(filename)
}

const PROGRESS_REFRESH_HZ: u8 = 10;
const SPINNER_TICK_INTERVAL: Duration = Duration::from_millis(120);

struct DownloadProgress {
    multi: MultiProgress,
    overall: ProgressBar,
    bar_style: ProgressStyle,
    spinner_style: ProgressStyle,
}

impl DownloadProgress {
    fn new(total_files: u64, draw_target: ProgressDrawTarget) -> Result<Self> {
        let multi = MultiProgress::with_draw_target(draw_target);
        let overall_style = ProgressStyle::with_template(
            "{spinner:.green} {msg} [{wide_bar:.green/white}] {pos}/{len}",
        )?;
        let bar_style = ProgressStyle::with_template(
            "  {msg:<40} [{wide_bar:.cyan/blue}] {bytes:>10}/{total_bytes:<10}",
        )?;
        let spinner_style =
            ProgressStyle::with_template("  {spinner:.green} {msg:<40} {bytes:>10}")?;

        let overall = ProgressBar::with_draw_target(Some(total_files), ProgressDrawTarget::hidden())
            .with_style(overall_style)
            .with_finish(ProgressFinish::AndClear);
        overall.set_message("Downloading PDFs");
        let overall = multi.add(overall);
        overall.tick();
        overall.enable_steady_tick(SPINNER_TICK_INTERVAL);

        Ok(Self {
            multi,
            overall,
            bar_style,
            spinner_style,
        })
    }

    fn start_file(&self, filename: &str, content_length: Option<u64>) -> ManagedProgressBar<'_> {
        let style = match content_length {
            Some(_) => self.bar_style.clone(),
            None => self.spinner_style.clone(),
        };
        let bar = ProgressBar::with_draw_target(content_length, ProgressDrawTarget::hidden())
            .with_style(style)
            .with_finish(ProgressFinish::AndClear);
        bar.set_message(filename.to_owned());
        let bar = self.multi.add(bar);
        bar.tick();
        if content_length.is_none() {
            bar.enable_steady_tick(SPINNER_TICK_INTERVAL);
        }
        ManagedProgressBar {
            multi: &self.multi,
            bar,
        }
    }
}

impl Drop for DownloadProgress {
    fn drop(&mut self) {
        self.overall.disable_steady_tick();
        self.overall.finish_and_clear();
        self.multi.remove(&self.overall);
        let _ = self.multi.clear();
    }
}

struct ManagedProgressBar<'a> {
    multi: &'a MultiProgress,
    bar: ProgressBar,
}

impl Drop for ManagedProgressBar<'_> {
    fn drop(&mut self) {
        self.bar.disable_steady_tick();
        self.bar.finish_and_clear();
        self.multi.remove(&self.bar);
    }
}

async fn download_pdf(
    client: Client,
    link: PdfLink,
    output_dir: PathBuf,
    semaphore: Arc<Semaphore>,
    progress: Arc<DownloadProgress>,
) -> Result<(String, Vec<String>, PathBuf)> {
    let _permit = semaphore.acquire_owned().await?;
    let result = download_pdf_inner(client, link, output_dir, &progress).await;
    progress.overall.inc(1);
    result
}

async fn download_pdf_inner(
    client: Client,
    link: PdfLink,
    output_dir: PathBuf,
    progress: &DownloadProgress,
) -> Result<(String, Vec<String>, PathBuf)> {
    let PdfLink {
        url,
        section_title,
        news_titles,
    } = link;
    let filename = filename_from_url(&url)?;
    let output_path = output_dir.join(&filename);
    let response = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?
        .error_for_status()
        .with_context(|| format!("download returned an error: {url}"))?;

    let file_progress = progress.start_file(&filename, response.content_length());

    let mut response = response;
    let file = fs::File::create(&output_path)
        .await
        .with_context(|| format!("creating {}", output_path.display()))?;
    let mut writer = BufWriter::with_capacity(DOWNLOAD_WRITE_BUFFER_SIZE, file);
    while let Some(chunk) = response.chunk().await? {
        writer
            .write_all(&chunk)
            .await
            .with_context(|| format!("writing {}", output_path.display()))?;
        file_progress.bar.inc(chunk.len() as u64);
    }
    writer.flush().await?;

    Ok((section_title, news_titles, output_path))
}

async fn download_all_files(
    client: &Client,
    links: Vec<PdfLink>,
    output_dir: &Path,
) -> Result<Vec<(String, Vec<String>, PathBuf)>> {
    let output_dir = output_dir.join(DOWNLOAD_DIR);
    fs::create_dir_all(&output_dir).await?;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DOWNLOADS));
    let progress = Arc::new(DownloadProgress::new(
        links.len() as u64,
        ProgressDrawTarget::stderr_with_hz(PROGRESS_REFRESH_HZ),
    )?);
    let downloads = links.into_iter().map(|link| {
        download_pdf(
            client.clone(),
            link,
            output_dir.clone(),
            semaphore.clone(),
            progress.clone(),
        )
    });

    let results = join_all(downloads).await;
    drop(progress);

    let mut files = Vec::new();
    for result in results {
        match result {
            Ok((section_title, news_titles, path)) => {
                println!("Downloaded {}", path.display());
                files.push((section_title, news_titles, path));
            }
            Err(error) => eprintln!("Download failed: {error:#}"),
        }
    }

    if files.is_empty() {
        bail!("no PDF files were downloaded");
    }
    Ok(files)
}

fn inherited_page_attribute(
    document: &Document,
    page_id: ObjectId,
    key: &[u8],
) -> Result<Option<Object>> {
    let mut current = page_id;
    let mut visited = HashSet::new();

    loop {
        if !visited.insert(current) {
            bail!("PDF page tree contains a cycle at {current:?}");
        }
        let node = document.get_dictionary(current)?;
        if let Ok(value) = node.get(key) {
            match document.dereference(value) {
                Ok((_, Object::Null)) | Err(lopdf::Error::ObjectNotFound(_)) => {}
                Ok(_) => return Ok(Some(value.clone())),
                Err(error) => return Err(error.into()),
            }
        }

        match node.get(b"Parent") {
            Err(_) | Ok(Object::Null) => return Ok(None),
            Ok(parent) => current = parent.as_reference()?,
        }
    }
}

fn materialize_page_attributes(document: &mut Document, page_id: ObjectId) -> Result<()> {
    let media_box = inherited_page_attribute(document, page_id, b"MediaBox")?
        .context("PDF page has no MediaBox")?;
    let crop_box = inherited_page_attribute(document, page_id, b"CropBox")?
        .unwrap_or_else(|| media_box.clone());
    let resources = inherited_page_attribute(document, page_id, b"Resources")?
        .unwrap_or_else(|| Object::Dictionary(Dictionary::new()));
    let rotation =
        inherited_page_attribute(document, page_id, b"Rotate")?.unwrap_or(Object::Integer(0));

    let page = document.get_dictionary_mut(page_id)?;
    page.set("MediaBox", media_box);
    page.set("CropBox", crop_box);
    page.set("Resources", resources);
    page.set("Rotate", rotation);
    Ok(())
}

fn pdf_version_order(version: &str) -> Result<(u8, u8)> {
    let (major, minor) = version
        .split_once('.')
        .with_context(|| format!("invalid PDF version: {version}"))?;
    Ok((major.parse()?, minor.parse()?))
}

fn merge_pdfs(files: &[(String, Vec<String>, PathBuf)], output_path: &Path) -> Result<()> {
    if files.is_empty() {
        bail!("cannot merge an empty list of PDF files");
    }

    let mut next_object_id = 1;
    let mut objects = BTreeMap::new();
    let mut pages = Vec::new();
    let mut bookmarks = Vec::new();
    let mut max_version: Option<(u8, u8, String)> = None;

    for (section_title, news_titles, path) in files {
        let mut source =
            Document::load(path).with_context(|| format!("opening PDF {}", path.display()))?;
        let version_order = pdf_version_order(&source.version)
            .with_context(|| format!("reading PDF version from {}", path.display()))?;
        if max_version
            .as_ref()
            .is_none_or(|(major, minor, _)| version_order > (*major, *minor))
        {
            max_version = Some((version_order.0, version_order.1, source.version.clone()));
        }
        let source_page_ids: Vec<_> = source.get_pages().into_values().collect();
        for page_id in &source_page_ids {
            materialize_page_attributes(&mut source, *page_id)?;
        }

        source.renumber_objects_with(next_object_id);
        next_object_id = source.max_id.saturating_add(1);
        let page_ids: Vec<_> = source.get_pages().into_values().collect();
        if let Some(first_page_id) = page_ids.first() {
            bookmarks.push((section_title.clone(), news_titles.clone(), *first_page_id));
        }
        let page_id_set: HashSet<_> = page_ids.iter().copied().collect();

        for page_id in page_ids {
            let object = source
                .objects
                .remove(&page_id)
                .with_context(|| format!("PDF page object {page_id:?} is missing"))?;
            pages.push((page_id, object.as_dict()?.clone()));
        }

        for (object_id, object) in source.objects {
            if page_id_set.contains(&object_id) {
                continue;
            }
            match object.type_name().unwrap_or(b"") {
                b"Catalog" | b"Pages" | b"Outlines" | b"Outline" => {}
                _ => {
                    objects.insert(object_id, object);
                }
            }
        }
    }

    if pages.is_empty() {
        bail!("the downloaded PDFs contain no pages");
    }
    let page_count = pages.len();

    let (_, _, version) = max_version.context("no source PDF version was found")?;
    let mut merged = Document::with_version(version);
    merged.objects = objects;
    merged.max_id = next_object_id.saturating_sub(1);

    let pages_id = merged.new_object_id();
    let mut page_ids = Vec::with_capacity(pages.len());
    for (page_id, mut page) in pages {
        page.set("Parent", Object::Reference(pages_id));
        merged.objects.insert(page_id, Object::Dictionary(page));
        page_ids.push(Object::Reference(page_id));
    }

    let mut pages_dictionary = Dictionary::new();
    pages_dictionary.set("Type", Object::Name(b"Pages".to_vec()));
    pages_dictionary.set("Kids", Object::Array(page_ids));
    pages_dictionary.set("Count", Object::Integer(page_count as i64));
    merged
        .objects
        .insert(pages_id, Object::Dictionary(pages_dictionary));

    let catalog_id = merged.new_object_id();
    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    merged
        .objects
        .insert(catalog_id, Object::Dictionary(catalog));
    merged.trailer.set("Root", Object::Reference(catalog_id));

    for (section_title, news_titles, page_id) in bookmarks {
        let section_id = merged.add_bookmark(
            Bookmark::new(section_title, [0.0, 0.0, 0.0], 0, page_id),
            None,
        );
        for title in news_titles {
            merged.add_bookmark(
                Bookmark::new(title, [0.0, 0.0, 0.0], 0, page_id),
                Some(section_id),
            );
        }
    }
    merged.renumber_objects();
    merged.adjust_zero_pages();
    if let Some(outline_id) = merged.build_outline() {
        merged
            .catalog_mut()?
            .set("Outlines", Object::Reference(outline_id));
    }

    merged
        .save(output_path)
        .with_context(|| format!("writing merged PDF {}", output_path.display()))?;
    Ok(())
}

async fn download_and_merge(client: &Client, page_url: Url, output_dir: &Path, output_name: String) -> Result<()> {
    println!("Fetching {page_url}");
    let urls = pdf_urls_for_date(client, page_url).await?;
    let files = download_all_files(client, urls, output_dir).await?;
    let output_path = output_dir.join(output_name);
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

async fn china_daily_pages(client: &Client, date: NaiveDate) -> Result<Vec<PdfLink>> {
    let url = format!("{CHINA_DAILY_ORIGIN}/api/epaper/pageList");
    let body = serde_json::json!({
        "code": "chinadaily",
        "date": date.format("%Y-%m-%d").to_string(),
    });
    let payload = china_daily_encrypt(body.to_string().as_bytes());
    let response = client
        .post(&url)
        .header(reqwest::header::USER_AGENT, CHINA_DAILY_USER_AGENT)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::REFERER,
            format!("{CHINA_DAILY_ORIGIN}/hk/newspaper?pub_code=chinadaily"),
        )
        .header("XY-Api-Version", "1.0")
        .header("XY-Device-Type", "pc")
        .header("XY-Lang", "en")
        .body(payload)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?
        .error_for_status()
        .with_context(|| format!("China Daily API returned an error: {url}"))?;
    let raw = response.bytes().await?;
    let decrypted = if raw.starts_with(b"{") {
        raw.to_vec()
    } else {
        china_daily_decrypt(&raw)?
    };
    let json: Value =
        serde_json::from_slice(&decrypted).context("parsing the China Daily API response")?;
    if json.get("code").and_then(Value::as_i64) != Some(1) {
        bail!(
            "China Daily API error: {}",
            json.get("message").and_then(Value::as_str).unwrap_or("unknown error")
        );
    }
    let pages = json["data"]["list"]
        .as_array()
        .context("China Daily API response has no page list")?;
    let mut links = Vec::with_capacity(pages.len());
    for page in pages {
        let page_no = page["page_no"]
            .as_u64()
            .context("China Daily page without page_no")?;
        let pdf_path = page["pdf_url"]
            .as_str()
            .context("China Daily page without pdf_url")?;
        let page_name = page["page_name"].as_str().unwrap_or("").trim();
        let section_title = if page_name.is_empty() {
            format!("Page {page_no}")
        } else {
            page_name.to_owned()
        };
        links.push((
            page_no,
            PdfLink {
                url: Url::parse(&format!("{CHINA_DAILY_ORIGIN}{pdf_path}"))
                    .with_context(|| format!("invalid China Daily PDF URL: {pdf_path}"))?,
                section_title,
                news_titles: Vec::new(),
            },
        ));
    }
    links.sort_by_key(|(page_no, _)| *page_no);
    Ok(links.into_iter().map(|(_, link)| link).collect())
}

async fn download_and_merge_china_daily(
    client: &Client,
    date: NaiveDate,
    output_dir: &Path,
    output_name: String,
) -> Result<()> {
    println!("Fetching China Daily HK pages for {}", date.format("%Y-%m-%d"));
    let links = china_daily_pages(client, date).await?;
    if links.is_empty() {
        bail!("China Daily HK has no pages for {}", date.format("%Y-%m-%d"));
    }
    for link in &links {
        println!("{} {}", link.section_title, link.url);
    }
    let files = download_all_files(client, links, output_dir).await?;
    let output_path = output_dir.join(output_name);
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

fn edition_url(date: NaiveDate, overseas: bool) -> Result<Url> {
    let (edition, layout) = if overseas {
        ("rmrbhwb", "node_01.html")
    } else {
        ("rmrb", "node_01.html")
    };
    let url = format!(
        "http://paper.people.com.cn/{edition}/pc/layout/{:04}{:02}/{:02}/{layout}",
        date.year(),
        date.month(),
        date.day()
    );
    Ok(Url::parse(&url)?)
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

const USAGE: &str = "Usage: people-pdf-downloader [--env-proxy] [YYYYMMDD|YYYY-MM-DD]";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Run {
        date: NaiveDate,
        use_env_proxy: bool,
    },
}

fn parse_args<I, S>(args: I, default_date: NaiveDate) -> Result<CliAction>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut date = None;
    let mut use_env_proxy = false;

    for arg in args {
        let value = arg.as_ref();
        match value {
            "--help" | "-h" => return Ok(CliAction::Help),
            "--env-proxy" => use_env_proxy = true,
            _ if value.starts_with('-') || date.is_some() => bail!("{USAGE}"),
            _ => date = Some(parse_date(value)?),
        }
    }

    Ok(CliAction::Run {
        date: date.unwrap_or(default_date),
        use_env_proxy,
    })
}

async fn run() -> Result<()> {
    let CliAction::Run {
        date,
        use_env_proxy,
    } = parse_args(std::env::args().skip(1), Local::now().date_naive())?
    else {
        println!("{USAGE}");
        return Ok(());
    };

    let mut client_builder = Client::builder().user_agent("PeoplePDFDownloader/1.0");
    if !use_env_proxy {
        // Match Python's aiohttp default (trust_env=False) so local proxy env vars don't throttle direct downloads.
        client_builder = client_builder.no_proxy();
    }
    let client = client_builder.build()?;

    let rmrb_url = edition_url(date, false)?;
    let overseas_url = edition_url(date, true)?;
    let date_str = date.format("%Y%m%d");
    let output_dir = PathBuf::from(date_str.to_string());

    download_and_merge(&client, rmrb_url, &output_dir, format!("人民日报-{date_str}.pdf")).await?;
    download_and_merge(
        &client,
        overseas_url,
        &output_dir,
        format!("人民日报-海外版-{date_str}.pdf"),
    )
    .await?;
    download_and_merge_china_daily(
        &client,
        date,
        &output_dir,
        format!("ChinaDailyHK-{date_str}.pdf"),
    )
    .await?;
    Ok(())
}

fn parse_date(value: &str) -> Result<NaiveDate> {
    let format = match value.len() {
        8 if value.bytes().all(|byte| byte.is_ascii_digit()) => "%Y%m%d",
        10 if value.as_bytes()[4] == b'-'
            && value.as_bytes()[7] == b'-'
            && value.bytes().enumerate().all(|(index, byte)| {
                index == 4 || index == 7 || byte.is_ascii_digit()
            }) => "%Y-%m-%d",
        _ => bail!("invalid date {value:?}: expected YYYYMMDD or YYYY-MM-DD"),
    };
    let date = NaiveDate::parse_from_str(value, format)
        .with_context(|| format!("invalid date {value:?}: expected a valid calendar date"))?;
    if !(1..=9999).contains(&date.year()) {
        bail!("invalid date {value:?}: year must be between 0001 and 9999");
    }
    Ok(date)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as std_fs, time::SystemTime};

    #[test]
    fn parses_cli_flags_and_optional_date() {
        let fallback = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();
        let explicit = NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();

        assert_eq!(
            parse_args(["--help"], fallback).unwrap(),
            CliAction::Help
        );
        assert_eq!(
            parse_args(Vec::<&str>::new(), fallback).unwrap(),
            CliAction::Run {
                date: fallback,
                use_env_proxy: false,
            }
        );
        assert_eq!(
            parse_args(["--env-proxy", "2024-02-29"], fallback).unwrap(),
            CliAction::Run {
                date: explicit,
                use_env_proxy: true,
            }
        );
        assert_eq!(
            parse_args(["20240229", "--env-proxy"], fallback).unwrap(),
            CliAction::Run {
                date: explicit,
                use_env_proxy: true,
            }
        );
        assert!(parse_args(["--unknown"], fallback).is_err());
        assert!(parse_args(["20240229", "20240301"], fallback).is_err());
    }

    #[test]
    fn parses_and_validates_requested_dates() {
        let expected = NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
        assert_eq!(parse_date("20240229").unwrap(), expected);
        assert_eq!(parse_date("2024-02-29").unwrap(), expected);
        for invalid in ["20230229", "2024-2-29", "20241301", "00000101", "2024/02/29"] {
            assert!(parse_date(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn resolves_relative_page_and_pdf_links() {
        let base = Url::parse("https://example.test/edition/node_01.html").unwrap();
        let pages = page_links(
            &base,
            r#"<a id="pageLink" href="../layout/page_02.html">2版</a>"#,
        )
        .unwrap();
        assert_eq!(pages.len(), 1);
        assert_eq!(
            pages[0].url.as_str(),
            "https://example.test/layout/page_02.html"
        );
        assert_eq!(pages[0].title, "2版");

        let pdf = pdf_link(
            &pages[0].url,
            r#"<a href="../pdf/page_02.pdf" download="page.pdf">PDF下载</a>"#,
        )
        .unwrap();
        assert_eq!(pdf.as_str(), "https://example.test/pdf/page_02.pdf");
    }

    #[test]
    fn derives_download_filename_from_url_path() {
        let url = Url::parse("https://example.test/paper/issue-01").unwrap();
        assert_eq!(filename_from_url(&url).unwrap(), "issue-01.pdf");
    }

    #[test]
    fn extracts_headlines_from_news_list_only() {
        let titles = news_titles(
            r#"<div class="news"><ul class="news-list"><li><a>Headline one</a></li><li><a>Headline two</a></li></ul></div><div><ul class="news-list"><li><a>Ignore me</a></li></ul></div>"#,
        )
        .unwrap();
        assert_eq!(titles, ["Headline one", "Headline two"]);
    }

    #[test]
    fn china_daily_api_payload_round_trips_and_matches_known_ciphertext() {
        let plaintext = br#"{"code":"chinadaily","date":"2026-12-16"}"#;
        let encrypted = china_daily_encrypt(plaintext);
        assert_eq!(
            encrypted,
            "fRgP6670Jxs9Pg4C6nqFXKETxofU+Y3Yg64eCvIQ7k7uagArc836k1la34sA3RbK"
        );
        assert_eq!(china_daily_decrypt(encrypted.as_bytes()).unwrap(), plaintext);

        let short = b"short";
        assert_eq!(
            china_daily_decrypt(china_daily_encrypt(short).as_bytes()).unwrap(),
            short
        );
    }

    #[derive(Clone, Debug)]
    struct MockTerm {
        state: Arc<std::sync::Mutex<(usize, Vec<String>)>>,
    }

    impl MockTerm {
        fn new() -> Self {
            Self {
                state: Arc::new(std::sync::Mutex::new((0, vec![String::new()]))),
            }
        }

        fn lines(&self) -> Vec<String> {
            self.state
                .lock()
                .unwrap()
                .1
                .iter()
                .map(|line| line.trim_end().to_owned())
                .filter(|line| !line.is_empty())
                .collect()
        }
    }

    impl indicatif::TermLike for MockTerm {
        fn width(&self) -> u16 {
            80
        }

        fn move_cursor_up(&self, n: usize) -> std::io::Result<()> {
            let mut state = self.state.lock().unwrap();
            state.0 = state.0.saturating_sub(n);
            Ok(())
        }

        fn move_cursor_down(&self, n: usize) -> std::io::Result<()> {
            let mut state = self.state.lock().unwrap();
            state.0 += n;
            while state.1.len() <= state.0 {
                state.1.push(String::new());
            }
            Ok(())
        }

        fn move_cursor_right(&self, _n: usize) -> std::io::Result<()> {
            Ok(())
        }

        fn move_cursor_left(&self, _n: usize) -> std::io::Result<()> {
            Ok(())
        }

        fn write_line(&self, s: &str) -> std::io::Result<()> {
            let mut state = self.state.lock().unwrap();
            let row = state.0;
            state.1[row].push_str(s);
            state.0 += 1;
            if state.1.len() <= state.0 {
                state.1.push(String::new());
            }
            Ok(())
        }

        fn write_str(&self, s: &str) -> std::io::Result<()> {
            let mut state = self.state.lock().unwrap();
            let row = state.0;
            state.1[row].push_str(s);
            Ok(())
        }

        fn clear_line(&self) -> std::io::Result<()> {
            let mut state = self.state.lock().unwrap();
            let row = state.0;
            state.1[row].clear();
            Ok(())
        }

        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn download_progress_manages_known_and_unknown_sizes_cleanly() {
        let term = MockTerm::new();
        let progress =
            DownloadProgress::new(2, ProgressDrawTarget::term_like(Box::new(term.clone())))
                .unwrap();
        {
            let sized = progress.start_file("bad321e5-366d-4ce3-9e77-786ecf4389eb.pdf", Some(1024));
            sized.bar.inc(512);
            let unknown = progress.start_file("unknown-size.pdf", None);
            unknown.bar.inc(256);

            let lines = term.lines();
            assert_eq!(lines.len(), 3, "lines: {lines:?}");
            assert!(lines[0].contains("Downloading PDFs"), "{:?}", lines[0]);
            assert!(lines[0].contains("0/2"), "{:?}", lines[0]);
            assert!(
                lines[1].contains("bad321e5-366d-4ce3-9e77-786ecf4389eb.pdf"),
                "{:?}",
                lines[1]
            );
            assert!(lines[2].contains("unknown-size.pdf"), "{:?}", lines[2]);
        }
        progress.overall.inc(2);
        assert_eq!(progress.overall.position(), 2);
        drop(progress);
        assert!(term.lines().is_empty(), "remaining: {:?}", term.lines());
    }

    fn write_one_page_pdf(path: &Path, version: &str) -> Result<()> {
        let mut document = Document::with_version(version);
        let pages_id = document.new_object_id();
        let page_id = document.new_object_id();

        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", Object::Reference(pages_id));
        page.set(
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), 100.into(), 100.into()]),
        );
        page.set("Resources", Object::Dictionary(Dictionary::new()));
        document.objects.insert(page_id, Object::Dictionary(page));

        let mut pages = Dictionary::new();
        pages.set("Type", Object::Name(b"Pages".to_vec()));
        pages.set("Kids", Object::Array(vec![Object::Reference(page_id)]));
        pages.set("Count", Object::Integer(1));
        document.objects.insert(pages_id, Object::Dictionary(pages));

        let catalog_id = document.new_object_id();
        let mut catalog = Dictionary::new();
        catalog.set("Type", Object::Name(b"Catalog".to_vec()));
        catalog.set("Pages", Object::Reference(pages_id));
        document
            .objects
            .insert(catalog_id, Object::Dictionary(catalog));
        document.trailer.set("Root", Object::Reference(catalog_id));
        document.save(path)?;
        Ok(())
    }

    #[test]
    fn merged_pdf_has_a_bookmark_for_each_news_headline() {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "people-pdf-bookmark-test-{}-{nonce}",
            std::process::id()
        ));
        std_fs::create_dir_all(&directory).unwrap();

        let first = directory.join("first.pdf");
        let second = directory.join("second.pdf");
        let output = directory.join("merged.pdf");
        write_one_page_pdf(&first, "1.4").unwrap();
        write_one_page_pdf(&second, "1.5").unwrap();

        merge_pdfs(
            &[
                (
                    "First section".to_owned(),
                    vec!["First headline".to_owned(), "Second headline".to_owned()],
                    first,
                ),
                (
                    "Second section".to_owned(),
                    vec!["Third headline".to_owned()],
                    second,
                ),
            ],
            &output,
        )
        .unwrap();

        assert_eq!(
            std_fs::read(&output).unwrap().get(..8),
            Some(b"%PDF-1.5".as_slice())
        );
        let merged = Document::load(&output).unwrap();
        assert_eq!(merged.version, "1.5");
        assert_eq!(merged.get_pages().len(), 2);
        let toc = merged.get_toc().unwrap();
        assert_eq!(toc.toc.len(), 5);
        assert_eq!(toc.toc[0].title, "First section");
        assert_eq!(toc.toc[0].page, 1);
        assert_eq!(toc.toc[0].level, 1);
        assert_eq!(toc.toc[1].title, "First headline");
        assert_eq!(toc.toc[1].page, 1);
        assert_eq!(toc.toc[1].level, 2);
        assert_eq!(toc.toc[2].title, "Second headline");
        assert_eq!(toc.toc[2].page, 1);
        assert_eq!(toc.toc[2].level, 2);
        assert_eq!(toc.toc[3].title, "Second section");
        assert_eq!(toc.toc[3].page, 2);
        assert_eq!(toc.toc[3].level, 1);
        assert_eq!(toc.toc[4].title, "Third headline");
        assert_eq!(toc.toc[4].page, 2);
        assert_eq!(toc.toc[4].level, 2);

        std_fs::remove_dir_all(directory).unwrap();
    }
}
