use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{Datelike, Local, NaiveDate};
use futures_util::future::{join_all, try_join_all};
use indicatif::{ProgressBar, ProgressStyle};
use lopdf::{Bookmark, Dictionary, Document, Object, ObjectId};
use reqwest::Client;
use scraper::{Html, Selector};
use tokio::{fs, io::AsyncWriteExt, sync::Semaphore};
use url::Url;

const MAX_CONCURRENT_DOWNLOADS: usize = 16;
const DOWNLOAD_DIR: &str = "downloads";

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

async fn download_pdf(
    client: Client,
    link: PdfLink,
    output_dir: PathBuf,
    semaphore: Arc<Semaphore>,
) -> Result<(String, Vec<String>, PathBuf)> {
    let _permit = semaphore.acquire_owned().await?;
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

    let progress = match response.content_length() {
        Some(size) => ProgressBar::new(size),
        None => ProgressBar::new_spinner(),
    };
    progress.set_message(filename.clone());
    progress.set_style(ProgressStyle::with_template(
        "{spinner:.green} {msg} [{bar:40.cyan/blue}] {bytes}/{total_bytes}",
    )?);
    progress.enable_steady_tick(std::time::Duration::from_millis(100));

    let mut response = response;
    let mut file = fs::File::create(&output_path)
        .await
        .with_context(|| format!("creating {}", output_path.display()))?;
    while let Some(chunk) = response.chunk().await? {
        file.write_all(&chunk)
            .await
            .with_context(|| format!("writing {}", output_path.display()))?;
        progress.inc(chunk.len() as u64);
    }
    file.flush().await?;
    progress.finish_with_message(format!("{filename} done"));

    Ok((section_title, news_titles, output_path))
}

async fn download_all_files(
    client: &Client,
    links: Vec<PdfLink>,
) -> Result<Vec<(String, Vec<String>, PathBuf)>> {
    fs::create_dir_all(DOWNLOAD_DIR).await?;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DOWNLOADS));
    let output_dir = PathBuf::from(DOWNLOAD_DIR);
    let downloads = links
        .into_iter()
        .map(|link| download_pdf(client.clone(), link, output_dir.clone(), semaphore.clone()));

    let mut files = Vec::new();
    for result in join_all(downloads).await {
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

async fn download_and_merge(client: &Client, page_url: Url, output_name: String) -> Result<()> {
    println!("Fetching {page_url}");
    let urls = pdf_urls_for_date(client, page_url).await?;
    let files = download_all_files(client, urls).await?;
    merge_pdfs(&files, Path::new(&output_name))?;
    println!("Merged PDF written to {output_name}");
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

async fn run() -> Result<()> {
    let client = Client::builder()
        .user_agent("PeoplePDFDownloader/1.0")
        .build()?;
    let date = Local::now().date_naive();

    let rmrb_url = edition_url(date, false)?;
    let overseas_url = edition_url(date, true)?;
    let date_str = date.format("%Y%m%d");

    download_and_merge(&client, rmrb_url, format!("人民日报-{date_str}.pdf")).await?;
    download_and_merge(
        &client,
        overseas_url,
        format!("人民日报-海外版-{date_str}.pdf"),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as std_fs, time::SystemTime};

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
