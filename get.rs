use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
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

// --threads 指定的并发数；0 表示尚未指定，按 CPU 核数处理。
static MAX_CONCURRENT_DOWNLOADS: AtomicUsize = AtomicUsize::new(0);

fn max_concurrent_downloads() -> usize {
    let configured = MAX_CONCURRENT_DOWNLOADS.load(Ordering::Relaxed);
    if configured > 0 {
        configured
    } else {
        std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1)
    }
}
const DOWNLOAD_DIR: &str = "downloads";
const DOWNLOAD_WRITE_BUFFER_SIZE: usize = 64 * 1024;

// China Daily HK encrypts its e-paper API bodies with AES-128-CBC (zero
// padding). The key and IV are the fixed values embedded in the site's
// JavaScript bundle.
const CHINA_DAILY_ORIGIN: &str = "https://www.chinadailyhk.com";
const CHINA_DAILY_KEY: &[u8; 16] = b"xingyuxingyu1888";
const CHINA_DAILY_IV: &[u8; 16] = b"xingyukeji888888";
const CHINA_DAILY_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const CHINA_DAILY_PUBLICATIONS: &[(&str, &str, &str, &str)] = &[
    ("chinadailyhk", "chinadaily", "中国日报香港版", "ChinaDailyHK"),
    ("cdglobal", "global-edition-weekly", "中国日报全球版周刊", "ChinaDailyGlobalWeekly"),
];
// 国内站点直连，不使用代理。
const DOMESTIC_SOURCES: &[&str] = &[
    "rmrb", "rmrbhwb", "xptb", "hongkouweekly", "fxdzb", "yongchuanwang", "zzxw", "wlrb", "wsb_2", "xdjtb", "voc", "hyqss", "szb_7", "chinateacher", "yqb", "smnews", "ahscb_2", "zzwb", "cnepaper", "szb_6", "chinatradenews", "zqrb", "dianzibao", "szb", "ribao", "wanbao", "szb_2", "szb_3", "rb", "01ny", "01ny_2", "01ny_3", "pdsxww", "pdsxww_2", "szb_4", "szb_5", "zgsyb_2", "zjfzb", "msb", "zjlnb", "daily", "qjwb", "jnyb", "zjjyb", "zjfzb_2", "xyjb", "dzb", "jyb", "222", "zjwb_2", "news", "zyrb_2", "bsrb", "geermurb", "gongyishibao", "222_2", "zgtdjzb", "fcyym", "zgcsb", "jiefang", "jjrb", "qdrb", "hljrb", "xwb", "jfjb", "zggfb", "bjnews", "bjrb", "bjwb", "fzxb", "bjsb", "bjqn", "kjrb", "gmrb", "zhdsb", "wzb", "zqb",
    "tjrb", "jwb", "nmgrb", "bfxb", "hhhtrb", "harb", "harb_ha", "hnrb", "ahrb", "gzrb", "gyrb_gy", "gywb", "hbrb", "jlrb", "nxrb", "qhrb", "gsrb", "sxrb", "sxrb_sn", "xarb", "xawb", "csjjdb", "xdbjb",
    "nfrb", "nd", "hbrb_hb", "ctdsb", "ncxb", "xyrb", "sxrb_3", "sxsb", "esrb", "hgrb", "jzrb_hb", "hsrb_hs", "dcwb", "yicai", "btrb", "gzdaily", "nfgb", "zgshkx", "fjrb", "hxdsb_fj", "fjwsb", "jjjjb", "hssb", "fzrb_fz", "fzwb", "hzdaily", "dskb", "mrsb", "yinchuanrb", "yinchuanwb", "hkrb", "scrb", "ynrb", "zgwhb", "lnrb", "xhrb", "zglyb", "dzrb", "dzrb_dz", "lcrb", "lcwb", "fzrb", "mrdx", "jcrb", "yzwb", "ycwb", "hxdsb", "cnstock", "xmwb", "grrb", "hunanrb", "xxcb", "qdwb", "qdzb", "ngdsb", "xhdsb", "xxxb", "nxfzb", "fzb_ah", "jhsb", "ahsb", "jxrb", "gxrb", "xzrb", "xzsb", "xzfzb", "cjrb", "zzrb", "njrb", "lswb", "cwb", "lnfzb", "szwb", "szsb", "whwb", "fsrb", "sztqb", "sjzrb", "nnwb", "sanqin", "ccwb", "xzrbzw", "rmrbzw", "dhb", "hxdb", "lsrb", "nmgfzb", "hnsb", "sanyarb", "hntqb", "akrb", "sxqnb", "myrb", "scfzb", "lzrb", "zyrb", "gjdb", "fzshb", "zhdaily", "zjwb", "ncb", "mzsb", "lnb", "dyrb", "cxrb", "dtrb", "hhrb", "hywb", "czrb", "sdwb", "smrb", "ssrb", "sznews_sz", "tyrb", "tywb", "yqrb", "yqwb", "ggrb", "jrdz", "qdh", "qzrb", "qzwb", "dnzb", "qzwb_qz", "qzsb", "bjrb_bj", "snrb", "mzrb", "yyb", "zgtyb", "dfcxb", "hsrb", "lyb", "ncrb", "tzrb", "zywb", "syrb", "sywb", "dftobacco", "psrb", "jjrb_jj", "tlrb", "bsb", "zzb", "wlb", "wsb", "xhb", "yzb", "gyrb", "stcn", "zgnyb", "wyb", "cfsn", "xyshjj", "zhgnj", "hnrbncb", "jrab", "jmrb", "jmwb", "jzrb", "gsjjrb", "cena", "xxrb", "hngrrb", "mm111", "yyrb", "cjxxb", "scgrrb", "sxworker", "bzrb", "gdkjb", "jb", "xcgbb", "xjrb", "qhzwb", "dhjkb", "dhmsb", "fydaily", "lssb", "jjdb_sd", "zgjjsb", "jxrb_zj", "jnwb", "zjrb", "zjgrrb", "tarb", "xwcb_gd", "xcrb", "xzrb_sx", "wzrb", "wzwb", "wzdsb", "dtxw", "lhrb", "xfrb", "tkp", "wwp", "tkp_os", "wwp_os", "hkcd", "amrb", "exmoo", "zgdyb", "jydb", "zgxfz", "jjckb", "cnpharm", "qxb", "zgsb", "zscqb", "zgxxb", "zgsyb", "zgshb", "zgjyb", "zgshb_sh", "cmrnn", "rmzxb", "zgxw", "zgtssb", "zgyz", "cnfund", "zgkxb", "yxkxb", "qnb", "shxwcb", "shfzb", "dfsports", "pudong", "ybrb", "zggyb", "zgcbb", "ctax", "gjsb", "ldbs", "xsdb", "jnwb_wx", "wxrb", "lhsb", "zlnsb", "jlwb", "jssb", "tcrb", "shangyu", "rarb", "tzrb_tz", "tzwb", "ksrb", "njcb", "czrb_cz", "xdkb", "gxqb", "gaoyou", "yfdzb", "ycrb", "czwb", "yzrb", "jsgrb", "jsjyb", "wjrb", "sqrb", "jyrb", "hmrb", "dtdaily", "dyrb_dy", "csrb", "wujin", "qnzj", "zgggb", "tjb", "rmfyb", "jryh", "qntv", "bzrb_sly", "zswb", "bjmtgnews", "zghjb", "hyrb", "xbfzb", "htrb", "gjlydsb", "yxrb", "gnrb", "fzsb", "pxrb", "hzrb", "mdwb", "ncwb", "yhcb", "ytrb", "altrb", "hainingrb", "xsrb", "nbrb", "nbwb", "xdjb", "jhrb", "jrwb",
    "qjrb_cq", "hnrb_hn", "hhzb", "mnrb", "zzrb_zz", "qjrb", "szqb", "cqcb", "sxrb_2", "sxwb_2", "ycrb_yc", "lzwb", "mbrb", "lzrb_gx", "gzzrb", "trrb", "zyrb_gs", "nhwb", "hfrb", "hfwb", "jhcb", "chck", "nqnews", "czdaily", "dlrb", "ayrbs", "sqrb_hn", "lbnews",
    "nmgdlb", "jsjjb", "jsfzb", "jnsb", "xzrb_xz", "dscb", "czrb_hb", "hebirb", "zbrb", "zbwb", "ykrb", "cswb", "ytwb", "zzxb", "kmrb", "dssb", "scjjrb", "qhfzb", "lb", "gjdwb", "jjjcb", "jswmb", "zqbao", "zgzyyb", "zzrsb", "zhhz", "zrzyb", "cannews", "kpsb", "cgpnews", "cenews", "cdm", "ccrb", "cdrb", "cdsb", "jndsb", "jxfzb", "hrb", "cswb_cs", "wlmqwb", "xmrb", "xmwb_xm", "syzk", "dlrb_dl", "xmzk", "jtzk", "zmdrb", "tzwb_zmd", "jnrb_jn", "hbqn", "zgfnb", "cqrb", "cqsb", "nyrb", "zgyjglb", "jkb", "lnjkb", "xsjkb", "zhgssb", "xxsb", "ceic", "mzyfz", "zgladb", "rkb", "rmtd", "zyhyb", "mzb", "whb", "whxdx", "hscb", "ngzb", "ddshb", "ngjb", "ngcb", "bhrb", "hzrb_gx", "glrb", "qlwb", "hcwb", "yzwb_zy", "jinanrb", "jinansb", "ddjkb", "rkjkb", "shb", "lnrb_hlj", "hebxbqb", "abrb", "xnwb", "zgmhb", "cnfood", "rmydb", "zmdxw", "zgmdb", "tsgb", "lzxqb", "ntrb", "jhwb", "gzjyb", "fxb", "yzdsb", "whrb", "jjwb", "dqrb", "dqwb", "ccwb_cc", "yzwb_yz", "hdrb", "hdwb", "zzwb_sd", "zkrb", "zkwb", "zjrb_zj", "jjwb_zj", "djwb", "whrb_wuhu", "ymwb", "xss", "yinchao", "hrsk", "szb_cq", "kmb", "lpb", "djb", "spbb", "byrb", "ljxq", "wushan", "bnrb", "ddk", "csrb_cq", "wldsb", "hcb", "fdrb", "bbb", "jlb", "rcb", "czwb_hb", "yzlnb", "gyrb_sc", "bzrb_sc", "masrb", "wjwb", "dzxqb", "ynlnb", "xzb_xt", "xtrb", "cdrb_hb", "bdrb_bd", "bdwb_bd", "sxwb", "dtwb", "jjwb_jx", "srb", "xywb", "kfrb", "blwb", "szdaily", "gmxw", "lhxw", "mmwb", "xywb_xy", "eswb", "syrb_sy", "sywb_sy", "szjy", "barb", "szrb_sui", "strb", "tqqnb", "swrb", "lzwb_gx", "zgkyb", "zgzqb", "yyb_cn", "zgysb", "zgzlb", "nshw", "qiushi", "cgp_ip", "cjb_ip", "zgnz", "btrb_bt", "btwb_bt", "wfrb_wf", "wfwb_wf", "tsrb_ts", "ylrb_yl", "ncrb_sc", "ncwb_sc", "ybrb_yb", "dyrb_sc", "rmga", "jtaqzk", "xxsb_gz", "lfrb", "xzwb", "ycrb_yun", "ycwb_yun", "thai", "llrb", "llwb", "eeds", "bdcb", "rysb", "lnlnb", "tzrb_zj", "tzwb_tz", "lyrb", "zjjrb", "ztrb", "wzrb_gx", "hdrb_qh", "slrb", "hbrb_huaibei", "bzb", "jjrb_jiu", "xyrb_jx", "fzrb_jx", "jgsb", "fyrb", "yzwb_fy", "hsb", "ytrb_yt", "hxjb", "zzrb_hun", "lzrb_sc", "cjdsb", "mzrb_mz", "njrb_sc", "lcrb_lc", "qdnrb", "glb_qh", "yzrb_yong", "fzrb_hn", "dxcb", "dzwsb", "kjxb", "wcb", "czrb_hun", "zjb_zuo", "hsrb_heng", "hswb_heng", "tlrb_nm", "bynerb", "bynewb", "qqhrrb", "qqhrwb",

    "aqrb", "aqwb", "czrb_chi", "dxalrb", "dxrb", "lbwb", "lyrb_ly", "ylrb_gx", "jqrb", "cdrb_cd", "cdwb_cd", "bhwb", "klmyrb", "btl", "dhtjb",

    "yiyang", "xyrb_xy",
];

// HTTPS 证书无效、但内容可用的来源（仅这些来源关闭证书校验）。
const INSECURE_SOURCES: &[&str] = &["jxrb", "dlrb_dl", "rmydb", "hdrb", "hdwb"];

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

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn jpeg_info(data: &[u8]) -> Result<(u32, u32, u8)> {
    let mut i = 2;
    while i + 9 < data.len() {
        if data[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = data[i + 1];
        if marker == 0x01 || marker == 0xD8 || (0xD0..=0xD7).contains(&marker) {
            i += 2;
            continue;
        }
        if marker == 0xDA {
            break;
        }
        let length = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        if matches!(
            marker,
            0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
        ) {
            let height = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32;
            let width = u16::from_be_bytes([data[i + 7], data[i + 8]]) as u32;
            return Ok((width, height, data[i + 9]));
        }
        i += 2 + length;
    }
    bail!("not a JPEG image")
}

fn jpeg_to_pdf(jpeg: &[u8]) -> Result<Vec<u8>> {
    let (width, height, components) = jpeg_info(jpeg)?;
    let colorspace = match components {
        1 => b"DeviceGray".as_slice(),
        3 => b"DeviceRGB".as_slice(),
        4 => b"DeviceCMYK".as_slice(),
        _ => bail!("unsupported JPEG color components: {components}"),
    };

    let mut image_dict = Dictionary::new();
    image_dict.set("Type", Object::Name(b"XObject".to_vec()));
    image_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    image_dict.set("Width", Object::Integer(width as i64));
    image_dict.set("Height", Object::Integer(height as i64));
    image_dict.set("ColorSpace", Object::Name(colorspace.to_vec()));
    image_dict.set("BitsPerComponent", Object::Integer(8));
    image_dict.set("Filter", Object::Name(b"DCTDecode".to_vec()));
    image_pdf(width, height, image_dict, jpeg.to_vec())
}

fn png_to_pdf(png: &[u8]) -> Result<Vec<u8>> {
    if !png.starts_with(b"\x89PNG\r\n\x1a\n") {
        bail!("not a PNG image");
    }
    let mut pos = 8;
    let mut idat = Vec::new();
    let mut palette: Option<&[u8]> = None;
    let (mut width, mut height) = (0u32, 0u32);
    let (mut bit_depth, mut color_type, mut interlace) = (0u8, 0u8, 0u8);
    let mut has_header = false;
    while pos + 12 <= png.len() {
        let length = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        if pos + 12 + length > png.len() {
            break;
        }
        let kind = &png[pos + 4..pos + 8];
        let data = &png[pos + 8..pos + 8 + length];
        pos += 12 + length;
        match kind {
            b"IHDR" => {
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                bit_depth = data[8];
                color_type = data[9];
                interlace = data[12];
                has_header = true;
            }
            b"PLTE" => palette = Some(data),
            b"IDAT" => idat.extend_from_slice(data),
            b"IEND" => break,
            _ => {}
        }
    }
    if !has_header {
        bail!("PNG header missing");
    }
    if bit_depth != 8 || interlace != 0 {
        bail!("unsupported PNG format");
    }
    let colors = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        _ => bail!("unsupported PNG color type: {color_type}"),
    };
    let colorspace = match color_type {
        0 => Object::Name(b"DeviceGray".to_vec()),
        2 => Object::Name(b"DeviceRGB".to_vec()),
        _ => {
            let palette = palette.context("PNG palette missing")?;
            Object::Array(vec![
                Object::Name(b"Indexed".to_vec()),
                Object::Name(b"DeviceRGB".to_vec()),
                Object::Integer((palette.len() / 3).saturating_sub(1) as i64),
                Object::String(palette.to_vec(), lopdf::StringFormat::Literal),
            ])
        }
    };

    let mut decode_parms = Dictionary::new();
    decode_parms.set("Predictor", Object::Integer(15));
    decode_parms.set("Colors", Object::Integer(colors));
    decode_parms.set("BitsPerComponent", Object::Integer(8));
    decode_parms.set("Columns", Object::Integer(width as i64));

    let mut image_dict = Dictionary::new();
    image_dict.set("Type", Object::Name(b"XObject".to_vec()));
    image_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    image_dict.set("Width", Object::Integer(width as i64));
    image_dict.set("Height", Object::Integer(height as i64));
    image_dict.set("ColorSpace", colorspace);
    image_dict.set("BitsPerComponent", Object::Integer(8));
    image_dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
    image_dict.set("DecodeParms", Object::Dictionary(decode_parms));
    image_pdf(width, height, image_dict, idat)
}

fn webp_to_pdf(webp: &[u8]) -> Result<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write as _;

    let rgb = image::load_from_memory_with_format(webp, image::ImageFormat::WebP)
        .context("decoding WebP image")?
        .to_rgb8();
    let (width, height) = rgb.dimensions();
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(rgb.as_raw())?;
    let compressed = encoder.finish()?;

    let mut image_dict = Dictionary::new();
    image_dict.set("Type", Object::Name(b"XObject".to_vec()));
    image_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    image_dict.set("Width", Object::Integer(width as i64));
    image_dict.set("Height", Object::Integer(height as i64));
    image_dict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
    image_dict.set("BitsPerComponent", Object::Integer(8));
    image_dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
    image_pdf(width, height, image_dict, compressed)
}

fn image_to_pdf(image: &[u8]) -> Result<Vec<u8>> {
    if image.starts_with(&[0xFF, 0xD8]) {
        jpeg_to_pdf(image)
    } else if image.starts_with(b"\x89PNG\r\n\x1a\n") {
        png_to_pdf(image)
    } else if image.len() >= 12 && &image[..4] == b"RIFF" && &image[8..12] == b"WEBP" {
        webp_to_pdf(image)
    } else {
        bail!("unsupported image format")
    }
}

fn image_pdf(width: u32, height: u32, image_dict: Dictionary, image: Vec<u8>) -> Result<Vec<u8>> {
    let mut document = Document::with_version("1.4");
    let pages_id = document.new_object_id();
    let content = format!("q {width} 0 0 {height} 0 0 cm /Im0 Do Q");
    let content_id = document.add_object(lopdf::Stream::new(Dictionary::new(), content.into_bytes()));
    let image_id = document.add_object(lopdf::Stream::new(image_dict, image));

    let mut xobjects = Dictionary::new();
    xobjects.set("Im0", Object::Reference(image_id));
    let mut resources = Dictionary::new();
    resources.set("XObject", Object::Dictionary(xobjects));

    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set(
        "MediaBox",
        Object::Array(vec![
            0.into(),
            0.into(),
            (width as i64).into(),
            (height as i64).into(),
        ]),
    );
    page.set("Resources", Object::Dictionary(resources));
    page.set("Contents", Object::Reference(content_id));
    let page_id = document.add_object(page);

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

    let mut buffer = Vec::new();
    document.save_to(&mut buffer)?;
    Ok(buffer)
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

    let titles: Vec<String> = document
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
        .collect();
    if titles.is_empty() {
        let mut fallback = content_titles(html)?;
        fallback.retain(|title| title != "无标题");
        return Ok(fallback);
    }
    Ok(titles)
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

fn short_url_hash(url: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in url.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let hex = format!("{hash:016x}");
    hex[..8].to_owned()
}

/// 下载中的内容写到带 URL 哈希的 .part 文件，避免不同来源的同名文件互相干扰。
fn partial_path(output_path: &Path, url: &Url) -> PathBuf {
    let name = output_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    output_path.with_file_name(format!("{name}.{}.part", short_url_hash(url.as_str())))
}

async fn download_pdf(
    client: Client,
    link: PdfLink,
    output_dir: PathBuf,
    filename: String,
    semaphore: Arc<Semaphore>,
    progress: Arc<DownloadProgress>,
) -> Result<(String, Vec<String>, PathBuf)> {
    let _permit = semaphore.acquire_owned().await?;
    let result = download_pdf_inner(client, link, output_dir, filename, &progress).await;
    progress.overall.inc(1);
    result
}

async fn download_pdf_inner(
    client: Client,
    link: PdfLink,
    output_dir: PathBuf,
    filename: String,
    progress: &DownloadProgress,
) -> Result<(String, Vec<String>, PathBuf)> {
    let PdfLink {
        url,
        section_title,
        news_titles,
    } = link;
    let output_path = output_dir.join(&filename);

    let attempts = 3;
    let mut last_error = None;
    for attempt in 0..attempts {
        match download_once(&client, &url, &output_path, &filename, progress).await {
            Ok(()) => return Ok((section_title, news_titles, output_path)),
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 < attempts {
                    tokio::time::sleep(std::time::Duration::from_secs(1 + attempt as u64)).await;
                    continue;
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("downloading {url}")))
}

fn parse_challenge_number(text: &str, marker: &str) -> Option<u64> {
    let start = text.find(marker)? + marker.len();
    let digits: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn solve_bot_challenge(text: &str) -> Option<String> {
    let total = ["WTKkN:", "bOYDu:", "wyeCN:"]
        .iter()
        .try_fold(0u64, |total, marker| {
            Some(total + parse_challenge_number(text, marker)?)
        })?;
    let value = parse_challenge_number(text, "(t,")?;
    Some(format!("__tst_status={total}#; EO_Bot_Ssid={value}"))
}

async fn download_once(
    client: &Client,
    url: &Url,
    output_path: &Path,
    filename: &str,
    progress: &DownloadProgress,
) -> Result<()> {
    let part_path = partial_path(output_path, url);
    let mut cookies: Option<String> = None;
    for _ in 0..3 {
        let offset = fs::metadata(&part_path)
            .await
            .map(|meta| meta.len())
            .unwrap_or(0);
        let mut request = client.get(url.clone());
        if let Some(cookies) = &cookies {
            request = request.header(reqwest::header::COOKIE, cookies);
        }
        if offset > 0 {
            request = request.header(reqwest::header::RANGE, format!("bytes={offset}-"));
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("downloading {url}"))?;
        if response.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE && offset > 0 {
            fs::rename(&part_path, output_path)
                .await
                .with_context(|| format!("finishing {}", output_path.display()))?;
            return Ok(());
        }
        let mut response = response
            .error_for_status()
            .with_context(|| format!("download returned an error: {url}"))?;
        let offset = if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            offset
        } else {
            0
        };
        let expected = response.content_length().map(|length| length + offset);
        let Some(first) = response.chunk().await? else {
            bail!("empty response from {url}");
        };
        if first.starts_with(b"<script") {
            let mut text = String::from_utf8_lossy(&first).into_owned();
            while let Some(chunk) = response.chunk().await? {
                text.push_str(&String::from_utf8_lossy(&chunk));
            }
            if let Some(cookie) = solve_bot_challenge(&text) {
                cookies = Some(cookie);
                continue;
            }
            bail!("unsolvable bot challenge from {url}");
        }

        let file_progress = progress.start_file(filename, expected);
        if offset > 0 {
            file_progress.bar.inc(offset);
        }
        let file = if offset > 0 {
            fs::OpenOptions::new()
                .append(true)
                .open(&part_path)
                .await
                .with_context(|| format!("opening {}", part_path.display()))?
        } else {
            fs::File::create(&part_path)
                .await
                .with_context(|| format!("creating {}", part_path.display()))?
        };
        let mut writer = BufWriter::with_capacity(DOWNLOAD_WRITE_BUFFER_SIZE, file);
        writer.write_all(&first).await?;
        file_progress.bar.inc(first.len() as u64);
        let mut written = offset + first.len() as u64;
        while let Some(chunk) = response.chunk().await? {
            writer
                .write_all(&chunk)
                .await
                .with_context(|| format!("writing {}", part_path.display()))?;
            written += chunk.len() as u64;
            file_progress.bar.inc(chunk.len() as u64);
        }
        writer.flush().await?;
        if let Some(expected) = expected {
            if written != expected {
                bail!("incomplete download: {written}/{expected} bytes");
            }
        }
        fs::rename(&part_path, output_path)
            .await
            .with_context(|| format!("finishing {}", output_path.display()))?;
        return Ok(());
    }
    bail!("too many bot challenges for {url}")
}

async fn download_all_files(
    client: &Client,
    links: Vec<PdfLink>,
    output_dir: &Path,
) -> Result<Vec<(String, Vec<String>, PathBuf)>> {
    let output_dir = output_dir.join(DOWNLOAD_DIR);
    fs::create_dir_all(&output_dir).await?;
    let semaphore = Arc::new(Semaphore::new(max_concurrent_downloads()));
    let progress = Arc::new(DownloadProgress::new(
        links.len() as u64,
        ProgressDrawTarget::stderr_with_hz(PROGRESS_REFRESH_HZ),
    )?);
    // 同名 PDF（例如都叫 pdf_view.php）会互相覆盖，重复时用 URL 哈希区分。
    let mut names: Vec<String> = links
        .iter()
        .map(|link| filename_from_url(&link.url))
        .collect::<Result<_>>()?;
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for name in &names {
        *counts.entry(name.clone()).or_default() += 1;
    }
    for (link, name) in links.iter().zip(names.iter_mut()) {
        if counts[name] > 1 {
            *name = format!("{}.{}.pdf", name.trim_end_matches(".pdf"), short_url_hash(link.url.as_str()));
        }
    }
    let downloads = links.into_iter().zip(names).map(|(link, filename)| {
        download_pdf(
            client.clone(),
            link,
            output_dir.clone(),
            filename,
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

fn normalize_pdf_startxref(buffer: &mut Vec<u8>) {
    let needle = b"startxref";
    let Some(position) = buffer.windows(needle.len()).rposition(|window| window == needle) else {
        return;
    };
    let after = position + needle.len();
    let mut index = after;
    while index < buffer.len() && buffer[index] == b' ' {
        index += 1;
    }
    if index > after && index < buffer.len() && buffer[index].is_ascii_digit() {
        // lopdf 的解析器要求 “startxref” 后紧跟换行；部分生成器写成同一行。
        buffer.insert(after, b'\n');
    }
}

fn merge_pdfs(files: &[(String, Vec<String>, PathBuf)], output_path: &Path) -> Result<()> {
    merge_pdfs_with(files, output_path, true)
}

/// page_bookmarks=false 时只为文章标题写一级书签（用于《求是》这类目录结构）。
fn merge_pdfs_with(
    files: &[(String, Vec<String>, PathBuf)],
    output_path: &Path,
    page_bookmarks: bool,
) -> Result<()> {
    if files.is_empty() {
        bail!("cannot merge an empty list of PDF files");
    }

    let mut next_object_id = 1;
    let mut objects = BTreeMap::new();
    let mut pages = Vec::new();
    let mut bookmarks = Vec::new();
    let mut max_version: Option<(u8, u8, String)> = None;

    for (section_title, news_titles, path) in files {
        let mut buffer = std::fs::read(path)
            .with_context(|| format!("reading PDF {}", path.display()))?;
        normalize_pdf_startxref(&mut buffer);
        let mut source = Document::load_mem(&buffer)
            .with_context(|| format!("opening PDF {}", path.display()))?;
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

    let mut group_bookmarks: BTreeMap<String, u32> = BTreeMap::new();
    for (section_title, news_titles, page_id) in bookmarks {
        let (group, page_title) = match section_title.split_once('\u{1f}') {
            Some((group, page)) => (Some(group.to_owned()), page.to_owned()),
            None => (None, section_title.clone()),
        };
        let parent = match group {
            Some(group) => {
                if let Some(id) = group_bookmarks.get(&group) {
                    Some(*id)
                } else {
                    let id = merged.add_bookmark(
                        Bookmark::new(group.clone(), [0.0, 0.0, 0.0], 0, page_id),
                        None,
                    );
                    group_bookmarks.insert(group, id);
                    Some(id)
                }
            }
            None => None,
        };
        if page_bookmarks {
            let section_id = merged.add_bookmark(
                Bookmark::new(page_title, [0.0, 0.0, 0.0], 0, page_id),
                parent,
            );
            for title in news_titles {
                merged.add_bookmark(
                    Bookmark::new(title, [0.0, 0.0, 0.0], 0, page_id),
                    Some(section_id),
                );
            }
        } else {
            for title in news_titles {
                merged.add_bookmark(
                    Bookmark::new(title, [0.0, 0.0, 0.0], 0, page_id),
                    None,
                );
            }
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

async fn china_daily_pages(
    client: &Client,
    date: NaiveDate,
    pub_code: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let url = format!("{CHINA_DAILY_ORIGIN}/api/epaper/pageList");
    let body = serde_json::json!({
        "code": pub_code,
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
    if links.is_empty() {
        return Ok(None);
    }
    Ok(Some(links.into_iter().map(|(_, link)| link).collect()))
}

async fn download_and_merge_china_daily(
    client: &Client,
    date: NaiveDate,
    pub_code: &str,
    paper_name: &str,
    output_prefix: &str,
) -> Result<()> {
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(paper_name, date, |day| {
        china_daily_pages(client, day, pub_code)
    })
    .await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    for link in &links {
        println!("{} {}", link.section_title, link.url);
    }
    let files = download_all_files(client, links, &output_dir).await?;
    let output_path = output_dir.join(format!("{output_prefix}-{}.pdf", day.format("%Y%m%d")));
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

async fn download_image_inner(
    client: Client,
    link: PdfLink,
    output_dir: PathBuf,
    filename: String,
    referer: Option<String>,
    progress: &DownloadProgress,
) -> Result<(String, Vec<String>, PathBuf)> {
    let PdfLink {
        url,
        section_title,
        news_titles,
    } = link;
    let output_path = output_dir.join(&filename);
    let part_path = partial_path(&output_path, &url);
    let offset = fs::metadata(&part_path)
        .await
        .map(|meta| meta.len())
        .unwrap_or(0);
    let mut request = client.get(url.clone());
    if let Some(referer) = referer {
        request = request.header(reqwest::header::REFERER, referer);
    }
    if offset > 0 {
        request = request.header(reqwest::header::RANGE, format!("bytes={offset}-"));
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    if response.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE && offset > 0 {
        fs::rename(&part_path, &output_path).await?;
        return Ok((section_title, news_titles, output_path));
    }
    let mut response = response
        .error_for_status()
        .with_context(|| format!("download returned an error: {url}"))?;
    let offset = if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
        offset
    } else {
        0
    };
    let expected = response.content_length().map(|length| length + offset);

    let file_progress = progress.start_file(&filename, expected);
    if offset > 0 {
        file_progress.bar.inc(offset);
    }
    let file = if offset > 0 {
        fs::OpenOptions::new()
            .append(true)
            .open(&part_path)
            .await
            .with_context(|| format!("opening {}", part_path.display()))?
    } else {
        fs::File::create(&part_path)
            .await
            .with_context(|| format!("creating {}", part_path.display()))?
    };
    let mut writer = BufWriter::with_capacity(DOWNLOAD_WRITE_BUFFER_SIZE, file);
    let mut written = offset;
    while let Some(chunk) = response.chunk().await? {
        writer
            .write_all(&chunk)
            .await
            .with_context(|| format!("writing {}", part_path.display()))?;
        written += chunk.len() as u64;
        file_progress.bar.inc(chunk.len() as u64);
    }
    writer.flush().await?;
    if let Some(expected) = expected {
        if written != expected {
            bail!("incomplete download: {written}/{expected} bytes");
        }
    }
    fs::rename(&part_path, &output_path).await?;

    Ok((section_title, news_titles, output_path))
}

async fn download_image_pages(
    client: &Client,
    links: Vec<PdfLink>,
    output_dir: &Path,
    prefix: &str,
    referer: Option<&str>,
) -> Result<Vec<(String, Vec<String>, PathBuf)>> {
    let downloads_dir = output_dir.join(DOWNLOAD_DIR);
    fs::create_dir_all(&downloads_dir).await?;
    let semaphore = Arc::new(Semaphore::new(max_concurrent_downloads()));
    let progress = Arc::new(DownloadProgress::new(
        links.len() as u64,
        ProgressDrawTarget::stderr_with_hz(PROGRESS_REFRESH_HZ),
    )?);
    let downloads = links.into_iter().enumerate().map(|(index, link)| {
        let client = client.clone();
        let output_dir = downloads_dir.clone();
        let semaphore = semaphore.clone();
        let progress = progress.clone();
        let referer = referer.map(str::to_owned);
        // 续传文件按版序号命名（.part 内含 URL 哈希），转换结果按 URL 哈希缓存复用。
        let filename = format!("{prefix}_{:02}.img", index + 1);
        let cached_pdf = downloads_dir.join(format!("{prefix}_{}.pdf", short_url_hash(link.url.as_str())));
        async move {
            if fs::metadata(&cached_pdf).await.is_ok() {
                progress.overall.inc(1);
                return Ok((link.section_title, link.news_titles, cached_pdf));
            }
            let _permit = semaphore.acquire_owned().await?;
            let (section_title, news_titles, jpg_path) = download_image_inner(
                client,
                link,
                output_dir,
                filename,
                referer,
                &progress,
            )
            .await?;
            progress.overall.inc(1);
            let jpeg = fs::read(&jpg_path)
                .await
                .with_context(|| format!("reading {}", jpg_path.display()))?;
            let converted = if jpeg.starts_with(b"%PDF") {
                Ok(jpeg)
            } else {
                image_to_pdf(&jpeg)
            };
            match converted {
                Ok(pdf) => {
                    fs::write(&cached_pdf, pdf)
                        .await
                        .with_context(|| format!("writing {}", cached_pdf.display()))?;
                    let _ = fs::remove_file(&jpg_path).await;
                    Ok((section_title, news_titles, cached_pdf))
                }
                Err(error) => {
                    eprintln!("Failed to convert {}: {error:#}", jpg_path.display());
                    let _ = fs::remove_file(&jpg_path).await;
                    Err(error)
                }
            }
        }
    });

    let results = join_all(downloads).await;
    drop(progress);

    let total = results.len();
    let mut files = Vec::new();
    for result in results {
        match result {
            Ok(entry) => files.push(entry),
            Err(error) => eprintln!("Download failed: {error:#}"),
        }
    }

    if files.len() < total {
        eprintln!("警告: {prefix}: 仅成功下载 {}/{total} 版", files.len());
    }
    if files.is_empty() {
        bail!("no pages were downloaded");
    }
    Ok(files)
}

fn page_section_title(page_no: Option<&str>, name: Option<&str>) -> String {
    [page_no.unwrap_or(""), name.unwrap_or("")]
        .iter()
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

async fn jiefang_daily_pages(
    client: &Client,
    date: NaiveDate,
    code: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://www.jfdaily.com/staticsg/data/journal/{code}/{}/navi.json",
        date.format("%Y-%m-%d")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("json"));
    if !is_json {
        return Ok(None);
    }
    let json: Value = serde_json::from_str(&response.text().await?)
        .with_context(|| format!("parsing JSON from {url}"))?;
    let pages = json["pages"]
        .as_array()
        .context("解放日报 navi.json has no page list")?;
    let mut links = Vec::with_capacity(pages.len());
    for page in pages {
        let section_title = page_section_title(
            page["pnumber"].as_str(),
            page["pname"].as_str(),
        );
        let news_titles = page["articleList"]
            .as_array()
            .map(|articles| {
                articles
                    .iter()
                    .filter_map(|article| article["title"].as_str())
                    .map(|title| title.split_whitespace().collect::<Vec<_>>().join(" "))
                    .filter(|title| !title.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let image = page["imgurl"]
            .as_str()
            .context("解放日报 page without imgurl")?;
        links.push(PdfLink {
            url: Url::parse(image).with_context(|| format!("invalid image URL: {image}"))?,
            section_title,
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const WORLD_JOURNAL_EDITIONS: &[(&str, &str)] = &[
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
];

const WORLD_JOURNAL_WEEKLIES: &[(&str, &str)] = &[
    ("NW", "美东"),
    ("LW", "洛杉矶"),
    ("SW", "旧金山"),
];

async fn world_journal_pages(
    client: &Client,
    date: NaiveDate,
    edition_code: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let edition = edition_code.to_ascii_lowercase();
    let url = format!(
        "https://ep.worldjournal.com/pub/{edition}/{}-{}.json",
        edition_code.to_ascii_uppercase(),
        date.format("%Y-%m-%d")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    if !text.trim_start().starts_with('{') {
        return Ok(None);
    }
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let base = Url::parse("https://ep.worldjournal.com/")?;
    let mut links = Vec::new();
    for issue in json["sessions"].as_array().into_iter().flatten() {
        for page in issue["pages"].as_array().into_iter().flatten() {
            let section_title = page_section_title(page["pageno"].as_str(), page["name"].as_str());
            let pagefile = page["pagefile"]
                .as_str()
                .context("世界日报 page without pagefile")?;
            links.push(PdfLink {
                url: base
                    .join(pagefile)
                    .with_context(|| format!("invalid page URL: {pagefile}"))?,
                section_title,
                news_titles: Vec::new(),
            });
        }
    }
    if links.is_empty() {
        return Ok(None);
    }
    // 当天尚未发布时，图片接口对每页返回 HTTP 200 的 “Future date” 占位文本，
    // 此时按未出报处理，让上层回退到最近一期。
    let probe = client
        .get(links[0].url.clone())
        .header(reqwest::header::REFERER, "https://ep.worldjournal.com/")
        .header(reqwest::header::RANGE, "bytes=0-3")
        .send()
        .await
        .with_context(|| "probing 世界日报 page image")?
        .bytes()
        .await?;
    if !probe.starts_with(&[0xFF, 0xD8]) {
        return Ok(None);
    }
    Ok(Some(links))
}

const WEIBOO_PUBLICATIONS: &[(&str, &str)] = &[
    ("ZG", "中国日报美国版"),
    ("CLA", "台湾时报"),
    ("Journalist", "新新闻"),
];

fn weiboo_page_label(line: &str) -> Option<&str> {
    line.split_whitespace().find(|token| {
        let mut chars = token.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_uppercase())
            && (1..=3).contains(&chars.clone().count())
            && chars.all(|c| c.is_ascii_digit())
    })
}

async fn weiboo_pages(
    client: &Client,
    date: NaiveDate,
    paper_code: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let stamp = format!(
        "{:02}{:02}{:02}",
        date.month(),
        date.day(),
        date.year() % 100
    );
    let base = format!("https://epaper.chinesedaily.com/{paper_code}/_{stamp}");
    let config_url = format!("{base}/files/search/book_config.js");
    let response = client
        .get(&config_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {config_url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let config = response.error_for_status()?.text().await?;
    if !config.contains("textForPages") {
        return Ok(None);
    }
    let (Some(start), Some(end)) = (config.find('['), config.rfind(']')) else {
        return Ok(None);
    };
    let texts: Vec<String> =
        serde_json::from_str(&config[start..=end]).context("parsing 伟博线上看报 page config")?;
    let mut links = Vec::with_capacity(texts.len());
    for (index, text) in texts.iter().enumerate() {
        let label = text
            .lines()
            .take(5)
            .map(str::trim)
            .find_map(weiboo_page_label)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("第{}版", index + 1));
        let image = format!("{base}/files/page/{}.jpg", index + 1);
        links.push(PdfLink {
            url: Url::parse(&image).with_context(|| format!("invalid image URL: {image}"))?,
            section_title: label,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const IMAGE_PAPERS: &[(&str, &str, &str)] = &[
    ("gmrb", "光明日报", "https://epaper.gmw.cn/gmrb/html/layout/{stamp}"),
    ("zhdsb", "中华读书报", "https://epaper.gmw.cn/zhdsb/html/layout/{stamp}"),
    ("wzb", "文摘报", "https://epaper.gmw.cn/wzb/html/layout/{stamp}"),
    ("zqb", "中国青年报", "http://zqb.cyol.com/pc/layout/{stamp}"),
];

fn date_stamp(day: NaiveDate) -> String {
    format!("{}{}/{}", day.format("%Y"), day.format("%m"), day.format("%d"))
}

fn amuc_section_title(page_title: &str, number: usize) -> String {
    let Some(marker) = page_title.find('版') else {
        return format!("第{number}版");
    };
    let before = &page_title[..marker];
    let digits_start = before
        .char_indices()
        .rev()
        .find(|(_, character)| !character.is_ascii_digit())
        .map_or(0, |(index, character)| index + character.len_utf8());
    let page_number = &before[digits_start..];
    let name = page_title[marker + '版'.len_utf8()..]
        .trim_start_matches([':', '：'])
        .split(['_', '<'])
        .next()
        .unwrap_or("")
        .trim();
    if page_number.is_empty() || name.is_empty() {
        format!("第{number}版")
    } else {
        format!("{page_number} {name}")
    }
}

async fn amuc_pages(
    client: &Client,
    date: NaiveDate,
    layout_template: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let layout = layout_template.replace("{stamp}", &date_stamp(date));
    let title_selector = Selector::parse("title").expect("valid title selector");
    let image_selector = Selector::parse("img").expect("valid image selector");
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let mut links = Vec::new();

    for number in 1..=100 {
        let url = format!("{layout}/node_{number:02}.html");
        let response = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            break;
        }
        let html = response
            .error_for_status()
            .with_context(|| format!("{url} returned an error"))?
            .text()
            .await?;
        let document = Html::parse_document(&html);
        let page_title = document
            .select(&title_selector)
            .next()
            .map(|element| element.text().collect::<String>())
            .unwrap_or_default();
        let section_title = amuc_section_title(&page_title, number);
        let Some(image) = document
            .select(&image_selector)
            .find(|element| {
                element.value().id() == Some("map")
                    || element
                        .value()
                        .attr("src")
                        .is_some_and(|src| src.contains(".jpg"))
            })
            .and_then(|element| element.value().attr("src"))
        else {
            continue;
        };
        let mut image_url = Url::parse(&url)?
            .join(image)
            .with_context(|| format!("invalid image URL: {image}"))?
            .to_string();
        // 不带 .2 后缀的是原图（可能是高分辨率 JPEG 或无损 PNG），.2 是压缩版
        if let Some(stripped) = image_url.strip_suffix(".2") {
            image_url = stripped.to_owned();
        }
        let mut news_titles = Vec::new();
        for anchor in document.select(&anchor_selector) {
            if !anchor.value().attr("href").is_some_and(|href| href.contains("content/")) {
                continue;
            }
            let title = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        links.push(PdfLink {
            url: Url::parse(&image_url)?,
            section_title,
            news_titles,
        });
    }

    if links.is_empty() {
        return Ok(None);
    }
    Ok(Some(links))
}

async fn jingji_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let layout = format!(
        "http://paper.ce.cn/pc/layout/{}{}/{}",
        date.format("%Y"),
        date.format("%m"),
        date.format("%d")
    );
    let title_selector = Selector::parse("title").expect("valid title selector");
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let mut links = Vec::new();

    for number in 1..=100 {
        let url = format!("{layout}/node_{number:02}.html");
        let response = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            break;
        }
        let html = response
            .error_for_status()
            .with_context(|| format!("{url} returned an error"))?
            .text()
            .await?;
        let document = Html::parse_document(&html);
        let page_title = document
            .select(&title_selector)
            .next()
            .map(|element| element.text().collect::<String>())
            .unwrap_or_default();
        let section_title = format!("{number:02} {}", page_title.trim())
            .trim()
            .to_owned();
        let base = Url::parse(&url)?;
        let mut pdf_url = None;
        let mut download_url = None;
        let mut news_titles = Vec::new();
        for anchor in document.select(&anchor_selector) {
            let element = anchor.value();
            let Some(href) = element.attr("href") else {
                continue;
            };
            if href.to_ascii_lowercase().ends_with(".pdf") {
                let absolute = base
                    .join(href)
                    .with_context(|| format!("invalid PDF URL: {href}"))?;
                if element.attr("download").is_some() {
                    download_url = Some(absolute.clone());
                }
                pdf_url.get_or_insert(absolute);
            } else if href.contains("content/") {
                let title = anchor
                    .text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
            }
        }
        let Some(pdf) = download_url.or(pdf_url) else {
            continue;
        };
        links.push(PdfLink {
            url: pdf,
            section_title,
            news_titles,
        });
    }

    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_images(
    client: &Client,
    links: Vec<PdfLink>,
    output_dir: &Path,
    output_name: String,
    prefix: &str,
    referer: Option<&str>,
) -> Result<()> {
    let files = download_image_pages(client, links, output_dir, prefix, referer).await?;
    let output_path = output_dir.join(output_name);
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

async fn recent_links<F, Fut>(
    name: &str,
    date: NaiveDate,
    fetch: F,
) -> Result<(NaiveDate, Vec<PdfLink>)>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PdfLink>>>>,
{
    recent_links_days(name, date, fetch, 14).await
}

async fn recent_links_days<F, Fut>(
    name: &str,
    date: NaiveDate,
    fetch: F,
    days: u64,
) -> Result<(NaiveDate, Vec<PdfLink>)>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PdfLink>>>>,
{
    recent_days(name, date, fetch, days).await
}

async fn recent_days<T, F, Fut>(
    name: &str,
    date: NaiveDate,
    fetch: F,
    days: u64,
) -> Result<(NaiveDate, Vec<T>)>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<T>>>>,
{
    for back in 0..=days {
        let day = date - chrono::Days::new(back);
        if let Some(items) = fetch(day).await? {
            if day != date {
                println!(
                    "{name} {} 尚未出报，使用 {} 的版面",
                    date.format("%Y-%m-%d"),
                    day.format("%Y-%m-%d")
                );
            }
            return Ok((day, items));
        }
    }
    bail!("{name}: 最近 15 天都没有版面")
}

async fn download_and_merge_pdf<F, Fut>(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    fetch: F,
) -> Result<()>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PdfLink>>>>,
{
    download_and_merge_pdf_with(client, date, paper_name, fetch, None).await
}

async fn download_and_merge_pdf_with<F, Fut>(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    fetch: F,
    relabel: Option<fn(&Path) -> Option<String>>,
) -> Result<()>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PdfLink>>>>,
{
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(paper_name, date, fetch).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    let mut files = download_all_files(client, links, &output_dir).await?;
    if let Some(relabel) = relabel {
        for (title, _, path) in files.iter_mut() {
            if let Some(label) = relabel(path) {
                let number = title.split('版').next().unwrap_or(title).to_string();
                *title = format!("{number} {label}");
            }
        }
    }
    let output_path = output_dir.join(format!("{paper_name}-{}.pdf", day.format("%Y%m%d")));
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

async fn download_and_merge_image<F, Fut>(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    prefix: &str,
    fetch: F,
) -> Result<()>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PdfLink>>>>,
{
    download_and_merge_image_days(client, date, paper_name, prefix, fetch, 14).await
}

async fn download_and_merge_image_days<F, Fut>(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    prefix: &str,
    fetch: F,
    days: u64,
) -> Result<()>
where
    F: Fn(NaiveDate) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PdfLink>>>>,
{
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links_days(paper_name, date, fetch, days).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{paper_name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, prefix, None).await
}

async fn download_and_merge_jfdaily(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    code: &str,
    prefix: &str,
) -> Result<()> {
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(paper_name, date, |day| jiefang_daily_pages(client, day, code)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{paper_name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, prefix, None).await
}

async fn download_and_merge_jiefang(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_jfdaily(client, date, "解放日报", "jfrb", "jfrb").await
}

async fn download_and_merge_wenhui(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_jfdaily(client, date, "文汇报", "whb", "whb").await
}

const CNWOMEN_BASE: &str = "https://paper.cnwomen.com.cn/zgfnb";

fn cnwomen_page_name(stem: &str, number: u32) -> String {
    if number == 1 {
        return stem.to_owned();
    }
    match stem.find("1B_1B") {
        Some(position) => format!(
            "{}{}B_{}B{}",
            &stem[..position],
            number,
            number,
            &stem[position + "1B_1B".len()..]
        ),
        None => stem.to_owned(),
    }
}

fn cnwomen_section_title(html: &str) -> String {
    let Ok(selector) = Selector::parse("title") else {
        return String::new();
    };
    let document = Html::parse_document(html);
    let title = document
        .select(&selector)
        .next()
        .map(|element| element.text().collect::<Vec<_>>().join(""))
        .unwrap_or_default();
    let parts: Vec<&str> = title.split_whitespace().collect();
    let is_date = |part: &str| {
        part.len() == 10
            && part.chars().enumerate().all(|(index, c)| {
                if index == 4 || index == 7 {
                    c == '-'
                } else {
                    c.is_ascii_digit()
                }
            })
    };
    match parts.iter().position(|part| is_date(part)) {
        Some(position) => parts[position + 1..].join(" "),
        None => String::new(),
    }
}

/// 中国妇女报：首版页免费，其余版面页需订阅登录，但整版图文件本身公开可访问。
/// 首版页的整版图地址形如 resfile/{date}/1/ZGFNB_{date}_{N}B_{N}B{C}_s.jpg，
/// 页面导航列出全部版面号；据此推导其余版面的整版图地址（优先无后缀原图，退回 _s 版）。
async fn cnwomen_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index_url = format!(
        "{}/html/{}-{:02}/{:02}/node_1.htm?v=1",
        CNWOMEN_BASE,
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&index_url)?;
    let document = Html::parse_document(&html);
    let image_selector =
        Selector::parse("img#APP-Brief").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let Some(first_image) = document
        .select(&image_selector)
        .next()
        .and_then(|image| image.value().attr("src"))
        .and_then(|src| base.join(src).ok())
    else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut page_count = 1u32;
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if let Some(rest) = href.strip_prefix("node_") {
            if let Some(number) = rest.split('.').next().and_then(|value| value.parse::<u32>().ok()) {
                page_count = page_count.max(number);
            }
        }
    }
    let path = first_image.path();
    let Some((dir, first_name)) = path.rsplit_once("/1/") else {
        return Ok(Some(vec![PdfLink {
            url: first_image,
            section_title: clean_title(&html, 0),
            news_titles: content_titles(&html)?,
        }]));
    };
    let Some(resfile) = dir.rfind("/resfile/") else {
        return Ok(None);
    };
    let base_dir = format!("{}{}/", &path[..resfile], &dir[resfile..]);
    let stem = first_name.strip_suffix("_s.jpg").unwrap_or(first_name);
    let stem = stem.strip_suffix(".jpg").unwrap_or(stem);
    let section = cnwomen_section_title(&html);
    let mut links = Vec::new();
    for number in 1..=page_count {
        let name = cnwomen_page_name(stem, number);
        let mut chosen = None;
        for variant in ["", "_s"] {
            let candidate = format!("{base_dir}{number}/{name}{variant}.jpg");
            let Ok(url) = base.join(&candidate) else {
                continue;
            };
            let exists = client
                .head(url.clone())
                .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false);
            if exists {
                chosen = Some(url);
                break;
            }
        }
        let Some(url) = chosen else {
            continue;
        };
        let section_title = if number == 1 {
            if section.is_empty() {
                "01 头版".to_owned()
            } else {
                format!("01 {section}")
            }
        } else {
            format!("第{number:02}版")
        };
        links.push(PdfLink {
            url,
            section_title,
            news_titles: if number == 1 { content_titles(&html)? } else { Vec::new() },
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CQRB_BASE: &str = "https://m.cqrb.cn/paper/cqrb";

async fn cqrb_fetch(client: &Client, url: &str) -> Result<Option<String>> {
    // CDN 边缘节点偶尔对有效地址返回 404，重试并带上缓存穿透参数。
    for attempt in 0..3u32 {
        let target = if attempt == 0 {
            url.to_owned()
        } else {
            format!("{url}&retry={attempt}")
        };
        if let Some(html) = fetch_html(client, &target).await? {
            return Ok(Some(html));
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_secs(1 + attempt as u64)).await;
        }
    }
    Ok(None)
}

fn cqrb_catalog_titles(html: &str) -> Result<HashMap<u32, Vec<String>>> {
    let document = Html::parse_document(html);
    let selector =
        Selector::parse("div#catalog li").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut titles: HashMap<u32, Vec<String>> = HashMap::new();
    let mut current: Option<u32> = None;
    for item in document.select(&selector) {
        if item.value().classes().any(|class| class == "verson") {
            let text = item.text().collect::<Vec<_>>().join("");
            current = text
                .split(|c: char| !c.is_ascii_digit())
                .find(|part| !part.is_empty())
                .and_then(|part| part.parse::<u32>().ok());
            continue;
        }
        let Some(page) = current else {
            continue;
        };
        let title = item.text().collect::<Vec<_>>().join(" ");
        let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
        if title.is_empty() {
            continue;
        }
        let entry = titles.entry(page).or_default();
        if !entry.contains(&title) {
            entry.push(title);
        }
    }
    Ok(titles)
}

/// 重庆日报：PC 版只有 417×600 缩略图，移动版整版图为 918×1320；
/// 版面页的目录包含全天文章，按版号拆分后作为各版书签。
async fn cqrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "{}/{}{:02}/{:02}",
        CQRB_BASE,
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(first_html) = cqrb_fetch(client, &format!("{base}/node_001.html?v=1")).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&first_html);
    let mut page_numbers: Vec<u32> = vec![1];
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if let Some(rest) = href.strip_prefix("node_") {
            if let Some(number) = rest.split('.').next().and_then(|value| value.parse::<u32>().ok()) {
                if !page_numbers.contains(&number) {
                    page_numbers.push(number);
                }
            }
        }
    }
    page_numbers.sort_unstable();
    let catalog = cqrb_catalog_titles(&first_html)?;
    let image_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let title_selector =
        Selector::parse("title").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    for number in page_numbers {
        let page_url = format!("{base}/node_{number:03}.html?v=1");
        let html = if number == 1 {
            first_html.clone()
        } else {
            match cqrb_fetch(client, &page_url).await? {
                Some(html) => html,
                None => continue,
            }
        };
        let page_base = Url::parse(&page_url)?;
        let page_document = Html::parse_document(&html);
        let Some(mut image) = page_document
            .select(&image_selector)
            .filter_map(|image| image.value().attr("src"))
            .find(|src| src.contains("/pic/"))
            .and_then(|src| page_base.join(src).ok())
        else {
            continue;
        };
        for suffix in [".1", ".2"] {
            if image.as_str().ends_with(suffix) {
                let text = image.as_str().trim_end_matches(suffix).to_owned();
                if let Ok(url) = Url::parse(&text) {
                    image = url;
                }
            }
        }
        let section = page_document
            .select(&title_selector)
            .next()
            .map(|element| element.text().collect::<Vec<_>>().join(""))
            .map(|title| {
                title
                    .rsplit(|c| c == '-' || c == '：')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_owned()
            })
            .unwrap_or_default();
        let section_title = if section.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("{number:02} {section}")
        };
        links.push(PdfLink {
            url: image,
            section_title,
            news_titles: catalog.get(&number).cloned().unwrap_or_default(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const NYRB_BASE: &str = "https://szb.farmer.com.cn";

/// 农民日报站点对所有 HTML/JSON 强制 gzip，即使请求未声明 Accept-Encoding。
async fn nyrb_text(client: &Client, url: &str) -> Result<Option<String>> {
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header("X-Requested-With", "XMLHttpRequest")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?;
    let gzipped = response
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("gzip"));
    let bytes = response.bytes().await?;
    if !gzipped {
        return Ok(Some(String::from_utf8_lossy(&bytes).into_owned()));
    }
    let mut decoder = flate2::read::GzDecoder::new(bytes.as_ref());
    let mut text = String::new();
    decoder.read_to_string(&mut text)?;
    Ok(Some(text))
}

/// 农民日报：data.json 给出每版 PDF、版名与版面页地址；
/// 二级标题取版面页 class="news-list" 容器的标题列表（缺失时退回 data.json 的文章列表）。
async fn nyrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let random = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let data_url = format!(
        "{NYRB_BASE}/nmrb/html/{}/{stamp}/data.json?random={random}",
        date.format("%Y")
    );
    let Some(text) = nyrb_text(client, &data_url).await? else {
        return Ok(None);
    };
    let data: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {data_url}"))?;
    let entries = data
        .as_array()
        .context("农民日报 data.json is not an array")?;
    let base = Url::parse(NYRB_BASE)?;
    let container_selector =
        Selector::parse("div.news-list").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let heading_selector =
        Selector::parse("h4").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    for (index, page) in entries.iter().enumerate() {
        let Some(pdf) = page["pdfHref"].as_str() else {
            continue;
        };
        let number = page["pageNo"]
            .as_str()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or((index + 1) as u32);
        let mut titles: Vec<String> = Vec::new();
        if let Some(href) = page["pageHref"].as_str() {
            let page_url = format!(
                "{NYRB_BASE}/nmrb/html/{}/{stamp}/{stamp}_{number}/{href}",
                date.format("%Y")
            );
            if let Some(html) = nyrb_text(client, &page_url).await? {
                let document = Html::parse_document(&html);
                if let Some(container) = document.select(&container_selector).next() {
                    for heading in container.select(&heading_selector) {
                        let title = heading.text().collect::<Vec<_>>().join(" ");
                        let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                        if !title.is_empty() && !titles.contains(&title) {
                            titles.push(title);
                        }
                    }
                }
            }
        }
        if titles.is_empty() {
            if let Some(articles) = page["onePageArticleList"].as_array() {
                for article in articles {
                    if let Some(title) = article["mainTitle"].as_str() {
                        let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                        if !title.is_empty() && !titles.contains(&title) {
                            titles.push(title);
                        }
                    }
                }
            }
        }
        let page_name = page["pageName"].as_str().unwrap_or("");
        let section_title = if page_name.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("{number:02} {page_name}")
        };
        links.push(PdfLink {
            url: base
                .join(pdf)
                .with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title,
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const AQSC_API: &str = "https://yjpc.aqsc.cn/mi4-web/newspaper/get_newspaper_json";

/// 中国应急管理报：get_newspaper_json 接口给出各版 PDF、版名与文章标题。
async fn mi4_pages(
    client: &Client,
    api: &str,
    wb_id: u64,
    newspaper_id: u64,
    date: NaiveDate,
) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "{api}?wbId={wb_id}&newspaperId={newspaper_id}&mdndDate={}&openid=",
        date.format("%Y-%m-%d")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let code_ok = json["code"].as_str() == Some("0") || json["code"].as_i64() == Some(0);
    let Some(issue_text) = json["newspaperJson"].as_str() else {
        return Ok(None);
    };
    if !code_ok {
        return Ok(None);
    }
    let issue: Value =
        serde_json::from_str(issue_text).context("parsing mi4 newspaperJson")?;
    let mut links = Vec::new();
    for page in issue["paperInfo"].as_array().into_iter().flatten() {
        let Some(pdf) = page["paperPDF"].as_str() else {
            continue;
        };
        let number = page["paperNumber"].as_str().unwrap_or("").trim();
        let section = page["paperBk"].as_str().unwrap_or("").trim();
        let section_title = match (number.is_empty(), section.is_empty()) {
            (true, true) => "版面".to_owned(),
            (true, false) => section.to_owned(),
            (false, true) => number.to_owned(),
            (false, false) => format!("{number} {section}"),
        };
        let mut news_titles: Vec<String> = Vec::new();
        if let Some(items) = page["xyList"].as_array() {
            for item in items {
                if let Some(title) = item["title"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !news_titles.contains(&title) {
                        news_titles.push(title);
                    }
                }
            }
        }
        links.push(PdfLink {
            url: Url::parse(pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title,
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn aqsc_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    mi4_pages(client, AQSC_API, 119, 3, date).await
}

const BD_API: &str = "https://www.bdxwnet.cn/mi4-web/newspaper/get_newspaper_json";

async fn bd_pages(
    client: &Client,
    date: NaiveDate,
    newspaper_id: u64,
) -> Result<Option<Vec<PdfLink>>> {
    mi4_pages(client, BD_API, 111, newspaper_id, date).await
}

const JKB_API: &str = "https://faxing.jkb.com.cn:8000/api";
const JKB_BASE: &str = "https://faxing.jkb.com.cn:8000";

/// 健康报系：history 接口按期次给出 id，pages 接口给出各版标题与整版图。
async fn jkb_pages(
    client: &Client,
    date: NaiveDate,
    paper_type: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let history_url = format!("{JKB_API}/paper/history?type={paper_type}&per_year=5");
    let response = client
        .get(&history_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {history_url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{history_url} returned an error"))?
        .text()
        .await?;
    let json: Value = serde_json::from_str(&text)
        .with_context(|| format!("parsing JSON from {history_url}"))?;
    let target = format!("{}年{}月{}日", date.year(), date.month(), date.day());
    let mut paper_id: Option<i64> = None;
    for year in json["data"]["years"].as_array().into_iter().flatten() {
        for entry in year["list"].as_array().into_iter().flatten() {
            if entry["pub_date"].as_str().map(str::trim) == Some(target.as_str()) {
                paper_id = entry["id"].as_i64();
                break;
            }
        }
        if paper_id.is_some() {
            break;
        }
    }
    let Some(paper_id) = paper_id else {
        return Ok(None);
    };
    let pages_url = format!("{JKB_API}/paper/pages?paper_id={paper_id}");
    let response = client
        .get(&pages_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {pages_url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{pages_url} returned an error"))?
        .text()
        .await?;
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {pages_url}"))?;
    let base = Url::parse(JKB_BASE)?;
    let mut links = Vec::new();
    for page in json["data"].as_array().into_iter().flatten() {
        let Some(image) = page["cover_img_full"]
            .as_str()
            .filter(|value| !value.is_empty())
            .or_else(|| page["cover_img"].as_str().filter(|value| !value.is_empty()))
        else {
            continue;
        };
        let number = page["page_number"].as_str().unwrap_or("").trim();
        let number = match number.parse::<u32>() {
            Ok(value) => format!("{value:02}"),
            Err(_) => number.to_owned(),
        };
        let name = page["page_name"].as_str().unwrap_or("").trim();
        let section_title = match (number.is_empty(), name.is_empty()) {
            (true, true) => "版面".to_owned(),
            (true, false) => name.to_owned(),
            (false, true) => number,
            (false, false) => format!("{number} {name}"),
        };
        links.push(PdfLink {
            url: base
                .join(image)
                .with_context(|| format!("invalid image URL: {image}"))?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CBT_BASE: &str = "http://epaper.cbt.com.cn/epaper/uniflows/html";

/// 中华工商时报：每版 default.htm 内嵌整版大图 images/back.jpg（1414×2000），
/// 版名写在“NN版：名称”，文章标题取自版面热点图的 mapAreaAction。
async fn cbt_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "{CBT_BASE}/{}/{}/{:02}",
        date.format("%Y"),
        date.format("%m"),
        date.day()
    );
    let area_selector =
        Selector::parse("area").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let nowboard_selector =
        Selector::parse("td.nowboard").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    for number in 1..=100u32 {
        let url = format!("{base}/{number:02}/default.htm");
        let Some(html) = fetch_gbk(client, &url).await? else {
            break;
        };
        let page_base = Url::parse(&url)?;
        let document = Html::parse_document(&html);
        let mut titles: Vec<String> = Vec::new();
        for area in document.select(&area_selector) {
            let Some(action) = area.value().attr("onmouseover") else {
                continue;
            };
            if let Some(start) = action.find('\'') {
                let rest = &action[start + 1..];
                if let Some(end) = rest.find('\'') {
                    let title = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
            }
        }
        let section_title = document
            .select(&nowboard_selector)
            .next()
            .map(|cell| cell.text().collect::<Vec<_>>().join(""))
            .map(|text| text.trim().to_owned())
            .and_then(|text| {
                text.split_once("版：").map(|(number, name)| {
                    let number = number
                        .trim()
                        .parse::<u32>()
                        .map(|value| format!("{value:02}"))
                        .unwrap_or_else(|_| number.trim().to_owned());
                    format!("{number} {}", name.trim())
                })
            })
            .unwrap_or_else(|| format!("第{number:02}版"));
        links.push(PdfLink {
            url: page_base.join("images/back.jpg")?,
            section_title,
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const STUDYTIMES_BASE: &str = "https://paper.studytimes.cn/cntheory";

/// 学习时报：版面目录列出各版名称与整版 PDF，各版页面列出本版文章。
async fn studytimes_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "{STUDYTIMES_BASE}/{}-{:02}/{:02}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let index_url = format!("{base}/node_1.html");
    let Some(first_html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&first_html);
    let item_selector = Selector::parse("li.layout-catalogue-item")
        .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut catalog: Vec<(u32, String, String)> = Vec::new();
    for item in document.select(&item_selector) {
        let mut anchors = item.select(&anchor_selector);
        let Some(node_anchor) = anchors.next() else {
            continue;
        };
        let label = node_anchor.text().collect::<Vec<_>>().join(" ");
        let label = label.trim();
        let Some(pdf) = anchors.find_map(|anchor| {
            anchor
                .value()
                .attr("href")
                .filter(|href| href.ends_with(".pdf"))
        }) else {
            continue;
        };
        let (number, name) = label.split_once("版：").unwrap_or((label, ""));
        let Ok(number) = number.trim().parse::<u32>() else {
            continue;
        };
        catalog.push((number, name.trim().to_owned(), pdf.to_owned()));
    }
    let mut links = Vec::new();
    for (number, name, pdf) in catalog {
        let html = if number == 1 {
            first_html.clone()
        } else {
            match fetch_html(client, &format!("{base}/node_{number}.html")).await? {
                Some(html) => html,
                None => continue,
            }
        };
        links.push(PdfLink {
            url: Url::parse(&pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title: format!("{number:02} {name}").trim().to_owned(),
            news_titles: content_titles(&html)?,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const MZYFZ_BASE: &str = "http://e.mzyfz.com";

/// 民主与法制时报：往期回顾页按日期给出期次索引，各版页面含整版图与文章标题。
async fn mzyfz_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let target = date.format("%Y-%m-%d").to_string();
    let Some(review) = fetch_gbk(client, &format!("{MZYFZ_BASE}/paper/review.html")).await? else {
        return Ok(None);
    };
    let mut issue = None;
    for chunk in review.split("<li>").skip(1) {
        if !chunk.contains(&target) {
            continue;
        }
        if let Some(position) = chunk.find("index_") {
            let rest = &chunk[position + "index_".len()..];
            let number: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !number.is_empty() {
                issue = Some(number);
                break;
            }
        }
    }
    let Some(issue) = issue else {
        return Ok(None);
    };
    let first_path = format!("/paper/index_{issue}.html");
    let Some(first_html) = fetch_gbk(client, &format!("{MZYFZ_BASE}{first_path}")).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&first_html);
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut nav: Vec<(String, String)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.starts_with("/paper/") || !href.contains("/index_") || !href.ends_with(".html") {
            continue;
        }
        let label = anchor.text().collect::<Vec<_>>().join(" ");
        let label = label.trim();
        if label.is_empty() || nav.iter().any(|(existing, _)| existing == href) {
            continue;
        }
        nav.push((href.to_owned(), label.to_owned()));
    }
    match nav.first_mut() {
        Some(first) => first.0 = first_path.clone(),
        None => nav.push((first_path.clone(), "01 头版".to_owned())),
    }
    let image_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let area_selector =
        Selector::parse("area").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    for (path, label) in nav {
        let html = if path == first_path {
            first_html.clone()
        } else {
            match fetch_gbk(client, &format!("{MZYFZ_BASE}{path}")).await? {
                Some(html) => html,
                None => continue,
            }
        };
        let page_document = Html::parse_document(&html);
        let Some(image) = page_document
            .select(&image_selector)
            .filter_map(|image| image.value().attr("src"))
            .find(|src| src.starts_with("/uploads/image/") && src.ends_with(".jpg"))
        else {
            continue;
        };
        let mut titles: Vec<String> = Vec::new();
        for area in page_document.select(&area_selector) {
            if let Some(tooltip) = area.value().attr("tooltip") {
                let title = tooltip.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        links.push(PdfLink {
            url: Url::parse(&format!("{MZYFZ_BASE}{image}"))
                .with_context(|| format!("invalid image URL: {image}"))?,
            section_title: label,
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CLSSN_BASE: &str = "https://paper.clssn.com";/// 中国劳动保障报：ajax 接口按日期给出当期地址，版面页列出各版 PDF 与版名。
async fn clssn_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date
        .and_hms_opt(0, 0, 0)
        .context("invalid date")?
        .and_utc()
        .timestamp()
        - 8 * 3600;
    let response = client
        .post(format!("{CLSSN_BASE}/ldb/release/ajaxurl/"))
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .form(&[("datestr", day.to_string()), ("site_id", "1".to_owned())])
        .send()
        .await
        .with_context(|| format!("requesting {CLSSN_BASE}/ldb/release/ajaxurl/"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let issue_url = response.text().await?.trim().to_owned();
    if issue_url.is_empty() {
        return Ok(None);
    }
    let Some(html) = fetch_html(client, &issue_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let item_selector = Selector::parse("li").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let name_selector =
        Selector::parse("a.banmian").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let pdf_selector =
        Selector::parse("a.pdf").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let base = Url::parse(CLSSN_BASE)?;
    let mut links = Vec::new();
    for item in document.select(&item_selector) {
        let Some(name) = item
            .select(&name_selector)
            .next()
            .map(|anchor| anchor.text().collect::<Vec<_>>().join(" "))
            .map(|name| name.split_whitespace().collect::<Vec<_>>().join(" "))
        else {
            continue;
        };
        let Some(pdf) = item
            .select(&pdf_selector)
            .next()
            .and_then(|anchor| anchor.value().attr("href"))
            .filter(|href| href.ends_with(".pdf"))
        else {
            continue;
        };
        links.push(PdfLink {
            url: base.join(pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title: name,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const COSCO_API: &str =
    "https://newspaper.coscoshipping.com/api-gateway/jpaas-publish-server/front/page/build/unit";
const COSCO_QUERY: &str = "parseType=bulidstatic&webId=140&tplSetId=2dDr1oEGZ4ratWiMZmIYk&pageType=channel&tagId=%E6%A0%8F%E7%9B%AElist&editType=null&pageId=pMjSRJ0tNimBinX3PDMe4";

/// 中国远洋海运报：首页栏目接口返回近期各版列表，整版图 1028×1578。
async fn cosco_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!("{COSCO_API}?{COSCO_QUERY}");
    let response = client
        .get(&url)
        // 该站 WAF 会对“Chrome UA + 非 Chrome TLS 指纹”的组合下发挑战页，简短的 UA 反而放行。
        .header(reqwest::header::USER_AGENT, "Mozilla/5.0")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("json"));
    if !is_json {
        // WAF 挑战页（间歇出现），当作当日无版面。
        return Ok(None);
    }
    let json: Value = serde_json::from_str(&response.text().await?).unwrap_or(Value::Null);
    let Some(html) = json["data"]["html"].as_str() else {
        return Ok(None);
    };
    let target = date.format("%Y.%m.%d").to_string();
    let document = Html::parse_document(html);
    let item_selector = Selector::parse("li").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let image_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let base = Url::parse("https://newspaper.coscoshipping.com/")?;
    let mut entries: Vec<(u32, PdfLink)> = Vec::new();
    for item in document.select(&item_selector) {
        let text = item.text().collect::<Vec<_>>().join(" ");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if !text.contains(&target) {
            continue;
        }
        let Some(image) = item
            .select(&image_selector)
            .next()
            .and_then(|image| image.value().attr("src"))
        else {
            continue;
        };
        let label = text
            .split_whitespace()
            .find(|part| part.starts_with("第") && part.contains("版"))
            .unwrap_or("");
        let number: u32 = label
            .trim_start_matches('第')
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap_or((entries.len() + 1) as u32);
        let name = text
            .split_once('：')
            .map(|(_, rest)| rest.trim())
            .unwrap_or("");
        let section_title = if name.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("{number:02} {name}")
        };
        entries.push((
            number,
            PdfLink {
                url: base.join(image).with_context(|| format!("invalid image URL: {image}"))?,
                section_title,
                news_titles: Vec::new(),
            },
        ));
    }
    entries.sort_by_key(|entry| entry.0);
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}


fn decode_html_title(raw: &str) -> String {
    let once = Html::parse_fragment(raw)
        .root_element()
        .text()
        .collect::<Vec<_>>()
        .join("");
    let twice = Html::parse_fragment(&once)
        .root_element()
        .text()
        .collect::<Vec<_>>()
        .join(" ");
    twice.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// 中国民族报：findBmMenuPub 给出各版的 BM、JPPATH 与 IRCATELOG（bc 字段），
/// getBmDetailPub 按版号返回 DOCTITLE 作为二级标题。
/// 整版资源优先用 PDPATH（每版 PDF），没有时退回 JPPATH_ZT（原图 4227×6378），
/// 再退回 JPPATH（350×528）。
const HSCB_BASE: &str = "https://szb.hscbw.com:8081";

/// 华声晨报：index.htm 的版面导航列出各版名称与整版 PDF。
async fn hscb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let base = format!("{HSCB_BASE}/hscb/{stamp}/html");
    let index_url = format!("{base}/index.htm");
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let block_selector = Selector::parse("div.bmml_con_div")
        .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let name_selector =
        Selector::parse("a.bmml-tit").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let pdf_selector =
        Selector::parse("a.pdf").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let base_url = Url::parse(&format!("{base}/"))?;
    let mut links = Vec::new();
    for block in document.select(&block_selector) {
        let Some(name) = block
            .select(&name_selector)
            .next()
            .map(|anchor| anchor.text().collect::<Vec<_>>().join(" "))
            .map(|name| name.split_whitespace().collect::<Vec<_>>().join(" "))
        else {
            continue;
        };
        let Some(pdf) = block
            .select(&pdf_selector)
            .next()
            .and_then(|anchor| anchor.value().attr("href"))
            .filter(|href| href.ends_with(".pdf"))
        else {
            continue;
        };
        let section_title = match name.split_once('：') {
            Some((head, tail)) => {
                let number = head
                    .trim_start_matches('第')
                    .trim_end_matches('版')
                    .parse::<u32>()
                    .map(|value| format!("{value:02}"))
                    .unwrap_or_else(|_| head.to_owned());
                format!("{number} {}", tail.trim())
            }
            None => name,
        };
        links.push(PdfLink {
            url: base_url
                .join(pdf)
                .with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const GXRB_API: &str = "https://ssw.gxrb.com.cn/json/interface/epaper/api.php";
const GXRB_MEDIA_BASE: &str = "https://ssw.gxrb.com.cn/";

/// 广西日报系：api.php 的 H5 版面页列出各版整版图与文章标题。
/// 接口对无当期的日期会静默返回最近一期，因此校验页面标题中的日期。
async fn gxrb_family_pages(
    client: &Client,
    date: NaiveDate,
    code: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let url = format!("{GXRB_API}?name={code}&date={day}");
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let title = text
        .split_once("<title>")
        .and_then(|(_, rest)| rest.split_once('<'))
        .map(|(title, _)| title.trim())
        .unwrap_or("");
    if !title.starts_with(&day) {
        return Ok(None);
    }
    let base = Url::parse(GXRB_MEDIA_BASE)?;
    let image_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let area_selector =
        Selector::parse("area").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut entries: Vec<(u32, PdfLink)> = Vec::new();
    for chunk in text.split("<div class=\"swiper-slide\">").skip(1) {
        let fragment = Html::parse_fragment(chunk);
        let Some(image) = fragment
            .select(&image_selector)
            .next()
            .and_then(|image| image.value().attr("s"))
        else {
            continue;
        };
        let number = fragment
            .select(&image_selector)
            .next()
            .and_then(|image| image.value().attr("id"))
            .and_then(|id| id.strip_prefix("pic-"))
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or((entries.len() + 1) as u32);
        let mut titles: Vec<String> = Vec::new();
        for area in fragment.select(&area_selector) {
            if let Some(title) = area.value().attr("title") {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        entries.push((
            number,
            PdfLink {
                url: base
                    .join(image)
                    .with_context(|| format!("invalid image URL: {image}"))?,
                section_title: format!("第{number:02}版"),
                news_titles: titles,
            },
        ));
    }
    entries.sort_by_key(|entry| entry.0);
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const JNSB_BASE: &str = "http://jnsb.e23.cn";
const JNSB_INDEX: &str = "http://rkb.e23.cn/index.json";

/// rkb.e23.cn/index.json 列出各报最新一期：paperCode → paperDate（毫秒时间戳）。
async fn jnsb_latest_date(client: &Client, code: &str) -> Result<Option<NaiveDate>> {
    let response = client
        .get(JNSB_INDEX)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {JNSB_INDEX}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{JNSB_INDEX} returned an error"))?
        .text()
        .await?;
    let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    for entry in json.as_array().into_iter().flatten() {
        if entry["paperCode"].as_str().map(str::trim) != Some(code) {
            continue;
        }
        if let Some(millis) = entry["paperDate"].as_i64() {
            let seconds = millis / 1000 + 8 * 3600;
            if let Some(day) = chrono::DateTime::from_timestamp(seconds, 0) {
                return Ok(Some(day.date_naive()));
            }
        }
    }
    Ok(None)
}

/// 济南日报系：index.json 给出最新版面日期，data.json 给出各版整版图与文章标题。
async fn jnsb_family_pages(
    client: &Client,
    date: NaiveDate,
    code: &str,
) -> Result<Option<Vec<PdfLink>>> {
    if jnsb_latest_date(client, code).await? != Some(date) {
        return Ok(None);
    }
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!("{JNSB_BASE}/{code}/html/{}/{stamp}/data.json", date.format("%Y"));
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("json"));
    if response.status() == reqwest::StatusCode::NOT_FOUND || !is_json {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let base = Url::parse(&url)?;
    let mut entries: Vec<(String, PdfLink)> = Vec::new();
    for page in json.as_array().into_iter().flatten() {
        let Some(image) = page["pageImg"].as_str() else {
            continue;
        };
        let number = page["pageNo"].as_str().unwrap_or("").trim().to_owned();
        let name = page["pageName"].as_str().unwrap_or("").trim();
        let section_title = if name.is_empty() {
            number.clone()
        } else {
            format!("{number} {name}").trim().to_owned()
        };
        let mut news_titles: Vec<String> = Vec::new();
        if let Some(articles) = page["onePageArticleList"].as_array() {
            for article in articles {
                if let Some(title) = article["mainTitle"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !news_titles.contains(&title) {
                        news_titles.push(title);
                    }
                }
            }
        }
        entries.push((
            number,
            PdfLink {
                url: base
                    .join(image)
                    .with_context(|| format!("invalid image URL: {image}"))?,
                section_title,
                news_titles,
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const ABRB_BASE: &str = "https://www.abadaily.com/abrbs/abrb";

/// 阿坝日报：各版 colNN.html 的 PDF 地址以纯文本形式写在页面中。
async fn abrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = format!("{}/{:02}", date.format("%Y%m"), date.day());
    let mut links = Vec::new();
    for number in 1..=100u32 {
        let url = format!("{ABRB_BASE}/{stamp}/col{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            break;
        };
        let mut pdf = None;
        for (index, _) in html.match_indices(".pdf") {
            let end = index + 4;
            if let Some(start) = html[..end].rfind("https://www.abadaily.com/") {
                pdf = Some(&html[start..end]);
                break;
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        links.push(PdfLink {
            url: Url::parse(pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title: clean_title(&html, (number - 1) as usize),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const XINAIR_BASE: &str = "https://h5.newaircloud.com/api";
const XINAIR_VERSION: &str = "1.0";
const XINAIR_SOURCE: &str = "1";

fn md5_hex(text: &str) -> String {
    use md5::{Digest, Md5};
    format!("{:x}", Md5::digest(text.as_bytes()))
}

fn sha1_hex(text: &str) -> String {
    use sha1::{Digest, Sha1};
    format!("{:x}", Sha1::digest(text.as_bytes()))
}

struct XinairSign {
    tenant: String,
    nonce: String,
    timestamp: String,
    device: String,
    src_key: String,
}

/// newaircloud 接口的签名参数：tenant=md5(md5(sid))，srcKey=tenant+nonce+timestamp+version。
fn xinair_sign_params(sid: &str) -> XinairSign {
    let tenant = md5_hex(&md5_hex(sid));
    let nonce = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
        .chars()
        .take(36)
        .collect::<String>();
    let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let device = format!("{}device", uuid::Uuid::new_v4().simple());
    let src_key = format!("{tenant}{nonce}{timestamp}{XINAIR_VERSION}");
    XinairSign { tenant, nonce, timestamp, device, src_key }
}

/// 西宁晚报（newaircloud）：先取 authtoken，再按日期取各版整版图与文章标题。
/// sign = sha1(srcKey + 参数值拼接 + deviceID + source [+ authtoken])。
async fn xinair_pages(
    client: &Client,
    date: NaiveDate,
    sid: &str,
    cid: &str,
    api: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let sign = xinair_sign_params(sid);
    let token_sign = sha1_hex(&format!("{}{}{}", sign.src_key, sign.device, XINAIR_SOURCE));
    let token_url = format!("{api}/getAppToken");
    let response = client
        .post(&token_url)
        .header("tenant", &sign.tenant)
        .header("nonce", &sign.nonce)
        .header("timestamp", &sign.timestamp)
        .header("version", XINAIR_VERSION)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .form(&[
            ("sid", sid),
            ("deviceID", &sign.device),
            ("source", XINAIR_SOURCE),
            ("sign", &token_sign),
        ])
        .send()
        .await
        .with_context(|| format!("requesting {token_url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{token_url} returned an error"))?
        .text()
        .await?;
    let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let Some(token) = json["authtoken"].as_str() else {
        return Ok(None);
    };
    let token = token.to_owned();

    let sign = xinair_sign_params(sid);
    let layout_sign = sha1_hex(&format!(
        "{}{}{}{}{}",
        sign.src_key, cid, sign.device, XINAIR_SOURCE, token
    ));
    let mut url = Url::parse(&format!("{api}/getLayoutsDy"))?;
    url.query_pairs_mut()
        .append_pair("sid", sid)
        .append_pair("cid", cid)
        .append_pair("date", &day)
        .append_pair("version", "1")
        .append_pair("deviceID", &sign.device)
        .append_pair("source", XINAIR_SOURCE)
        .append_pair("sign", &layout_sign);
    let response = client
        .get(url.clone())
        .header("tenant", &sign.tenant)
        .header("nonce", &sign.nonce)
        .header("timestamp", &sign.timestamp)
        .header("version", XINAIR_VERSION)
        .header("authtoken", &token)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let json: Value = serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let mut links = Vec::new();
    for layout in json["layouts"].as_array().into_iter().flatten() {
        let Some(image) = layout["picUrl"].as_str() else {
            continue;
        };
        // 图片服务支持 @{宽度}w 后缀：按版面逻辑宽度取图，至少 2000 宽。
        let width = layout["width"]
            .as_u64()
            .or_else(|| layout["width"].as_str().and_then(|value| value.parse().ok()))
            .unwrap_or(0);
        let image = format!("{image}@{}w", width.max(2000));
        let mut parts: Vec<&str> = Vec::new();
        for part in [
            layout["layoutName"].as_str().unwrap_or("").trim(),
            layout["name"].as_str().unwrap_or("").trim(),
        ] {
            if !part.is_empty() && !parts.contains(&part) {
                parts.push(part);
            }
        }
        let label = parts.join(" ");
        let mut titles: Vec<String> = Vec::new();
        for item in layout["list"].as_array().into_iter().flatten() {
            if let Some(title) = item["title"].as_str() {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        links.push(PdfLink {
            url: Url::parse(&image).with_context(|| format!("invalid image URL: {image}"))?,
            section_title: if label.is_empty() { "版面".to_owned() } else { label },
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CAAC_BASE: &str = "http://epaper.caacmedia.cn:81";
const CAAC_CHANNEL: &str = "12168";

fn caac_section(html: &str) -> Option<(u32, String)> {
    let mut rest = html;
    while let Some(position) = rest.find('第') {
        let tail = &rest[position + '第'.len_utf8()..];
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            rest = tail;
            continue;
        }
        let after = tail[digits.len()..].trim_start();
        if let Some(after) = after.strip_prefix('版') {
            let after = after
                .trim_start()
                .trim_start_matches(['：', ':'])
                .trim_start();
            let name: String = after
                .chars()
                .take_while(|c| !matches!(c, '<' | '\'' | '"' | '\r' | '\n'))
                .collect();
            return Some((digits.parse().unwrap_or(0), name.trim().to_owned()));
        }
        rest = tail;
    }
    None
}

/// 中国民航报：搜索页按日期+版面号给出每版 PDF、版名与文章标题（GBK 页面）。
async fn caac_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y.%m.%d").to_string();
    let base = Url::parse(&format!("{CAAC_BASE}/"))?;
    let title_selector =
        Selector::parse("span#datalist span").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=24u32 {
        let url = format!(
            "{CAAC_BASE}/search?channelid={CAAC_CHANNEL}&searchword=pubdate={day}*page2={number:03}"
        );
        let Some(html) = fetch_gbk(client, &url).await? else {
            break;
        };
        let mut pdf = None;
        for (index, _) in html.match_indices(".pdf") {
            let end = index + 4;
            if let Some(start) = html[..end].rfind("/pdffiles/") {
                let candidate = &html[start..end];
                if candidate.contains(['"', '\'', ' ', '#']) {
                    continue;
                }
                pdf = Some(candidate);
                break;
            }
        }
        let Some(pdf) = pdf else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let section_title = match caac_section(&html) {
            Some((number, name)) if !name.is_empty() => format!("{number:02} {name}"),
            Some((number, _)) => format!("第{number:02}版"),
            None => format!("第{number:03}版"),
        };
        let document = Html::parse_document(&html);
        let mut news_titles: Vec<String> = Vec::new();
        for span in document.select(&title_selector) {
            let title = span
                .text()
                .collect::<Vec<_>>()
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        links.push(PdfLink {
            url: base
                .join(pdf)
                .with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title,
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CNFOOD_BASE: &str = "https://www.cnfood.cn";

/// 中国食品报：电子报按 index 逐版给出整版图，热点区域给出文章标题。
async fn cnfood_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let image_selector = Selector::parse("div.electronic-paper > a")
        .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let img_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let hotspot_selector = Selector::parse("a.electronic-hotspot")
        .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links: Vec<PdfLink> = Vec::new();
    for index in 0..100 {
        let url = format!("{CNFOOD_BASE}/electronic?qdate={day}&index={index}");
        let Some(html) = fetch_html(client, &url).await? else {
            break;
        };
        let document = Html::parse_document(&html);
        let mut found = None;
        for anchor in document.select(&image_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            if !href.contains("/spbao/") || !(href.ends_with(".png") || href.ends_with(".jpg")) {
                continue;
            }
            let alt = anchor
                .select(&img_selector)
                .next()
                .and_then(|img| img.value().attr("alt"))
                .unwrap_or("");
            found = Some((href.to_owned(), alt.to_owned()));
            break;
        }
        let Some((href, alt)) = found else {
            break;
        };
        if links.iter().any(|link| link.url.as_str() == href) {
            // 超出最后一版后站点会回绕到第 1 版。
            break;
        }
        let rest = alt.trim_start_matches(&day).trim();
        let (number_text, name) = rest.split_once('版').unwrap_or((rest, ""));
        let number = number_text.trim().trim_start_matches('第').trim();
        let name = name.trim_start_matches(['：', ':']).trim();
        let section_title = match number.parse::<u32>() {
            Ok(value) => format!("{value:02} {name}").trim().to_owned(),
            Err(_) if rest.is_empty() => format!("第{:02}版", index + 1),
            Err(_) => rest.to_owned(),
        };
        let mut news_titles: Vec<String> = Vec::new();
        for anchor in document.select(&hotspot_selector) {
            if let Some(title) = anchor.value().attr("title") {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
            }
        }
        links.push(PdfLink {
            url: Url::parse(&href).with_context(|| format!("invalid image URL: {href}"))?,
            section_title,
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const RMYDB_BASE: &str = "https://rmydb.cnii.com.cn";

/// 人民邮电：data.json 给出各版整版图与文章标题。
async fn rmydb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!("{RMYDB_BASE}/html/{}/{stamp}/data.json", date.format("%Y"));
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let base = Url::parse(&url)?;
    let mut entries: Vec<(String, PdfLink)> = Vec::new();
    for page in json.as_array().into_iter().flatten() {
        let Some(image) = page["pageImg"].as_str() else {
            continue;
        };
        let number = page["pageNo"].as_str().unwrap_or("").trim().to_owned();
        let name = page["pageName"].as_str().unwrap_or("").trim();
        let section_title = if name.is_empty() {
            number.clone()
        } else {
            format!("{number} {name}").trim().to_owned()
        };
        let mut news_titles: Vec<String> = Vec::new();
        if let Some(articles) = page["onePageArticleList"].as_array() {
            for article in articles {
                if let Some(title) = article["mainTitle"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !news_titles.contains(&title) {
                        news_titles.push(title);
                    }
                }
            }
        }
        entries.push((
            number,
            PdfLink {
                url: base
                    .join(image)
                    .with_context(|| format!("invalid image URL: {image}"))?,
                section_title,
                news_titles,
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const ZMDXW_BASE: &str = "https://www.zmdxw.com";

/// 中煤地质报：日期页列出各版链接，每版页面含整版 PDF。
async fn zmdxw_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let url = format!("{ZMDXW_BASE}/index/index/index.html?markdate={day}");
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let mut links: Vec<String> = Vec::new();
    for chunk in html.split("release_id=").skip(1) {
        let Some((release, rest)) = chunk.split_once("paper_id=") else {
            continue;
        };
        let release: String = release.chars().take_while(|c| c.is_ascii_digit()).collect();
        let paper: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if release.is_empty() || paper.is_empty() {
            continue;
        }
        let link = format!("/index/index/index.html?release_id={release}&paper_id={paper}");
        if !links.contains(&link) {
            links.push(link);
        }
    }
    if links.is_empty() {
        links.push(String::new());
    }
    let mut pages: Vec<(u32, PdfLink)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for link in links {
        let page_html = if link.is_empty() {
            html.clone()
        } else {
            match fetch_html(client, &format!("{ZMDXW_BASE}{link}")).await? {
                Some(page_html) => page_html,
                None => continue,
            }
        };
        let mut pdf = None;
        for (index, _) in page_html.match_indices(".pdf") {
            let end = index + 4;
            if let Some(start) = page_html[..end].rfind("/data/attached/pdf/") {
                pdf = Some(&page_html[start..end]);
                break;
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        if !seen.insert(pdf.to_owned()) {
            continue;
        }
        let mut number = None;
        let mut rest = page_html.as_str();
        while let Some(position) = rest.find('第') {
            let tail = &rest[position + '第'.len_utf8()..];
            let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() && tail[digits.len()..].starts_with('版') {
                number = digits.parse::<u32>().ok();
                break;
            }
            rest = tail;
        }
        let number = number.unwrap_or((pages.len() + 1) as u32);
        pages.push((
            number,
            PdfLink {
                url: Url::parse(&format!("{ZMDXW_BASE}{pdf}"))
                    .with_context(|| format!("invalid PDF URL: {pdf}"))?,
                section_title: format!("第{number:02}版"),
                news_titles: Vec::new(),
            },
        ));
    }
    pages.sort_by_key(|page| page.0);
    let links: Vec<_> = pages.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const NTFABU_BASE: &str = "https://nginx-ntfb.ntfabu.com/ntfb/zgnt";

/// 南通日报/江海晚报：版面页之间没有相互链接，按 node_A01、A02… 顺序探测，每版取 PDF。
async fn ntfabu_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("{NTFABU_BASE}/{paper}/pc");
    let stamp = format!("{}/{:02}", date.format("%Y%m"), date.day());
    let title_selector =
        Selector::parse("title").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for number in 1..=100u32 {
        let url = format!("{base}/layout/{stamp}/node_A{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            break;
        };
        let document = Html::parse_document(&html);
        let pdf_selector =
            Selector::parse("span.pdfUrl").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
        // 真实 PDF 地址在 HTML 注释的 href 里（data-pdfUrl 恒为首页 PDF），按原文扫描。
        let mut pdf = None;
        for (index, _) in html.match_indices(".pdf") {
            let end = index + 4;
            if let Some(start) = html[..end].rfind("href=\"") {
                let candidate = &html[start + 6..end];
                if !candidate.contains(['"', '\'', ' ', '<', '>']) {
                    pdf = Some(candidate.to_owned());
                    break;
                }
            }
        }
        if pdf.is_none() {
            pdf = document
                .select(&pdf_selector)
                .next()
                .and_then(|span| span.value().attr("data-pdfurl"))
                .map(str::to_owned);
        }
        let Some(pdf) = pdf else {
            continue;
        };
        if !seen.insert(pdf.clone()) {
            continue;
        }
        let title = document
            .select(&title_selector)
            .next()
            .map(|element| element.text().collect::<Vec<_>>().join(" "))
            .map(|title| title.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        let section_title = if title.is_empty() {
            format!("第A{number:02}版")
        } else {
            format!("A{number:02} {title}")
        };
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url
                .join(&pdf)
                .with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const WHNEWS_LIST: &str = "https://www.whnews.cn/news/node_34286.htm";

/// 威海日报：掌上日报栏目每天一个条目，条目页内是各版整版图，拼接为 PDF。
async fn whnews_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let target = date.format("%Y-%m-%d").to_string();
    let Some(html) = fetch_html(client, WHNEWS_LIST).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut link = None;
    for anchor in document.select(&anchor_selector) {
        let text = anchor.text().collect::<Vec<_>>().join(" ");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.contains("威海日报") && text.contains(&target) {
            if let Some(href) = anchor.value().attr("href") {
                link = Some(href.to_owned());
                break;
            }
        }
    }
    let Some(link) = link else {
        return Ok(None);
    };
    let list_url = Url::parse(WHNEWS_LIST)?;
    let content_url = list_url.join(&link)?;
    let Some(content) = fetch_html(client, content_url.as_str()).await? else {
        return Ok(None);
    };
    let body = match content.find("<!--enpcontent-->") {
        Some(index) => &content[index + "<!--enpcontent-->".len()..],
        None => &content,
    };
    let mut images: Vec<Url> = Vec::new();
    for chunk in body.split("src=\"").skip(1) {
        let source = chunk.split('"').next().unwrap_or("");
        if !source.contains("attachement") {
            continue;
        }
        if let Ok(image) = content_url.join(source) {
            if !images.contains(&image) {
                images.push(image);
            }
        }
    }
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, image)| PdfLink {
                    url: image,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

const CQLIVING_API: &str =
    "https://gatewayapi.cqliving.com/cqliving-boot-zwy-pcnews/news/paper";
const CQLIVING_EX_API: &str = "https://exapi.cqliving.com/news/paper";

async fn cqliving_post(
    client: &Client,
    api: &str,
    endpoint: &str,
    form: &[(&str, String)],
) -> Result<Option<Value>> {
    let url = format!("{api}/{endpoint}");
    let response = client
        .post(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .form(form)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    Ok(Some(serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// cqliving 平台：期刊列表定位当日一期，editions 给出各版 PDF/图片与文章列表。
/// 接口只返回早于查询日期的期刊，因此用次日查询；列表中没有请求日期时
/// 视为当日无版面，交给统一的往前回退逻辑处理，保证输出日期与内容一致。
async fn cqliving_pages(
    client: &Client,
    date: NaiveDate,
    app_id: &str,
) -> Result<Option<Vec<PdfLink>>> {
    cqliving_pages_with(client, date, app_id, CQLIVING_API, "").await
}

async fn cqliving_pages_with(
    client: &Client,
    date: NaiveDate,
    app_id: &str,
    api: &str,
    suffix: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let query_date = (date + chrono::Days::new(1))
        .format("%Y-%m-%d")
        .to_string();
    let app = app_id.to_owned();
    let Some(listing) = cqliving_post(
        client,
        api,
        &format!("period/list{suffix}"),
        &[("appId", app.clone()), ("limit", "10".to_owned()), ("date", query_date)],
    )
    .await?
    else {
        return Ok(None);
    };
    let target = date.format("%Y-%m-%d").to_string();
    let Some(period) = listing["data"].as_array().into_iter().flatten().find(|entry| {
        entry["periodicalDate"].as_str().unwrap_or("").starts_with(&target)
    }) else {
        return Ok(None);
    };
    let per_id = period["id"].to_string();
    let Some(editions) = cqliving_post(client, api, &format!("editions{suffix}"), &[("appId", app.clone()), ("perId", per_id)]).await?
    else {
        return Ok(None);
    };
    let mut entries: Vec<(u32, PdfLink)> = Vec::new();
    for page in editions["data"].as_array().into_iter().flatten() {
        let image = page["pdfUrl"]
            .as_str()
            .filter(|value| !value.is_empty())
            .or_else(|| page["img"].as_str().filter(|value| !value.is_empty()));
        let Some(image) = image else {
            continue;
        };
        let page_id = page["id"].to_string();
        let news = cqliving_post(client, api, &format!("newsList{suffix}"), &[("appId", app.clone()), ("pageId", page_id)])
            .await?
            .unwrap_or(Value::Null);
        let mut titles: Vec<String> = Vec::new();
        for item in news["data"].as_array().into_iter().flatten() {
            if let Some(title) = item["title"].as_str() {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        let number: u32 = page["pageCode"]
            .as_str()
            .and_then(|value| value.parse().ok())
            .unwrap_or((entries.len() + 1) as u32);
        let name = page["pageName"].as_str().unwrap_or("").trim();
        entries.push((
            number,
            PdfLink {
                url: Url::parse(image).with_context(|| format!("invalid image URL: {image}"))?,
                section_title: format!("{number:02} {name}").trim().to_owned(),
                news_titles: titles,
            },
        ));
    }
    entries.sort_by_key(|entry| entry.0);
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const RC_BASE: &str = "http://epaper.cqrc.org.cn/web";

/// 荣昌报：优先 PDF，PDF 不可用时回退整版图。
async fn rc_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index_url = format!(
        "{RC_BASE}/{}{:02}/{:02}/node_01.html",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&index_url)?;
    let mut nodes = node_urls(&base, &html)?;
    nodes.sort_by_key(|url| node_number(url));
    if nodes.is_empty() {
        nodes.push(base.clone());
    }
    let fetch = |node: &Url| {
        let node = node.clone();
        let html = html.clone();
        let base = base.clone();
        async move {
            if node == base {
                Ok(Some(html))
            } else {
                fetch_html(client, node.as_str()).await
            }
        }
    };
    let mut pdf_links: Vec<PdfLink> = Vec::new();
    for node in &nodes {
        let Some(page_html) = fetch(node).await? else {
            continue;
        };
        let mut pdf = None;
        for (index, _) in page_html.match_indices(".pdf") {
            let end = index + 4;
            if let Some(start) = page_html[..end].rfind("../../att/") {
                pdf = Some(&page_html[start..end]);
                break;
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        pdf_links.push(PdfLink {
            url: node.join(pdf)?,
            section_title: clean_title(&page_html, pdf_links.len()),
            news_titles: Vec::new(),
        });
    }
    if let Some(first) = pdf_links.first() {
        let accessible = client
            .head(first.url.clone())
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        if accessible {
            return Ok(Some(pdf_links));
        }
    }
    let img_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut image_links: Vec<PdfLink> = Vec::new();
    for node in &nodes {
        let Some(page_html) = fetch(node).await? else {
            continue;
        };
        let document = Html::parse_document(&page_html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|image| image.value().attr("src"))
            .find(|src| src.contains("/pic/"))
        else {
            continue;
        };
        let mut image_url = node.join(image)?;
        for suffix in [".1", ".2"] {
            if image_url.as_str().ends_with(suffix) {
                if let Ok(stripped) = Url::parse(image_url.as_str().trim_end_matches(suffix)) {
                    image_url = stripped;
                }
            }
        }
        image_links.push(PdfLink {
            url: image_url,
            section_title: clean_title(&page_html, image_links.len()),
            news_titles: Vec::new(),
        });
    }
    Ok(if image_links.is_empty() { None } else { Some(image_links) })
}

const CSGYB_BASE: &str = "https://www.csgyb.com.cn";

/// 慈善公益报：首页找电子报入口，往期页按日期选期，期内各版图片拼成 PDF。
async fn csgyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let Some(home) = fetch_gbk(client, &format!("{CSGYB_BASE}/")).await? else {
        return Ok(None);
    };
    let site = Url::parse(&format!("{CSGYB_BASE}/"))?;
    let Some(entry) = home
        .split("href=\"")
        .skip(1)
        .map(|chunk| chunk.split('"').next().unwrap_or(""))
        .find(|href| href.contains("/dzb/") && href.ends_with(".htm"))
    else {
        return Ok(None);
    };
    let archive_url = site.join(entry)?;
    let Some(archive) = fetch_gbk(client, archive_url.as_str()).await? else {
        return Ok(None);
    };
    let target = format!("{}月{}日", date.month(), date.day());
    let mut issue_url = None;
    for chunk in archive.split("<a ").skip(1) {
        let Some(href) = chunk
            .split("href=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        else {
            continue;
        };
        let label_raw = chunk.split('>').nth(1).unwrap_or("");
        let label = Html::parse_fragment(label_raw)
            .root_element()
            .text()
            .collect::<Vec<_>>()
            .join(" ");
        let label = label.split_whitespace().collect::<Vec<_>>().join("");
        if label.contains('期') && label.contains(&target) {
            issue_url = Some(archive_url.join(href)?);
            break;
        }
    }
    let Some(issue_url) = issue_url else {
        return Ok(None);
    };
    let Some(html) = fetch_gbk(client, issue_url.as_str()).await? else {
        return Ok(None);
    };
    let mut links = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for chunk in html.split("src=\"").skip(1) {
        let source = chunk.split('"').next().unwrap_or("");
        if !source.to_ascii_lowercase().ends_with(".jpg") {
            continue;
        }
        let Ok(image) = issue_url.join(source) else {
            continue;
        };
        if !seen.insert(image.to_string()) {
            continue;
        }
        links.push(PdfLink {
            url: image,
            section_title: format!("第{:02}版", links.len() + 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const XMB_BASE: &str = "https://szb.farmer.com.cn/xmb/zgxmsyb";
const YYB_BASE: &str = "https://szb.farmer.com.cn/yyb/zgyyb";

/// 中国畜牧兽医报：data.json 给出每版 PDF 与版名（pageImg 仅 390×559 缩略图）。
async fn xmb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    farmer_pages(client, date, XMB_BASE).await
}

async fn yyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    farmer_pages(client, date, YYB_BASE).await
}

async fn farmer_pages(
    client: &Client,
    date: NaiveDate,
    base: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let data_url = format!("{base}/html/{}/{stamp}/data.json", date.format("%Y"));
    // 站点对 HTML/JSON 强制 gzip，复用农民日报的 gzip 文本抓取。
    let Some(text) = nyrb_text(client, &data_url).await? else {
        return Ok(None);
    };
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {data_url}"))?;
    let mut links = Vec::new();
    for (index, page) in json.as_array().into_iter().flatten().enumerate() {
        let Some(pdf) = page["pdfHref"].as_str() else {
            continue;
        };
        let number = page["pageNo"]
            .as_u64()
            .map(|value| value as u32)
            .or_else(|| page["pageNo"].as_str().and_then(|value| value.parse().ok()))
            .unwrap_or((index + 1) as u32);
        let href = page["pageHref"].as_str().unwrap_or("");
        let page_url = if href.is_empty() {
            data_url.clone()
        } else {
            format!("{base}/html/{}/{stamp}/{stamp}_{number}/{href}", date.format("%Y"))
        };
        let mut titles: Vec<String> = Vec::new();
        for item in page["onePageArticleList"].as_array().into_iter().flatten() {
            if let Some(title) = item["mainTitle"].as_str() {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        let name = page["pageName"].as_str().unwrap_or("").trim();
        links.push(PdfLink {
            url: Url::parse(&page_url)?.join(pdf)?,
            section_title: format!("{number:02} {name}").trim().to_owned(),
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const SXRB_BASE: &str = "https://epaper.sxrb.com";

fn sxrb_resource_urls(html: &str, attribute: &str, needle: &str, suffix: &str, skip: &[&str]) -> Vec<Url> {
    let mut urls: Vec<Url> = Vec::new();
    for chunk in html.split(attribute).skip(1) {
        let raw = chunk.split('"').next().unwrap_or("");
        if !raw.contains(needle) || !raw.ends_with(suffix) || skip.iter().any(|end| raw.ends_with(end)) {
            continue;
        }
        if let Ok(url) = Url::parse(raw) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}

/// 山西日报/山西晚报：方正 PC 版面。
/// 版面标题与新闻标题取自 HTML（h3.h3Class 与 ul.ulClass），资源优先每版 PDF，
/// PDF 不可用时回退整版图。
async fn sxrb_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let index_url = format!(
        "{SXRB_BASE}/{paper}/pc/column/{}/{}/col01.html",
        date.format("%Y%m"),
        date.format("%d")
    );
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let h3_selector =
        Selector::parse("h3.h3Class").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let ul_selector =
        Selector::parse("ul.ulClass").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let span_selector =
        Selector::parse("span").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut lists: HashMap<String, Vec<String>> = HashMap::new();
    for list in document.select(&ul_selector) {
        let id = list.value().attr("id").unwrap_or("").to_owned();
        let mut titles: Vec<String> = Vec::new();
        for span in list.select(&span_selector) {
            let title = span
                .text()
                .collect::<Vec<_>>()
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
        }
        lists.insert(id, titles);
    }
    let mut entries: Vec<PdfLink> = Vec::new();
    for heading in document.select(&h3_selector) {
        let Some(pdf) = heading.value().attr("data-pdfurl") else {
            continue;
        };
        let text = heading
            .text()
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
        let name = text
            .split_once('版')
            .map(|(_, rest)| rest.trim_start_matches(['：', ':']).trim())
            .unwrap_or("");
        let section_title = match digits.parse::<u32>() {
            Ok(number) => format!("{number:02} {name}").trim().to_owned(),
            Err(_) => text,
        };
        entries.push(PdfLink {
            url: Url::parse(pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title,
            news_titles: lists.get(&digits).cloned().unwrap_or_default(),
        });
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let first = entries
        .first()
        .map(|entry| entry.url.clone())
        .context("山西日报系 PDF 列表为空")?;
    let accessible = client
        .head(first)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .map(|response| response.status().is_success())
        .unwrap_or(false);
    if accessible {
        return Ok(Some(entries));
    }
    let images = sxrb_resource_urls(&html, "src=\"", "/pc/pic/", ".jpg", &["_m.jpg", "_s.jpg"]);
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

/// 潍坊日报/晚报：IssueIndex → 头版；头版 HTML 的版次目录给出各版名称，逐版取 PDF。
/// 版面页没有文章列表，因此只生成一级书签。
async fn weifang_pages(client: &Client, date: NaiveDate, host: &str) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("http://{host}.wfnews.com.cn/content/{}", date.format("%Y%m%d"));
    let index_url = format!("{base}/IssueIndex.htm");
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let Some(refresh) = meta_refresh_url(&html) else {
        return Ok(None);
    };
    let index_base = Url::parse(&index_url)?;
    let first_url = index_base.join(refresh)?;
    let Some(first_html) = fetch_html(client, first_url.as_str()).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&first_html);
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links: Vec<PdfLink> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.starts_with("Page") || !href.ends_with(".htm") {
            continue;
        }
        let text = anchor.text().collect::<Vec<_>>().join(" ");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some((number, name)) = text.split_once('版') else {
            continue;
        };
        let Ok(number) = number.trim().parse::<u32>() else {
            continue;
        };
        let name = name.trim_start_matches([':', '：']).trim();
        let page_url = first_url.join(href)?;
        let Some(page_html) = fetch_html(client, page_url.as_str()).await? else {
            continue;
        };
        let mut pdf = None;
        for (index, _) in page_html.match_indices(".pdf") {
            let end = index + 4;
            if let Some(start) = page_html[..end].rfind("href=\"") {
                let candidate = &page_html[start + 6..end];
                if !candidate.contains(['"', '\'', ' ', '<', '>']) {
                    pdf = Some(candidate);
                    break;
                }
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        let pdf_url = page_url.join(pdf)?;
        if !seen.insert(pdf_url.to_string()) {
            continue;
        }
        let page_document = Html::parse_document(&page_html);
        let overlink_selector = Selector::parse("a.overlink")
            .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
        let mut news_titles: Vec<String> = Vec::new();
        for anchor in page_document.select(&overlink_selector) {
            let value = anchor.value();
            // 静态页面用 neirong，浏览器渲染后为 title。
            let Some(title) = value.attr("title").or_else(|| value.attr("neirong")) else {
                continue;
            };
            let title = decode_html_title(title);
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        links.push(PdfLink {
            url: pdf_url,
            section_title: format!("{number:02} {name}").trim().to_owned(),
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 南充日报/南充晚报：{date}-{pageno}.json 给出各版 PDF、整版图与文章标题。
/// PDF 不可下载时回退 pageimage。
async fn nanchong_pages(
    client: &Client,
    date: NaiveDate,
    host: &str,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let root = format!("http://{host}/upload/{paper}/{stamp}");
    let root_url = Url::parse(&format!("{root}/"))?;

    async fn fetch(client: &Client, root: &str, stamp: &str, pageno: &str) -> Result<Option<Value>> {
        let url = format!("{root}/{stamp}-{pageno}.json");
        let Some(text) = fetch_html(client, &url).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&text).unwrap_or(Value::Null)))
    }

    let Some(first) = fetch(client, &root, &stamp, "A1").await? else {
        return Ok(None);
    };
    let mut pages: Vec<PdfLink> = Vec::new();
    let mut pdf_ok: Option<bool> = None;
    for layout in first["layoutlist"].as_array().into_iter().flatten() {
        let pageno = layout["pageno"].as_str().unwrap_or("").trim().to_owned();
        let name = layout["pagename"].as_str().unwrap_or("").trim().to_owned();
        if pageno.is_empty() {
            continue;
        }
        let data = if pageno == "A1" {
            first.clone()
        } else {
            match fetch(client, &root, &stamp, &pageno).await? {
                Some(data) => data,
                None => continue,
            }
        };
        let Some(items) = data["infolist"]["list"].as_array() else {
            continue;
        };
        if items.is_empty() {
            continue;
        }
        let pdf = items[0]["pdf"].as_str().unwrap_or("");
        let image = items[0]["pageimage"].as_str().unwrap_or("");
        if !pdf.is_empty() && pdf_ok.is_none() {
            let probe = client
                .head(root_url.join(pdf)?)
                .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false);
            pdf_ok = Some(probe);
        }
        let resource = if !pdf.is_empty() && pdf_ok == Some(true) {
            pdf
        } else {
            image
        };
        if resource.is_empty() {
            continue;
        }
        let mut titles: Vec<String> = Vec::new();
        for item in items {
            if let Some(title) = item["title"].as_str() {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        pages.push(PdfLink {
            url: root_url.join(resource)?,
            section_title: if name.is_empty() { pageno } else { name },
            news_titles: titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const FOUNDERFX_API: &str = "https://www.founderfx.cn/web/ebook";

/// 宜宾日报（方正电子报刊云）：期刊列表按期，getOneEpaper 给出各版图片与目录。
async fn ybyb_pages(
    client: &Client,
    date: NaiveDate,
    baozhi_id: u64,
) -> Result<Option<Vec<PdfLink>>> {
    let list_url = format!(
        "{FOUNDERFX_API}/baozhi/getEpapersByBaoZhiId?id={baozhi_id}&yearStr={}",
        date.format("%Y")
    );
    let response = client
        .get(&list_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {list_url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{list_url} returned an error"))?
        .text()
        .await?;
    let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let target = date.format("%Y%m%d").to_string();
    let mut issue_id = None;
    for entry in json["data"].as_array().into_iter().flatten() {
        let Some(millis) = entry["publishDate"].as_i64() else {
            continue;
        };
        let seconds = millis / 1000 + 8 * 3600;
        if let Some(when) = chrono::DateTime::from_timestamp(seconds, 0) {
            if when.format("%Y%m%d").to_string() == target {
                issue_id = entry["id"].as_i64();
                break;
            }
        }
    }
    let Some(issue_id) = issue_id else {
        eprintln!("DEBUG qs: no issue matched for {date}");
        return Ok(None);
    };
    let one_url = format!("{FOUNDERFX_API}/epaper/getOneEpaper?id={issue_id}");
    let one_text = client
        .get(&one_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {one_url}"))?
        .error_for_status()
        .with_context(|| format!("{one_url} returned an error"))?
        .text()
        .await?;
    let one: Value = serde_json::from_str(&one_text).unwrap_or(Value::Null);
    let data = &one["data"];
    let mut path = data["path"].as_str().unwrap_or("").to_owned();
    if path.starts_with("//") {
        path = format!("https:{path}");
    }
    let page_number = data["pageNumber"].as_u64().unwrap_or(0);
    if path.is_empty() || page_number == 0 {
        return Ok(None);
    }
    // catalog 是 JSON 字符串，含各版文章目录。
    let catalog: Value = match &data["catalog"] {
        Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        value => value.clone(),
    };
    let mut labels: HashMap<u32, Vec<String>> = HashMap::new();
    for group in catalog["catalogList"].as_array().into_iter().flatten() {
        for item in group["children"].as_array().into_iter().flatten() {
            let (Some(page), Some(label)) = (item["page"].as_u64(), item["label"].as_str()) else {
                continue;
            };
            let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
            if !label.is_empty() {
                labels.entry(page as u32).or_default().push(label);
            }
        }
    }
    // 大样接口给出每版 PDF 地址（pdfFile），缺失时用整版图（picFile）。
    let dayang_url = format!("{FOUNDERFX_API}/epaper/getDaYangByEpaperId?id={issue_id}&module=epaper");
    let dayang_text = client
        .get(&dayang_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {dayang_url}"))?
        .error_for_status()
        .with_context(|| format!("{dayang_url} returned an error"))?
        .text()
        .await?;
    let dayang: Value = serde_json::from_str(&dayang_text).unwrap_or(Value::Null);
    let dayang_entries: Vec<Value> = dayang["data"].as_array().cloned().unwrap_or_default();
    if labels.values().all(|titles| titles.is_empty()) {
        // catalog 为空时，逐版用 getEpaperXYList 的文章标题。
        for entry in &dayang_entries {
            let Some(dayang_id) = entry["id"].as_i64() else {
                continue;
            };
            let xy_url = format!("{FOUNDERFX_API}/epaperXY/getEpaperXYList?dayangId={dayang_id}");
            let Ok(response) = client
                .get(&xy_url)
                .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                .send()
                .await
            else {
                continue;
            };
            let Ok(text) = response.text().await else {
                continue;
            };
            let xy: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let number = entry["pageNo"].as_u64().unwrap_or(0) as u32;
            for item in xy["data"].as_array().into_iter().flatten() {
                if let Some(title) = item["title"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() {
                        let entry = labels.entry(number).or_default();
                        if !entry.contains(&title) {
                            entry.push(title);
                        }
                    }
                }
            }
        }
    }
    let mut entries: Vec<(u32, PdfLink)> = Vec::new();
    for entry in &dayang_entries {
        let number = entry["pageNo"].as_u64().unwrap_or(0) as u32;
        let pdf = entry["pdfFile"].as_str().unwrap_or("").trim();
        let pic = entry["picFile"].as_str().unwrap_or("").trim();
        let resource = if !pdf.is_empty() {
            format!("https://img.founderfx.cn/{}", pdf.trim_start_matches('/'))
        } else if !pic.is_empty() {
            if pic.starts_with("http") {
                pic.to_owned()
            } else {
                format!("https:{pic}")
            }
        } else {
            continue;
        };
        let Ok(url) = Url::parse(&resource) else {
            continue;
        };
        entries.push((
            number,
            PdfLink {
                url,
                section_title: format!("第{number:02}版"),
                news_titles: labels.get(&number).cloned().unwrap_or_default(),
            },
        ));
    }
    entries.sort_by_key(|entry| entry.0);
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const GYRM_BASE: &str = "https://e.gyxww.cn/gyrm";

/// 广元日报：版面列表页给出当日各版，版面页的 data-pdfUrl 按顺序列出全部 PDF。
async fn gyrm_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index_url = format!("{GYRM_BASE}/pc/index.html");
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&index_url)?;
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let pdf_selector =
        Selector::parse("span.pdfUrl").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&html);
    let ymd = format!("{}/{:02}", date.format("%Y%m"), date.day());
    let mut nodes: Vec<Url> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(rest) = href.strip_prefix("column/") else {
            continue;
        };
        let mut parts = rest.split('/');
        let (ym, dd) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if format!("{ym}/{dd}") != ymd {
            return Ok(None);
        }
        if let Ok(url) = base.join(href) {
            if !nodes.contains(&url) {
                nodes.push(url);
            }
        }
    }
    let mut links = Vec::new();
    for (ordinal, node) in nodes.iter().enumerate() {
        let Some(page_html) = fetch_html(client, node.as_str()).await? else {
            continue;
        };
        let page_document = Html::parse_document(&page_html);
        let pdfs: Vec<&str> = page_document
            .select(&pdf_selector)
            .filter_map(|span| span.value().attr("data-pdfurl"))
            .collect();
        if pdfs.is_empty() {
            continue;
        }
        let pdf = pdfs.get(ordinal).copied().unwrap_or(pdfs[0]);
        let Ok(url) = Url::parse(pdf) else {
            continue;
        };
        links.push(PdfLink {
            url,
            section_title: format!("第{:02}版", ordinal + 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const BZGD_BASE: &str = "https://szb.bzgd.com/pc/html";

/// 巴中日报：各版页面互不链接且内容相同，取 colA01；版面图按文件名序号对应版次。
async fn bazhong_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "{BZGD_BASE}/{}{:02}/{:02}/colA01.html",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let edition_selector = Selector::parse("span[data-edition]")
        .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut editions: Vec<String> = Vec::new();
    for span in document.select(&edition_selector) {
        let code = span.value().attr("data-edition").unwrap_or("");
        let text = span
            .text()
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let name = text
            .trim_start_matches(|c: char| c != '：' && c != ':')
            .trim_start_matches(['：', ':'])
            .trim();
        editions.push(format!("{code} {name}").trim().to_owned());
    }
    let mut images: Vec<(u64, String)> = Vec::new();
    for chunk in html.split("https://szb.bzgd.com/pc/pic/").skip(1) {
        let rest = chunk.split('"').next().unwrap_or("");
        let file = format!("https://szb.bzgd.com/pc/pic/{rest}");
        if !file.ends_with(".jpg") || file.ends_with("_m.jpg") {
            continue;
        }
        let prefix: u64 = rest
            .split('_')
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        if !images.iter().any(|(_, existing)| existing == &file) {
            images.push((prefix, file));
        }
    }
    images.sort_by_key(|(prefix, _)| *prefix);
    let links: Vec<PdfLink> = images
        .into_iter()
        .enumerate()
        .filter_map(|(index, (_, image))| {
            let url = Url::parse(&image).ok()?;
            Some(PdfLink {
                url,
                section_title: editions
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| format!("第{:02}版", index + 1)),
                news_titles: Vec::new(),
            })
        })
        .collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const MASSJZT_BASE: &str = "http://epaper.massjzt.cn";

/// 马鞍山日报/皖江晚报：版面页互不链接，按 node_1、2… 探测，每版取整版图。
async fn mass_jzt_pages(client: &Client, date: NaiveDate, paper: &str) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("{MASSJZT_BASE}/{paper}/PC/layout/{}", date.format("%Y%m/%d"));
    let img_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let image = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("/pic/"));
        let anchor_selector =
            Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
        let pdf = document
            .select(&anchor_selector)
            .filter_map(|anchor| anchor.value().attr("href"))
            .find(|href| href.starts_with("../../../attachment/") && href.ends_with(".pdf"));
        let page_url = Url::parse(&url)?;
        let mut resource = image.and_then(|image| page_url.join(image).ok());
        if let Some(pdf) = pdf {
            if let Ok(pdf_url) = page_url.join(pdf) {
                // 实际文件在 /{paper}/PC/attachment/…。
                let fixed = pdf_url.as_str().replacen(
                    &format!("/{paper}/attachment/"),
                    &format!("/{paper}/PC/attachment/"),
                    1,
                );
                if let Ok(fixed_url) = Url::parse(&fixed) {
                    resource = Some(fixed_url);
                }
            }
        }
        let Some(resource) = resource else {
            continue;
        };
        links.push(PdfLink {
            url: resource,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CNJJWB_BASE: &str = "https://www.cnjjwb.com";

/// 经济晚报：日期页给出各版块与文章列表；文章页含该版 PDF，按版去重合并。
async fn cnjjwb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index_url = format!(
        "{CNJJWB_BASE}/index.php?s=szb&c=home&m=index&date={}-{}-{}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&format!("{CNJJWB_BASE}/"))?;
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links: Vec<PdfLink> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for chunk in html.split("<div class=\"page-title-item").skip(1) {
        let Some(title) = chunk
            .split("class=\"ellipsis title-text\"><a")
            .nth(1)
            .and_then(|rest| rest.split('>').nth(1))
            .and_then(|rest| rest.split('<').next())
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(href) = chunk
            .split("<a")
            .skip(1)
            .filter_map(|part| part.split("href=\"").nth(1))
            .map(|rest| rest.split('"').next().unwrap_or(""))
            .find(|href| href.contains("szb_content"))
        else {
            continue;
        };
        let article_url = base.join(&href.replace("&amp;", "&"))?;
        let Some(article_html) = fetch_html(client, article_url.as_str()).await? else {
            continue;
        };
        let mut pdf = None;
        for piece in article_html.split("href=\"").skip(1) {
            let candidate = piece.split('"').next().unwrap_or("");
            if candidate.ends_with(".pdf") {
                pdf = Some(candidate);
                break;
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        let pdf_url = article_url.join(pdf)?;
        if !seen.insert(pdf_url.to_string()) {
            continue;
        }
        let mut titles: Vec<String> = Vec::new();
        let list_part = chunk.split("title-list").nth(1).unwrap_or("");
        for anchor in Html::parse_fragment(list_part).select(&anchor_selector) {
            let text = anchor
                .text()
                .collect::<Vec<_>>()
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !text.is_empty() && !titles.contains(&text) {
                titles.push(text);
            }
        }
        links.push(PdfLink {
            url: pdf_url,
            section_title: title,
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const SRB_BASE: &str = "http://paper.srxww.com/pc/column";

/// 上饶日报：方正 node，PDF 地址为页面纯文本。
async fn srb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index_url = format!("{SRB_BASE}/{}/{:02}/node_01.html", date.format("%Y%m"), date.day());
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&index_url)?;
    let mut nodes: Vec<Url> = node_urls(&base, &html)?;
    nodes.sort_by_key(|url| node_number(url));
    let mut links: Vec<PdfLink> = Vec::new();
    for (ordinal, node) in nodes.iter().enumerate() {
        let Some(page_html) = fetch_html(client, node.as_str()).await? else {
            continue;
        };
        let mut pdfs: Vec<Url> = Vec::new();
        for chunk in page_html.split("../../att/").skip(1) {
            let name = chunk.split(['"', '<', ' ']).next().unwrap_or("");
            if !name.ends_with(".pdf") {
                continue;
            }
            if let Ok(url) = node.join(&format!("../../../att/{name}")) {
                if !pdfs.contains(&url) {
                    pdfs.push(url);
                }
            }
        }
        if pdfs.is_empty() {
            continue;
        }
        let pdf = pdfs.get(ordinal).cloned().unwrap_or_else(|| pdfs[0].clone());
        links.push(PdfLink {
            url: pdf,
            section_title: clean_title(&page_html, ordinal),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const XYWB_BASE: &str = "https://xywb.jjxw.cn/publish/xywb147/html";

/// 浔阳晚报：sec 页面列出各版，版面图为 package 路径（PDF 需登录）。
async fn xywb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("{XYWB_BASE}/{}/{:02}", date.format("%Y-%m"), date.day());
    let first_url = format!("{base}/sec_000001.html");
    let Some(html) = fetch_html(client, &first_url).await? else {
        return Ok(None);
    };
    let mut secs: Vec<u32> = html
        .split("sec_")
        .skip(1)
        .filter_map(|chunk| chunk.split('.').next().and_then(|value| value.parse().ok()))
        .collect();
    secs.sort_unstable();
    secs.dedup();
    let mut links: Vec<PdfLink> = Vec::new();
    for number in secs {
        let url = format!("{base}/sec_{number:06}.html");
        let Some(page_html) = fetch_html(client, &url).await? else {
            continue;
        };
        let mut image = None;
        for chunk in page_html.split("src=\"").skip(1) {
            let source = chunk.split('"').next().unwrap_or("");
            if source.starts_with("/./package/") && source.ends_with(".jpg") {
                image = Some(source.replacen("/./", "/", 1));
                break;
            }
        }
        let Some(image) = image else {
            continue;
        };
        let Ok(url) = Url::parse(&format!("https://xywb.jjxw.cn{image}")) else {
            continue;
        };
        links.push(PdfLink {
            url,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const KF_BASE: &str = "https://epaper.kf.cn";

/// 开封日报/汴梁晚报：data.js 给出各版图片、版名与文章标题。
async fn kf_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "{KF_BASE}/paper/{paper}/{}/data.js",
        date.format("%Y-%m-%d")
    );
    let Some(text) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let (Some(start), Some(end)) = (text.find('['), text.rfind(']')) else {
        return Ok(None);
    };
    if end <= start {
        return Ok(None);
    }
    let json: Value = serde_json::from_str(&text[start..=end]).unwrap_or(Value::Null);
    let base = Url::parse(&format!("{KF_BASE}/"))?;
    let mut links: Vec<PdfLink> = Vec::new();
    for page in json.as_array().into_iter().flatten() {
        let Some(image) = page["imgSrc"].as_str() else {
            continue;
        };
        let Ok(url) = base.join(image) else {
            continue;
        };
        let mut titles: Vec<String> = Vec::new();
        if let Some(areas) = page["areaList"].as_array() {
            for area in areas {
                if let Some(title) = area["title"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
            }
        }
        let label = page["catalog"].as_str().unwrap_or("").trim();
        links.push(PdfLink {
            url,
            section_title: if label.is_empty() { "版面".to_owned() } else { label.to_owned() },
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 十堰日报/十堰晚报：首页版面导航给出各版链接，版面页含 PDF（缺失时整版图）与新闻标题。
async fn shiyan_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let origin = format!("https://{paper}.10yan.com");
    let stamp = date.format("%Y%m%d").to_string();
    let home_url = format!("{origin}/?DateChange={stamp}");
    let Some(html) = fetch_html(client, &home_url).await? else {
        return Ok(None);
    };
    let Some(nav_start) = html.find("id=bmdh_txt") else {
        return Ok(None);
    };
    let nav = &html[nav_start..];
    let nav_end = nav.find("</div>").unwrap_or(nav.len());
    let nav = &nav[..nav_end];
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let site = Url::parse(&format!("{origin}/"))?;
    let mut links: Vec<PdfLink> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for anchor in Html::parse_fragment(nav).select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(code) = href.split("PageChange=").nth(1).map(str::to_owned) else {
            continue;
        };
        if !seen.insert(code.clone()) {
            continue;
        }
        let page_url = site.join(href)?;
        let Some(page_html) = fetch_html(client, page_url.as_str()).await? else {
            continue;
        };
        let mut pdf = None;
        for chunk in page_html.split("href=\"").skip(1) {
            let candidate = chunk.split('"').next().unwrap_or("");
            if candidate.ends_with(".pdf") {
                pdf = Some(candidate.to_owned());
                break;
            }
        }
        let pdf_url = match pdf {
            Some(pdf) => page_url.join(&pdf)?,
            None => Url::parse(&format!(
                "{origin}/uploadfiles/{paper}/{stamp}/{stamp}{code}.pdf"
            ))?,
        };
        let accessible = client
            .head(pdf_url.clone())
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        let resource = if accessible {
            pdf_url
        } else {
            // 个别版面的 PDF 缺失，回退整版图。
            let mut image = None;
            for chunk in page_html.split("src=\"").skip(1) {
                let candidate = chunk.split('"').next().unwrap_or("");
                if candidate.contains("/uploadfiles/") && candidate.contains("Z_") {
                    image = Some(candidate.to_owned());
                    break;
                }
            }
            let Some(image) = image else {
                continue;
            };
            page_url.join(&image)?
        };
        let label = anchor
            .text()
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let mut titles: Vec<String> = Vec::new();
        if let Some(main_start) = page_html.find("id=\"main0\"") {
            let main = &page_html[main_start..];
            let main_end = main.find("</div>").unwrap_or(main.len());
            for item in Html::parse_fragment(&main[..main_end]).select(&anchor_selector) {
                let title = item
                    .text()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        links.push(PdfLink {
            url: resource,
            section_title: label,
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const SHANWEI_BASE: &str = "http://epaper.shanweinews.net";
const SHANWEI_SITE: &str = "2A90839E2034DF53854DA912D5496033";

/// 汕尾日报：查看器 cookie → 日期查期号 → 版面列表（版名与版面图）。
async fn shanwei_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let viewer = format!(
        "{SHANWEI_BASE}/u/res/skin/epaper/htm/szb.html?siteid={SHANWEI_SITE}"
    );
    let response = client
        .get(&viewer)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {viewer}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    // 保留 WAF 会话 cookie，后续接口需要。
    let mut cookies: Vec<String> = Vec::new();
    for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
        if let Ok(text) = value.to_str() {
            if let Some(pair) = text.split(';').next() {
                if !pair.trim().is_empty() {
                    cookies.push(pair.trim().to_owned());
                }
            }
        }
    }
    let cookie = cookies.join("; ");
    let day = date.format("%Y-%m-%d").to_string();
    let issue_url = format!("{SHANWEI_BASE}/u/epaper/issue/{SHANWEI_SITE}/ajaxList?issue");
    let response = client
        .post(&issue_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header("X-Requested-With", "XMLHttpRequest")
        .header("Referer", &viewer)
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[("issue_time", day.as_str()), ("issueid", "")])
        .send()
        .await
        .with_context(|| format!("requesting {issue_url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let issue: Value = serde_json::from_str(&response.text().await?).unwrap_or(Value::Null);
    let issue_id = issue["ISSUE_ID"].as_str().unwrap_or("");
    if issue_id.is_empty() || issue_id == "0" {
        return Ok(None);
    }
    let pages_url = format!("{SHANWEI_BASE}/u/epaper/page/{issue_id}/ajaxList?pages=");
    let response = client
        .post(&pages_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header("X-Requested-With", "XMLHttpRequest")
        .header("Referer", &viewer)
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .with_context(|| format!("requesting {pages_url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let entries: Value = serde_json::from_str(&response.text().await?).unwrap_or(Value::Null);
    let mut ordered: Vec<(u32, PdfLink)> = Vec::new();
    for entry in entries.as_array().into_iter().flatten() {
        let location = entry["page_image_location"].as_str().unwrap_or("");
        if location.is_empty() {
            continue;
        }
        let number: u32 = entry["page_number"]
            .as_str()
            .and_then(|value| value.parse().ok())
            .unwrap_or((ordered.len() + 1) as u32);
        let name = entry["page_name"].as_str().unwrap_or("").trim();
        ordered.push((
            number,
            PdfLink {
                url: Url::parse(&format!("{SHANWEI_BASE}{location}"))?,
                section_title: if name.is_empty() {
                    format!("第{number:02}版")
                } else {
                    name.to_owned()
                },
                news_titles: Vec::new(),
            },
        ));
    }
    ordered.sort_by_key(|entry| entry.0);
    let links: Vec<_> = ordered.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const ZQSB_BASE: &str = "https://epaper.cs.com.cn/zgzqb/html";

/// 中国证券报：nbs.D 版面页只链接下一版，按 A01、A02… 探测，每版取第 N 个 PDF。
async fn zqsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("{ZQSB_BASE}/{}/{:02}", date.format("%Y-%m"), date.day());
    let mut links: Vec<PdfLink> = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/nbs.D110000zgzqb_A{number:02}.htm");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let page_url = Url::parse(&url)?;
        let mut pdfs: Vec<Url> = Vec::new();
        for chunk in html.split("href=").skip(1) {
            let raw = chunk
                .trim_start_matches('"')
                .split(['"', '>', ' '])
                .next()
                .unwrap_or("");
            if !raw.ends_with(".pdf") {
                continue;
            }
            if let Ok(candidate) = page_url.join(raw) {
                if !pdfs.contains(&candidate) {
                    pdfs.push(candidate);
                }
            }
        }
        if pdfs.is_empty() {
            continue;
        }
        let index = (number as usize).saturating_sub(1);
        let pdf = pdfs.get(index).cloned().unwrap_or_else(|| pdfs[0].clone());
        links.push(PdfLink {
            url: pdf,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const ZGZLB_BASE: &str = "https://zgzlb.183read.cc";

/// 中国质量报（183read）：日期页给出各版 p 参数，版面页含整版图地址（需 Referer）。
async fn zl_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "{ZGZLB_BASE}/?y={}&m={:02}&d={:02}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&html);
    let mut entries: Vec<(String, String, String)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(rest) = href.strip_prefix("/?id=") else {
            continue;
        };
        let Some((media, page)) = rest.split_once("&p=") else {
            continue;
        };
        if entries.iter().any(|(_, existing, _)| existing == page) {
            continue;
        }
        let label = anchor.text().collect::<Vec<_>>().join(" ");
        let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
        entries.push((media.to_owned(), page.to_owned(), label));
    }
    let mut links = Vec::new();
    for (media, page, label) in entries {
        let page_url = format!("{ZGZLB_BASE}/?id={media}&p={page}");
        let Some(page_html) = fetch_html(client, &page_url).await? else {
            continue;
        };
        // 优先 1800 宽的原图 webp（实际分辨率远高于目录里的整版 jpg），其次 jpg。
        let mut image = None;
        for chunk in page_html.split("https://images.183read.cc/").skip(1) {
            let rest = chunk.split('"').next().unwrap_or("");
            if rest.contains("/1800/") && rest.ends_with(".webp") {
                image = Some(format!("https://images.183read.cc/{rest}"));
                break;
            }
        }
        if image.is_none() {
            for chunk in page_html.split("https://images.183read.cc/").skip(1) {
                let rest = chunk.split('"').next().unwrap_or("");
                if rest.contains("/image/") && rest.ends_with(".jpg") {
                    image = Some(format!("https://images.183read.cc/{rest}"));
                    break;
                }
            }
        }
        let image = image;
        let Some(image) = image else {
            continue;
        };
        let Ok(url) = Url::parse(&image) else {
            continue;
        };
        // 本版文章标题：<a href="/art.html?id=…&p={page}&mid=…">标题</a>
        let page_marker = format!("&p={page}&mid=");
        let mut titles: Vec<String> = Vec::new();
        for chunk in page_html.split("<a ").skip(1) {
            let Some(href_start) = chunk.find("href=\"") else {
                continue;
            };
            let href = chunk[href_start + 6..].split('"').next().unwrap_or("");
            if !href.contains("/art.html") || !href.contains(&page_marker) {
                continue;
            }
            let Some(text_start) = chunk.find('>') else {
                continue;
            };
            let title = decode_html_title(chunk[text_start + 1..].split("</a>").next().unwrap_or(""));
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
        }
        links.push(PdfLink {
            url,
            section_title: if label.is_empty() {
                format!("第{:02}版", links.len() + 1)
            } else {
                label
            },
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 求是：合并各页后只写目录书签（不写第 x 页，也没有二级书签）。
async fn download_and_merge_qiushi(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 求是 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("求是", date, |day| qs_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let files = download_image_pages(client, links, &output_dir, "qiushi", None).await?;
    let output_path = output_dir.join(format!("求是-{}.pdf", day.format("%Y%m%d")));
    merge_pdfs_with(&files, &output_path, false)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

async fn download_and_merge_zgzlb(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 中国质量报 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("中国质量报", date, |day| zl_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("中国质量报-{}.pdf", day.format("%Y%m%d"));
    let referer = format!("{ZGZLB_BASE}/");
    download_and_merge_images(client, links, &output_dir, output_name, "zgzlb", Some(&referer)).await
}

const NSHW_BASE: &str = "http://ep.chinanshw.cn";

/// 中国农村信用合作报：按版号探测 /content/{Y-M}/{D}/{N}，每版有整版图与 PDF（优先 PDF）。
async fn nshw_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("{NSHW_BASE}/content/{}/{:02}", date.format("%Y-%m"), date.day());
    let mut links: Vec<PdfLink> = Vec::new();
    let mut misses = 0;
    for number in 1..=50u32 {
        let url = format!("{base}/{number}");
        let response = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        }
        let Ok(bytes) = response.bytes().await else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        if bytes.len() < 100 {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        }
        misses = 0;
        let (html, _, _) = encoding_rs::GBK.decode(&bytes);
        let title = html
            .split_once("<title>")
            .and_then(|(_, rest)| rest.split_once("</title>"))
            .map(|(title, _)| title.trim().to_owned())
            .unwrap_or_default();
        let label = title
            .split_once('版')
            .and_then(|(number_text, rest)| {
                let digits: String = number_text
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                digits
                    .parse::<u32>()
                    .ok()
                    .map(|value| {
                        let name = rest
                            .trim_start_matches(['：', ':', '_'])
                            .split(['_', '<'])
                            .next()
                            .unwrap_or("")
                            .trim();
                        format!("{value:02} {name}").trim().to_owned()
                    })
            })
            .map(|label| label.trim().to_owned())
            .unwrap_or_else(|| format!("第{number:02}版"));
        let mut image = None;
        for chunk in html.split("src=\"").skip(1) {
            let candidate = chunk.split('"').next().unwrap_or("");
            if candidate.starts_with("/Img/") && candidate.contains(".jpg") {
                image = Some(candidate.split('?').next().unwrap_or(candidate).to_owned());
                break;
            }
        }
        let Some(image) = image else {
            break;
        };
        let mut pdfs: Vec<String> = Vec::new();
        for chunk in html.split("/Img/").skip(1) {
            let rest = chunk
                .split(|c: char| c == '"' || c == '\'' || c == ')' || c == ' ')
                .next()
                .unwrap_or("");
            if rest.ends_with(".pdf") {
                let candidate = format!("/Img/{rest}");
                if !pdfs.contains(&candidate) {
                    pdfs.push(candidate);
                }
            }
        }
        let index = (number as usize).saturating_sub(1);
        let resource = pdfs
            .get(index)
            .cloned()
            .or_else(|| pdfs.first().cloned())
            .unwrap_or(image);
        let Ok(url) = Url::parse(&format!("{NSHW_BASE}{resource}")) else {
            continue;
        };
        let anchor_selector =
            Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
        let page_document = Html::parse_document(&html);
        let mut titles: Vec<String> = Vec::new();
        for anchor in page_document.select(&anchor_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            let stem = href.rsplit('/').next().unwrap_or("").trim_end_matches(".html");
            if stem.len() != 6 || !stem.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let title = decode_html_title(&anchor.text().collect::<Vec<_>>().join(" "));
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
        }
        links.push(PdfLink {
            url,
            section_title: label,
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const QS_API: &str = "https://www.founderfx.cn/web/ebook";
const QS_ALBUM: u64 = 1731;

/// 求是：专辑列出各期，按日期取电子刊；版面图来自 img2，catalog 为文章目录。
async fn qs_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let album_url = format!("{QS_API}/getAlbumById?id={QS_ALBUM}");
    let Some(album_text) = fetch_html(client, &album_url).await? else {
        eprintln!("DEBUG qs: album fetch failed {album_url}");
        return Ok(None);
    };
    let album: Value = serde_json::from_str(&album_text).unwrap_or(Value::Null);
    let mut issue_id = None;
    let mut catalog: Value = Value::Null;
    for entry in album["data"]["ebookList"].as_array().into_iter().flatten() {
        let millis = entry["publishDate"]
            .as_i64()
            .or_else(|| entry["publishDate"].as_str().and_then(|value| value.parse().ok()));
        let Some(millis) = millis else {
            continue;
        };
        let seconds = millis / 1000 + 8 * 3600;
        let matches = chrono::DateTime::from_timestamp(seconds, 0)
            .map(|when| when.date_naive() == date)
            .unwrap_or(false);
        if matches {
            issue_id = entry["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| entry["id"].as_i64().map(|value| value.to_string()));
            catalog = match &entry["catalog"] {
                Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
                value => value.clone(),
            };
            break;
        }
    }
    let Some(issue_id) = issue_id else {
        return Ok(None);
    };
    let mut labels: HashMap<u32, Vec<String>> = HashMap::new();
    for entry in catalog["catalogList"].as_array().into_iter().flatten() {
        let Some(page) = entry["page"].as_u64() else {
            continue;
        };
        let label = entry["label"].as_str().unwrap_or("");
        let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
        if !label.is_empty() {
            labels.entry(page as u32).or_default().push(label);
        }
    }
    let dayang_url = format!("{QS_API}/epaper/getDaYangByEpaperId?id={issue_id}&module=ebook");
    let Some(dayang_text) = fetch_html(client, &dayang_url).await? else {
        eprintln!("DEBUG qs: dayang fetch failed {dayang_url}");
        return Ok(None);
    };
    eprintln!("DEBUG qs: issue={issue_id} dayang_len={}", dayang_text.len());
    let dayang: Value = serde_json::from_str(&dayang_text).unwrap_or(Value::Null);
    let mut entries: Vec<(u32, PdfLink)> = Vec::new();
    for entry in dayang["data"].as_array().into_iter().flatten() {
        let number = entry["pageNo"]
            .as_u64()
            .map(|value| value as u32)
            .or_else(|| entry["pageNo"].as_str().and_then(|value| value.parse().ok()))
            .unwrap_or(0);
        let Some(pic) = entry["picFile"].as_str().filter(|value| !value.is_empty()) else {
            continue;
        };
        let image = if pic.starts_with("http") {
            pic.to_owned()
        } else {
            format!("https:{pic}")
        };
        let Ok(url) = Url::parse(&image) else {
            continue;
        };
        entries.push((
            number,
            PdfLink {
                url,
                section_title: format!("第{number:02}页"),
                news_titles: labels.get(&number).cloned().unwrap_or_default(),
            },
        ));
    }
    entries.sort_by_key(|entry| entry.0);
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 中国政府采购报/中国财经报（IP 站）：getSZBDate 确认期次，findBmMenu 给出各版，
/// getBmDetail 给出文章标题（部分刊物返回空）。
async fn reader_ip_pages(
    client: &Client,
    date: NaiveDate,
    origin: &str,
    epaper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let slash = date.format("%Y/%m/%d").to_string();
    let month = date.format("%Y-%m").to_string();
    let dates_url = format!("{origin}/reader/layout/getSZBDate.do");
    let response = client
        .post(&dates_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .form(&[("sj", month.as_str())])
        .send()
        .await
        .with_context(|| format!("requesting {dates_url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let dates: Value = serde_json::from_str(&response.text().await?).unwrap_or(Value::Null);
    let has_date = dates
        .as_array()
        .map(|items| items.iter().any(|value| value.as_str() == Some(slash.as_str())))
        .unwrap_or(false);
    if !has_date {
        return Ok(None);
    }
    let menu_url = format!("{origin}/reader/layout/findBmMenu.do");
    let response = client
        .post(&menu_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .form(&[("docPubTime", stamp.as_str())])
        .send()
        .await
        .with_context(|| format!("requesting {menu_url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let menu: Value = serde_json::from_str(&response.text().await?).unwrap_or(Value::Null);
    let Some(entries) = menu.as_array() else {
        return Ok(None);
    };
    let detail_url = format!("{origin}/reader/layout/getBmDetail.do");
    let mut links: Vec<PdfLink> = Vec::new();
    for entry in entries {
        let bc = entry["BC"].as_str().unwrap_or("").trim();
        let pdf = entry["PDPATH"].as_str().unwrap_or("").trim();
        let image = entry["BM_JPG_URL"]["JPPATH_ZT"]
            .as_str()
            .filter(|value| !value.is_empty())
            .or_else(|| entry["BM_JPG_URL"]["JPPATH_BZT"].as_str())
            .or_else(|| entry["JPPATH"].as_str())
            .unwrap_or("")
            .trim();
        if bc.is_empty() || (pdf.is_empty() && image.is_empty()) {
            continue;
        }
        let response = client
            .post(&detail_url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .form(&[("bc", bc.to_owned()), ("docpubtime", slash.clone())])
            .send()
            .await
            .with_context(|| format!("requesting {detail_url}"))?;
        let mut titles: Vec<String> = Vec::new();
        if response.status().is_success() {
            let text = response.text().await?;
            if let Ok(detail) = serde_json::from_str::<Value>(&text) {
                for item in detail.as_array().into_iter().flatten() {
                    if let Some(title) = item["DOCTITLE"].as_str() {
                        let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                        if !title.is_empty() && !titles.contains(&title) {
                            titles.push(title);
                        }
                    }
                }
            }
        }
        let resource = if pdf.is_empty() { image } else { pdf };
        let Ok(url) = Url::parse(&format!("{origin}/{epaper}/{resource}")) else {
            continue;
        };
        links.push(PdfLink {
            url,
            section_title: bc.to_owned(),
            news_titles: titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const NANDU_BASE: &str = "http://epaper.oeeee.com/epaper";

fn meta_refresh_url(html: &str) -> Option<&str> {
    let lower = html.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(found) = lower[offset..].find("<meta") {
        let start = offset + found;
        let end = lower[start..]
            .find('>')
            .map(|index| start + index)
            .unwrap_or(lower.len());
        let tag = &lower[start..end];
        if tag.contains("http-equiv") && tag.contains("refresh") {
            if let Some(position) = tag.find("url=") {
                let rest = &html[start + position + 4..end];
                let rest = rest.trim_start_matches(|c| c == '"' || c == '\'' || c == ' ');
                let length = rest
                    .find(|c: char| c == '"' || c == '\'' || c == ';' || c == '>')
                    .unwrap_or(rest.len());
                return Some(rest[..length].trim());
            }
        }
        offset = end;
    }
    None
}

async fn fetch_browser_html(client: &Client, url: &Url) -> Result<Option<String>> {
    let response = client
        .get(url.clone())
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header(reqwest::header::ACCEPT, "*/*")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response
        .error_for_status()
        .with_context(|| format!("requesting {url}"))?;
    Ok(Some(response.text().await?))
}

async fn nandu_page(
    client: &Client,
    group: String,
    code: String,
    title: String,
    node_url: Url,
) -> Result<Option<PdfLink>> {
    let Some(html) = fetch_browser_html(client, &node_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);

    let image_selector =
        Selector::parse("img[usemap]").map_err(|error| anyhow!("invalid image selector: {error:?}"))?;
    let Some(image) = document
        .select(&image_selector)
        .find(|img| img.value().attr("usemap") == Some("#newbook"))
        .and_then(|img| img.value().attr("src"))
    else {
        return Ok(None);
    };
    let mut image_url = node_url
        .join(image)
        .with_context(|| format!("invalid image URL: {image}"))?;

    // 个别版面页引用的是低清 Page@W_H.jpg，同名高清文件实际为 {版号}-B@W_H.jpg。
    let filename = image_url
        .path_segments()
        .and_then(|segments| segments.last())
        .unwrap_or("")
        .to_owned();
    if let Some(marker) = filename.find('@') {
        if !filename.starts_with(&format!("{code}-")) {
            let mut candidate = image_url.clone();
            let directory = &image_url.path()[..image_url.path().len() - filename.len()];
            candidate.set_path(&format!("{directory}{code}-B@{}", &filename[marker + 1..]));
            let exists = client
                .head(candidate.clone())
                .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false);
            if exists {
                image_url = candidate;
            }
        }
    }

    let title_selector =
        Selector::parse("h2 a").map_err(|error| anyhow!("invalid title selector: {error:?}"))?;
    let mut news_titles = Vec::new();
    for anchor in document.select(&title_selector) {
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !text.is_empty() && !news_titles.contains(&text) {
            news_titles.push(text);
        }
    }

    let section_title = [group.as_str(), code.as_str(), title.as_str()]
        .iter()
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(Some(PdfLink {
        url: image_url,
        section_title,
        news_titles,
    }))
}

async fn nandu_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 南方都市报：索引页 meta refresh 到当日首版，版面页底部的板块导航列出全天所有版面。
    // 导航分四级板块（要闻/广州/深圳/惠州），每个板块下再分若干版面，每版一张整版图。
    let mut url = Url::parse(&format!(
        "{NANDU_BASE}/A/html/{}/index.htm",
        date.format("%Y-%m/%d")
    ))?;
    let Some(mut html) = fetch_browser_html(client, &url).await? else {
        return Ok(None);
    };
    for _ in 0..4 {
        let Some(target) = meta_refresh_url(&html).map(str::to_owned) else {
            break;
        };
        url = url
            .join(&target)
            .with_context(|| format!("invalid redirect URL: {target}"))?;
        let Some(next) = fetch_browser_html(client, &url).await? else {
            return Ok(None);
        };
        html = next;
    }

    let document = Html::parse_document(&html);
    let entry_selector = Selector::parse("a.a, div.shortlist")
        .map_err(|error| anyhow!("invalid navigation selector: {error:?}"))?;
    let page_selector =
        Selector::parse("ul li a").map_err(|error| anyhow!("invalid page selector: {error:?}"))?;

    let mut entries = Vec::new();
    let mut group = String::new();
    for element in document.select(&entry_selector) {
        let is_shortlist = element
            .value()
            .classes()
            .any(|class| class == "shortlist");
        if !is_shortlist {
            group = element.text().collect::<String>().trim().to_owned();
            continue;
        }
        for anchor in element.select(&page_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            let Ok(node_url) = url.join(href) else {
                continue;
            };
            let label = anchor.text().collect::<String>();
            let label = label.trim();
            let Some(rest) = label.strip_prefix('(') else {
                continue;
            };
            let Some((code, title)) = rest.split_once(')') else {
                continue;
            };
            entries.push((
                group.clone(),
                code.trim().to_owned(),
                title.trim().to_owned(),
                node_url,
            ));
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }

    let results = join_all(entries.into_iter().map(|(group, code, title, node_url)| {
        nandu_page(client, group, code, title, node_url)
    }))
    .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_nandu(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 南方都市报 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("南方都市报", date, |day| nandu_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("南方都市报-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, "nd", None).await
}

const HHHTRB_BASE: &str = "https://hhhtrb.0471tv.org.cn";

async fn hhhtrb_request(client: &Client, url: &Url) -> Result<Option<String>> {
    // 该站点 TLS 握手偶发中断，失败时退避重试。
    for attempt in 0..5 {
        let response = client
            .get(url.clone())
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await;
        match response {
            Ok(response) => {
                if response.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                let response = response
                    .error_for_status()
                    .with_context(|| format!("requesting {url}"))?;
                return Ok(Some(response.text().await?));
            }
            Err(error) if attempt < 4 => {
                eprintln!("{url}: {error}，重试");
                tokio::time::sleep(Duration::from_secs(attempt as u64 + 1)).await;
            }
            Err(error) => return Err(error).with_context(|| format!("requesting {url}")),
        }
    }
    unreachable!()
}

fn hhhtrb_title(html: &str) -> String {
    let Some(start) = html.find("<title>") else {
        return String::new();
    };
    let rest = &html[start + "<title>".len()..];
    let Some(end) = rest.find("</title>") else {
        return String::new();
    };
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

fn hhhtrb_paper_boxes(html: &str) -> Vec<(String, Vec<String>)> {
    let mut boxes = Vec::new();
    for block in html.split("<div class=\"paper-box\">").skip(1) {
        let image = block
            .find("<img class=\"paper-img-layout")
            .and_then(|start| {
                let rest = &block[start..];
                let attribute = rest.find("data-src=\"")?;
                let value = &rest[attribute + "data-src=\"".len()..];
                let end = value.find('"')?;
                Some(value[..end].to_owned())
            });
        let Some(image) = image else {
            continue;
        };
        let mut titles = Vec::new();
        let mut rest = block;
        while let Some(position) = rest.find("topic=\"") {
            rest = &rest[position + "topic=\"".len()..];
            let Some(end) = rest.find('"') else {
                break;
            };
            let title = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
            rest = &rest[end + 1..];
        }
        boxes.push((image, titles));
    }
    boxes
}

async fn hhhtrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 呼和浩特日报：首页按版面列出 column/YYYYMM/DD/colNN.html，
    // 任一版面页的翻页器都含全天整版图，MAP 区域给出该版文章标题。
    let base = format!("{HHHTRB_BASE}/column/{}", date.format("%Y%m/%d"));
    let main_url = Url::parse(&format!("{base}/col01.html"))?;
    let Some(html) = hhhtrb_request(client, &main_url).await? else {
        return Ok(None);
    };
    let boxes = hhhtrb_paper_boxes(&html);
    if boxes.is_empty() {
        return Ok(None);
    }
    let others = join_all((2..=boxes.len()).map(|number| {
        let client = client.clone();
        let url = format!("{base}/col{number:02}.html");
        async move {
            let Ok(url) = Url::parse(&url) else {
                return (String::new(), None);
            };
            match hhhtrb_request(&client, &url).await {
                Ok(Some(html)) => (hhhtrb_title(&html), hhhtrb_pdf(&html)),
                _ => (String::new(), None),
            }
        }
    }))
    .await;

    let mut links = Vec::new();
    let entries = std::iter::once((hhhtrb_title(&html), hhhtrb_pdf(&html))).chain(others);
    for (number, ((image, news_titles), (title, pdf))) in
        boxes.into_iter().zip(entries).enumerate()
    {
        let section_title = format!("{:02} {title}", number + 1).trim().to_owned();
        let resource = pdf.unwrap_or(image);
        links.push(PdfLink {
            url: Url::parse(&resource)
                .with_context(|| format!("invalid resource URL: {resource}"))?,
            section_title,
            news_titles,
        });
    }
    Ok(Some(links))
}

/// 取页面里第一个 PDF 链接（各版 colNN.html 含本版 PDF）。
fn hhhtrb_pdf(html: &str) -> Option<String> {
    let mut rest = html;
    while let Some(position) = rest.find("href=\"") {
        let after = &rest[position + 6..];
        let end = after.find('"')?;
        let href = &after[..end];
        if href.ends_with(".pdf") {
            return Some(href.to_owned());
        }
        rest = &after[end..];
    }
    None
}

async fn download_and_merge_hhhtrb(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 呼和浩特日报 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("呼和浩特日报", date, |day| hhhtrb_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("呼和浩特日报-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, "hhhtrb", None).await
}

const XIANCN_BASE: &str = "https://epaper.xiancn.com";
const XIANCN_PAPERS: &[(&str, &str, &str)] = &[
    ("xarb", "西安日报", "newxarb"),
    ("xawb", "西安晚报", "newxawb"),
    ("csjjdb", "城市经济导报", "csjjdb"),
    ("xdbjb", "现代保健报", "xdbjb"),
];

fn xiancn_node_paper(
    code: &'static str,
    name: &'static str,
    resource: EditionResource,
    marker: Option<&'static str>,
    strip_suffixes: &'static [&'static str],
) -> NodePaper {
    NodePaper {
        code,
        name,
        prefix: code,
        template: "",
        resource,
        marker,
        strip_suffixes,
        skip_suffixes: &[],
        sort_nodes: true,
        single_page: false,
    }
}

async fn xiancn_pages(
    client: &Client,
    date: NaiveDate,
    code: &'static str,
    name: &'static str,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 西安报业系：方正 PC 版面系统。优先 PDF；首版 PDF 不可下载时回退整版图。
    let index_url = format!(
        "{XIANCN_BASE}/{paper}/pc/html/{}/node_01.html",
        date.format("%Y%m/%d")
    );
    let pdf_paper = xiancn_node_paper(code, name, EditionResource::Pdf, None, &[]);
    if let Some(pages) = layout_node_pages(client, &index_url, &pdf_paper).await? {
        let first = pages
            .first()
            .map(|page| page.url.clone())
            .context("西安报业系 PDF 列表为空")?;
        let probe = client
            .head(first)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await;
        if probe.map(|response| response.status().is_success()).unwrap_or(false) {
            return Ok(Some(pages));
        }
    }
    let image_paper =
        xiancn_node_paper(code, name, EditionResource::Image, Some("/pic/"), &[".1", ".2"]);
    layout_node_pages(client, &index_url, &image_paper).await
}

async fn download_and_merge_xiancn(
    client: &Client,
    date: NaiveDate,
    code: &'static str,
    name: &'static str,
    paper: &str,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) =
        recent_links(name, date, |day| xiancn_pages(client, day, code, name, paper)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, code, None).await
}

const FZNEWS_BASE: &str = "https://mag.fznews.com.cn";
const FZNEWS_PAPERS: &[(&str, &str, &str)] = &[
    ("fzrb_fz", "福州日报", "fzrb"),
    ("fzwb", "福州晚报", "fzwb"),
];

fn quoted_value(html: &str, needle: &str) -> Option<String> {
    let start = html.find(needle)? + needle.len();
    let rest = &html[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let rest = &tag[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn fznews_page_image(html: &str) -> Option<(String, String)> {
    let start = html.find("<img id=\"imageth\"")?;
    let rest = &html[start..];
    let end = rest.find('>')?;
    let tag = &rest[..end];
    Some((attribute(tag, "src")?, attribute(tag, "title")?))
}

fn fznews_area_titles(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut titles = Vec::new();
    let mut offset = 0;
    while let Some(found) = lower[offset..].find("<area") {
        let start = offset + found;
        let end = lower[start..]
            .find('>')
            .map(|index| start + index)
            .unwrap_or(lower.len());
        if let Some(title) = attribute(&html[start..end], "title") {
            let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
        }
        offset = end;
    }
    titles
}

fn fznews_label(title: &str, number: &str) -> String {
    let version = title
        .split("版次：第")
        .nth(1)
        .and_then(|rest| rest.split('版').next());
    let name = title
        .split("版名：")
        .nth(1)
        .and_then(|rest| rest.split(" 日期").next());
    match (version, name) {
        (Some(version), Some(name)) => {
            format!("{} {}", version.trim(), name.trim()).trim().to_owned()
        }
        _ => format!("第{number}版"),
    }
}

async fn fznews_get(client: &Client, url: &Url) -> Result<Option<String>> {
    let response = client
        .get(url.clone())
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response
        .error_for_status()
        .with_context(|| format!("requesting {url}"))?;
    let bytes = response.bytes().await?;
    let (text, _, _) = encoding_rs::GBK.decode(&bytes);
    Ok(Some(text.into_owned()))
}

async fn fznews_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 福州日报社数字报：paperindex 给出首版代号，页面内 banciArray 给出当日版面，
    // 每版一张整版图，文章标题来自版面上的 AREA 热区。
    let index_url = Url::parse(&format!("{FZNEWS_BASE}/{paper}/paperindex.htm"))?;
    let Some(index_html) = fznews_get(client, &index_url).await? else {
        return Ok(None);
    };
    let Some(target) = meta_refresh_url(&index_html).map(str::to_owned) else {
        return Ok(None);
    };
    let first_code = target
        .trim_end_matches(".html")
        .rsplit('/')
        .next()
        .and_then(|name| name.split_once('_').map(|(_, code)| code.to_owned()))
        .unwrap_or_else(|| "001".to_owned());
    let stamp = date.format("%Y%m%d").to_string();
    let root = format!("{FZNEWS_BASE}/{paper}/{}", date.format("%Y"));
    let first_url = Url::parse(&format!("{root}/{stamp}/{stamp}_{first_code}/{stamp}_{first_code}.html"))?;
    let Some(first_html) = fznews_get(client, &first_url).await? else {
        return Ok(None);
    };
    let Some(stamp) = quoted_value(&first_html, "YMD=\"") else {
        return Ok(None);
    };
    let Some(numbers) = quoted_value(&first_html, "banciArray=\"") else {
        return Ok(None);
    };
    let base = Url::parse(&format!("{root}/{stamp}/"))?;

    let results: Vec<Result<Option<PdfLink>>> =
        join_all(numbers.split(',').filter(|number| !number.is_empty()).map(|number| {
        let client = client.clone();
        let base = base.clone();
        let stamp = stamp.clone();
        let first_url = first_url.clone();
        let first_html = first_html.clone();
        let number = number.to_owned();
        async move {
            let page_url = base.join(&format!("{stamp}_{number}/{stamp}_{number}.html"))?;
            let html = if page_url == first_url {
                first_html
            } else {
                match fznews_get(&client, &page_url).await {
                    Ok(Some(html)) => html,
                    _ => return Ok(None),
                }
            };
            let Some((image, title)) = fznews_page_image(&html) else {
                return Ok(None);
            };
            Ok(Some(PdfLink {
                url: page_url.join(&image)?,
                section_title: fznews_label(&title, &number),
                news_titles: fznews_area_titles(&html),
            }))
        }
    }))
    .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_fznews(
    client: &Client,
    date: NaiveDate,
    code: &'static str,
    name: &'static str,
    paper: &str,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(name, date, |day| fznews_pages(client, day, paper)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, code, None).await
}

const HZDAILY_BASE: &str = "https://hzdaily.hangzhou.com.cn";
const HZDAILY_PAPERS: &[(&str, &str, &str, u32)] = &[
    ("hzdaily", "杭州日报", "hzrb", 1),
    ("dskb", "都市快报", "dskb", 2),
    ("mrsb", "每日商报", "mrsb", 3),
];

async fn hzdaily_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
    number: u32,
) -> Result<Option<Vec<PdfLink>>> {
    // 杭报集团数字报：page_list 列出当日各版，page_view 提供整版图，article_list 提供文章标题。
    let stamp = date.format("%Y%m%d").to_string();
    let base = format!("{HZDAILY_BASE}/{paper}/{}", date.format("%Y/%m/%d"));
    let listing_url = format!("{base}/page_list_{stamp}.html");
    let Some(listing) = fetch_html(client, &listing_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&listing);
    let anchor_selector =
        Selector::parse("a[href^=\"page_detail_\"]").map_err(|error| anyhow!("{error:?}"))?;
    let mut entries = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let page_code = href
            .trim_end_matches(".html")
            .rsplit('_')
            .next()
            .unwrap_or("")
            .to_owned();
        if page_code.is_empty() {
            continue;
        }
        let title = anchor.value().attr("title").unwrap_or("");
        let title = title
            .split_once('版')
            .map(|(_, name)| name.trim_start_matches([':', '：']).trim())
            .unwrap_or(title)
            .to_owned();
        entries.push((title, page_code));
    }
    if entries.is_empty() {
        return Ok(None);
    }

    let results: Vec<Result<Option<PdfLink>>> = join_all(entries.into_iter().map(|(title, page_code)| {
        let client = client.clone();
        let base = base.clone();
        async move {
            let view_url = format!("{base}/page_view_{number}_{page_code}.html");
            let Some(view) = fetch_html(&client, &view_url).await? else {
                return Ok(None);
            };
            let view_document = Html::parse_document(&view);
            let image_selector = Selector::parse("img#pageImg").map_err(|error| anyhow!("{error:?}"))?;
            let Some(image) = view_document
                .select(&image_selector)
                .next()
                .and_then(|img| img.value().attr("src"))
            else {
                return Ok(None);
            };
            let mut news_titles = Vec::new();
            let articles_url = format!("{base}/article_list_{number}_{page_code}.html");
            if let Some(articles) = fetch_html(&client, &articles_url).await? {
                let articles_document = Html::parse_document(&articles);
                let article_selector =
                    Selector::parse("a[href*=\"article_detail\"]").map_err(|error| anyhow!("{error:?}"))?;
                for anchor in articles_document.select(&article_selector) {
                    let text = anchor
                        .text()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !text.is_empty() && !news_titles.contains(&text) {
                        news_titles.push(text);
                    }
                }
            }
            let version = page_code.get(page_code.len().saturating_sub(3)..).unwrap_or("");
            Ok(Some(PdfLink {
                url: Url::parse(&format!("{base}/"))?.join(image)?,
                section_title: format!("{version} {title}").trim().to_owned(),
                news_titles,
            }))
        }
    }))
    .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_hzdaily(
    client: &Client,
    date: NaiveDate,
    code: &'static str,
    name: &'static str,
    paper: &str,
    number: u32,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) =
        recent_links(name, date, |day| hzdaily_pages(client, day, paper, number)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, code, None).await
}

const YINCHUAN_PAPERS: &[(&str, &str, &str)] = &[
    ("yinchuanrb", "银川日报", "ycrb"),
    ("yinchuanwb", "银川晚报", "ycwb"),
];

async fn yinchuan_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 银川日报/晚报：逐版探测 node_NN.html，从翻页器中取该版整版图（去掉 _m/_s 后缀）。
    let base = format!(
        "https://szb.ycen.com.cn/{paper}/pc/layout/{}",
        date.format("%Y%m/%d")
    );
    let mut links = Vec::new();
    for number in 1..=100 {
        let page_url = Url::parse(&format!("{base}/node_{number:02}.html"))?;
        let Some(html) = fetch_html(client, page_url.as_str()).await? else {
            break;
        };
        let boxes = hhhtrb_paper_boxes(&html);
        let Some((image, news_titles)) = boxes.get(number - 1) else {
            break;
        };
        let title = hhhtrb_title(&html);
        links.push(PdfLink {
            url: page_url.join(image)?,
            section_title: format!("{number:02} {title}").trim().to_owned(),
            news_titles: news_titles.clone(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_yinchuan(
    client: &Client,
    date: NaiveDate,
    code: &'static str,
    name: &'static str,
    paper: &str,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(name, date, |day| yinchuan_pages(client, day, paper)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, code, None).await
}

const HUBEI_PAPERS: &[(&str, &str, &str, &str)] = &[
    ("hbrb_hb", "湖北日报", "epaper", "node_01.html"),
    ("ctdsb", "楚天都市报", "ctdsbepaper", "node_A01.html"),
    ("ncxb", "农村新报", "ncxbepaper", "node_01.html"),
];

fn collect_urls(html: &str, marker: &str, base: &Url) -> Vec<Url> {
    let mut urls = Vec::new();
    let mut rest = html;
    while let Some(position) = rest.find(marker) {
        rest = &rest[position + marker.len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        if let Ok(url) = base.join(&rest[..end]) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        rest = &rest[end..];
    }
    urls
}

fn edition_label(html: &str) -> Option<(String, String)> {
    let mut search = 0;
    while let Some(offset) = html[search..].find('第') {
        let position = search + offset;
        let rest = &html[position..];
        let end = rest.find('<').unwrap_or(rest.len()).min(120);
        let text = rest[..end].replace("&nbsp;", " ");
        if let Some(parsed) = parse_edition_text(&text) {
            return Some(parsed);
        }
        search = position + '第'.len_utf8();
    }
    None
}

async fn hubei_pages(
    client: &Client,
    date: NaiveDate,
    host: &str,
    first_page: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 湖北日报系：每版有带哈希文件名的 PDF，PDF 不可用时回退到整版高清图。
    let first_url = Url::parse(&format!(
        "https://{host}.hubeidaily.net/pc/column/{}/{first_page}",
        date.format("%Y%m/%d")
    ))?;
    let Some(first_html) = fetch_browser_html(client, &first_url).await? else {
        return Ok(None);
    };
    let mut nodes = collect_urls(&first_html, "href=\"", &first_url)
        .into_iter()
        .filter(|url| url.path().contains("node_") && url.path().ends_with(".html"))
        .collect::<Vec<_>>();
    if !nodes.contains(&first_url) {
        nodes.push(first_url.clone());
    }
    nodes.sort_by_key(|url| node_number(url));

    let results: Vec<Result<Option<PdfLink>>> =
        join_all(nodes.into_iter().enumerate().map(|(ordinal, node)| {
            let client = client.clone();
            let first_url = first_url.clone();
            let first_html = first_html.clone();
            async move {
                let html = if node == first_url {
                    first_html
                } else {
                    match fetch_browser_html(&client, &node).await {
                        Ok(Some(html)) => html,
                        _ => return Ok(None),
                    }
                };
                let pdfs = collect_urls(&html, "href=\"", &node)
                    .into_iter()
                    .filter(|url| url.path().to_ascii_lowercase().ends_with(".pdf"))
                    .map(|mut url| {
                        // 版面页的附件链接少一层 /pc，实际文件位于 /pc/attachment/…。
                        if url.path().starts_with("/attachment/") {
                            let path = url.path().replacen("/attachment/", "/pc/attachment/", 1);
                            url.set_path(&path);
                        }
                        url
                    })
                    .collect::<Vec<_>>();
                let images = collect_urls(&html, "src=\"", &node)
                    .into_iter()
                    .filter(|url| url.path().contains("/pic/") && !url.path().ends_with("_m.jpg") && !url.path().ends_with("_s.jpg"))
                    .map(|url| {
                        let mut text = url.as_str().to_owned();
                        for suffix in [".1", ".2"] {
                            if text.ends_with(suffix) {
                                text.truncate(text.len() - suffix.len());
                            }
                        }
                        Url::parse(&text).unwrap_or(url)
                    })
                    .collect::<Vec<_>>();
                let mut pdf = pdfs.get(ordinal).or(pdfs.first()).cloned();
                let image = images.get(ordinal).or(images.first()).cloned();
                if let Some(candidate) = pdf.clone() {
                    let ok = client
                        .head(candidate)
                        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                        .send()
                        .await
                        .map(|response| response.status().is_success())
                        .unwrap_or(false);
                    if !ok {
                        pdf = None;
                    }
                }
                let Some(resource) = pdf.or(image) else {
                    return Ok(None);
                };
                let section_title = edition_label(&html)
                    .map(|(title, _)| title)
                    .unwrap_or_else(|| format!("第{:02}版", ordinal + 1));
                Ok(Some(PdfLink {
                    url: resource,
                    section_title,
                    news_titles: content_titles(&html)?,
                }))
            }
        }))
        .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_hubei(
    client: &Client,
    date: NaiveDate,
    code: &'static str,
    name: &'static str,
    host: &str,
    first_page: &str,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) =
        recent_links(name, date, |day| hubei_pages(client, day, host, first_page)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, code, None).await
}

async fn hgrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 黄冈日报：版面 JSON 接口给出每版名称、PDF/图片地址与文章标题。
    let url = format!(
        "http://api.hgdaily.com.cn:58888/api/epaper/getLayouts?id=1&date={}",
        date.format("%Y-%m-%d")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Ok(None);
    }
    let data: Value = response.json().await?;
    let mut links = Vec::new();
    for layout in data["layouts"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let code = layout["layoutCode"].as_str().unwrap_or("").trim();
        let name = layout["layoutName"].as_str().unwrap_or("").trim();
        let resource = layout["extField"]["pdfUrl"]
            .as_str()
            .filter(|value| !value.is_empty())
            .or_else(|| layout["imageUrl"].as_str())
            .filter(|value| !value.is_empty());
        let Some(resource) = resource else {
            continue;
        };
        let mut news_titles = Vec::new();
        for article in layout["articles"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            if let Some(title) = article["title"].as_str() {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
            }
        }
        let section_title = format!("{code} {name}").trim().to_owned();
        links.push(PdfLink {
            url: Url::parse(resource).with_context(|| format!("invalid URL: {resource}"))?,
            section_title: if section_title.is_empty() {
                format!("第{:02}版", links.len() + 1)
            } else {
                section_title
            },
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn jzrb_hb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!(
            "http://news.cnchu.com/jzrb/pc/images/{}/A{{page03}}/rb{{page02}}b{stamp}C.pdf",
            date.format("%Y-%m/%d")
        ),
    )
    .await
}

fn bz_entries(value: &Value, out: &mut Vec<Value>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Object(source)) = map.get("_source") {
                if source.contains_key("pdfFilePath_sore") {
                    let mut merged = source.clone();
                    if let Some(id) = map.get("_id") {
                        merged.insert("_id".to_owned(), id.clone());
                    }
                    out.push(Value::Object(merged));
                }
            }
            if map.contains_key("pdfFilePath_sore") && map.contains_key("_id") {
                out.push(value.clone());
            }
            for child in map.values() {
                bz_entries(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                bz_entries(child, out);
            }
        }
        _ => {}
    }
}

fn json_items<'a>(value: &'a Value, key: &str, out: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            if map.contains_key(key) {
                out.push(value);
            }
            for child in map.values() {
                json_items(child, key, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                json_items(child, key, out);
            }
        }
        _ => {}
    }
}

async fn bz_query(
    client: &Client,
    base: &str,
    index: &str,
    query: Value,
    identity: &str,
) -> Result<Option<Value>> {
    let url = format!("{base}/data/query");
    // 该平台对 reqwest 的 POST 会直接重置连接，GET 同样能查询，故用 GET。
    let query_text = query.to_string();
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .query(&[("index", index), ("query", query_text.as_str())])
        .header("myIdentity", identity)
        .header("X-Requested-With", "XMLHttpRequest")
        .header("Origin", base)
        .header("Referer", format!("{base}/bz/html/index.html"))
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    Ok(Some(response.json().await?))
}

async fn bz_platform_pages(
    client: &Client,
    date: NaiveDate,
    base: &str,
    fallback: Option<&str>,
) -> Result<Option<Vec<PdfLink>>> {
    bz_platform_pages_for(client, date, base, fallback, 1).await
}

async fn bz_platform_pages_for(
    client: &Client,
    date: NaiveDate,
    base: &str,
    fallback: Option<&str>,
    column_id: u64,
) -> Result<Option<Vec<PdfLink>>> {
    // 方正 bz 平台（中国中医药报、中华合作时报、中国自然资源报）：
    // 游客登录后按日期查询版面与文章；接口不可用时用 fallback 模板逐版探测。
    let now = chrono::Local::now().timestamp_millis();
    // 前端生成一个 UUID，先向 ipLogin 注册为游客身份，再作为 myIdentity 请求头查询。
    let identity = uuid::Uuid::new_v4().to_string();
    let refresh_url = format!("{base}/servlet/user/refresh?rd={now}");
    let _ = client
        .get(&refresh_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await;
    let login_url = format!("{base}/user/ipLogin?identity={identity}&rd={now}&_={now}");
    let _ = client
        .get(&login_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await;
    let day = date.format("%Y-%m-%d").to_string();
    let target = match fetch_json_value(client, &format!("{base}/xcms-pc/static/cache/bz1.json")).await
    {
        Ok(Some(Value::Array(dates))) => {
            if dates.iter().any(|value| value.as_str() == Some(day.as_str())) {
                day.clone()
            } else {
                // 不在这里取最近日期：交给上层按天回退，输出目录才会用实际日期。
                return Ok(None);
            }
        }
        _ => day.clone(),
    };
    let page_query = serde_json::json!({
        "from": 0,
        "size": 999,
        "query": {"bool": {"must": [
            {"term": {"columns.id": column_id}},
            {"term": {"bzDate_date_sore": target}},
        ]}},
        "sort": [{"pageIndex_int_sore": {"order": "asc"}}],
    });
    let data = bz_query(client, base, "bz_page", page_query, &identity).await.ok().flatten();
    if let Some(data) = data {
        let mut entries = Vec::new();
        bz_entries(&data, &mut entries);
        let article_results = join_all(entries.iter().map(|entry| {
            let client = client.clone();
            let base = base.to_owned();
            let identity = identity.clone();
            let page_id = entry.get("_id").and_then(Value::as_str).unwrap_or("").to_owned();
            async move {
                if page_id.is_empty() {
                    return (String::new(), Vec::new());
                }
                let query = serde_json::json!({
                    "from": 0,
                    "size": 999,
                    "query": {"bool": {"must": [
                        {"term": {"columns.id": column_id}},
                        {"term": {"pageId_no_analyzer_sore": page_id}},
                    ]}},
                    "sort": [{"articleIndex_int_sore": {"order": "asc"}}],
                });
                let Ok(Some(result)) = bz_query(&client, &base, "bz_article", query, &identity).await else {
                    return (String::new(), Vec::new());
                };
                let mut found = Vec::new();
                json_items(&result, "title_ngram_sore", &mut found);
                let mut titles = Vec::new();
                let mut page_name = String::new();
                for item in found {
                    if page_name.is_empty() {
                        page_name = item
                            .get("pageName_ngram_sore")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_owned();
                    }
                    if let Some(title) = item.get("title_ngram_sore").and_then(Value::as_str) {
                        let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                        if !title.is_empty() && !titles.contains(&title) {
                            titles.push(title);
                        }
                    }
                }
                (page_name, titles)
            }
        }))
        .await;
        let mut pages = Vec::new();
        for (entry, (page_name, titles)) in entries.iter().zip(article_results) {
            let Some(path) = entry.get("pdfFilePath_sore").and_then(Value::as_str) else {
                continue;
            };
            let name = if page_name.is_empty() {
                entry.get("pageName_sore").and_then(Value::as_str).unwrap_or("").trim().to_owned()
            } else {
                page_name
            };
            let name = name.as_str();
            let name = match name.split_once('版') {
                Some((head, tail))
                    if !head.trim_start_matches('第').trim().is_empty()
                        && head
                            .trim_start_matches('第')
                            .trim()
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric()) =>
                {
                    tail.trim_start_matches([':', '：']).trim().to_owned()
                }
                _ => name.to_owned(),
            };
            let label = if name.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                name
            };
            let url = if path.starts_with('/') {
                format!("{base}/dataFile{path}")
            } else {
                path.to_owned()
            };
            pages.push(PdfLink {
                url: Url::parse(&url).with_context(|| format!("invalid PDF URL: {url}"))?,
                section_title: if label.is_empty() {
                    format!("第{:02}版", pages.len() + 1)
                } else {
                    label
                },
                news_titles: titles,
            });
        }
        if !pages.is_empty() {
            return Ok(Some(pages));
        }
    }
    match fallback {
        Some(template) => probe_pages(client, template).await,
        None => Ok(None),
    }
}

async fn zgzyyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let fallback = format!(
        "https://paper.cntcm.com.cn/dataFile/batch/zgzyyb/bz/20261101/%E4%B8%AD%E5%9B%BD%E4%B8%AD%E5%8C%BB%E8%8D%AF%E6%8A%A5/{stamp}/{stamp}{{page03}}.pdf"
    );
    bz_platform_pages(client, date, "https://paper.cntcm.com.cn", Some(&fallback)).await
}

async fn zgnz_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    bz_platform_pages_for(client, date, "http://szb.zh-hz.com", None, 2).await
}

async fn zhhz_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    bz_platform_pages(client, date, "http://szb.zh-hz.com", None).await
}

async fn zrzyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    bz_platform_pages(client, date, "https://szb.iziran.net", None).await
}

async fn hcwb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    bz_platform_pages(client, date, "http://szbh5.hcwang.cn", None).await
}

async fn zgkyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    bz_platform_pages(client, date, "https://szb.zgkyb.com", None).await
}

const ZZRS_BASE: &str = "https://www.zuzhirenshi.com";

async fn zzrsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 中国组织人事报：先按年月查期次列表，再用期次 id 取版面与文章。
    let list_url = format!("{ZZRS_BASE}/api/welcome/selectPastDianZiBao");
    let listing: Value = client
        .post(&list_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .json(&serde_json::json!({
            "years": date.format("%Y").to_string(),
            "months": date.month().to_string(),
        }))
        .send()
        .await
        .with_context(|| format!("requesting {list_url}"))?
        .json()
        .await?;
    let target = date.format("%Y-%m-%d").to_string();
    let issue_id = listing["data"]
        .as_array()
        .and_then(|items| {
            items.iter().find(|entry| {
                entry["releaseDate"]
                    .as_str()
                    .map(|value| value.get(..10) == Some(target.as_str()))
                    .unwrap_or(false)
            })
        })
        .and_then(|entry| entry["id"].as_str())
        .map(str::to_owned);
    let Some(issue_id) = issue_id else {
        return Ok(None);
    };
    let home_url = format!("{ZZRS_BASE}/api/welcome/dianZiBaoHomePage");
    let detail: Value = client
        .post(&home_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .json(&serde_json::json!({ "id": issue_id }))
        .send()
        .await
        .with_context(|| format!("requesting {home_url}"))?
        .json()
        .await?;
    let base = Url::parse(&format!("{ZZRS_BASE}/"))?;
    let mut pages = Vec::new();
    for item in detail["data"]["dianzibaoShowList"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
        let Some(path) = item["areapdfPath"].as_str() else {
            continue;
        };
        let mut titles = Vec::new();
        for area in item["areaCoordinateList"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            if let Some(title) = area["newsName"].as_str() {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
        }
        let name = item["columnName"].as_str().unwrap_or("").trim();
        pages.push(PdfLink {
            url: base.join(path)?,
            section_title: if name.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                name.to_owned()
            },
            news_titles: titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn macaodaily_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 澳门日报：colA01 页面含全天版面目录（.macao-toc-item 文章列表、
    // .macao-layout-item 整版图），按 data-layout-id 对应起来。
    let url = format!(
        "https://www.macaodaily.com/column/{}/colA01.html",
        date.format("%Y%m/%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let toc_selector = Selector::parse("div.macao-toc-item").map_err(|error| anyhow!("{error:?}"))?;
    let layout_selector =
        Selector::parse("div.macao-layout-item").map_err(|error| anyhow!("{error:?}"))?;
    let link_selector = Selector::parse("li a").map_err(|error| anyhow!("{error:?}"))?;
    let image_selector = Selector::parse("img[data-src]").map_err(|error| anyhow!("{error:?}"))?;

    let mut articles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for item in document.select(&toc_selector) {
        let Some(id) = item.value().attr("data-layout-id") else {
            continue;
        };
        let mut titles = Vec::new();
        for anchor in item.select(&link_selector) {
            let title = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
        }
        articles.insert(id.to_owned(), titles);
    }

    let mut pages = Vec::new();
    for item in document.select(&layout_selector) {
        let Some(id) = item.value().attr("data-layout-id") else {
            continue;
        };
        let Some(image) = item
            .select(&image_selector)
            .next()
            .and_then(|img| img.value().attr("data-src"))
        else {
            continue;
        };
        let layout = item.value().attr("data-layout").unwrap_or("").trim();
        let name = item.value().attr("data-name").unwrap_or("").trim();
        let label = [layout, name]
            .iter()
            .filter(|part| !part.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        pages.push(PdfLink {
            url: Url::parse(image)?,
            section_title: if label.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                label
            },
            news_titles: articles.get(id).cloned().unwrap_or_default(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const EXMOO_BASE: &str = "https://www.exmoo.com";

async fn exmoo_issue(client: &Client, date: NaiveDate) -> Result<Option<String>> {
    // 澳门力报：往期列表的缩略图路径带日期，按日期找到期号。
    let target = date.format("%Y-%m-%d").to_string();
    for page in 1..60 {
        let url = if page == 1 {
            format!("{EXMOO_BASE}/read/list")
        } else {
            format!("{EXMOO_BASE}/read/list?page={page}")
        };
        let Some(html) = fetch_html(client, &url).await? else {
            return Ok(None);
        };
        let mut oldest: Option<String> = None;
        for block in html.split("exmoo-cover-container-outer").skip(1) {
            let issue = block.find("/read/").and_then(|start| {
                let rest = &block[start + "/read/".len()..];
                let end = rest.find(".html")?;
                Some(rest[..end].to_owned())
            });
            let issue = issue.filter(|value| value.chars().all(|c| c.is_ascii_digit()));
            let issue_date = block.find("epaper/").and_then(|start| {
                let rest = &block[start + "epaper/".len()..];
                rest.get(..10).map(str::to_owned)
            });
            let (Some(issue), Some(issue_date)) = (issue, issue_date) else {
                continue;
            };
            if issue_date == target {
                return Ok(Some(issue));
            }
            if oldest.as_deref().is_none_or(|old| issue_date.as_str() < old) {
                oldest = Some(issue_date);
            }
        }
        if let Some(oldest) = oldest {
            if oldest < target {
                return Ok(None);
            }
        }
    }
    Ok(None)
}

async fn exmoo_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let Some(issue) = exmoo_issue(client, date).await? else {
        return Ok(None);
    };
    let url = format!("{EXMOO_BASE}/read/{issue}.html");
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let mut images: BTreeMap<u32, String> = BTreeMap::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("addPage2(") {
        rest = &rest[position + "addPage2(".len()..];
        let Some(comma) = rest.find(',') else {
            break;
        };
        let Ok(number) = rest[..comma].trim().parse::<u32>() else {
            continue;
        };
        let after = &rest[comma + 1..];
        let Some(quote) = after.find('\'') else {
            break;
        };
        let image = &after[quote + 1..];
        let Some(end) = image.find('\'') else {
            break;
        };
        images.entry(number).or_insert_with(|| image[..end].to_owned());
    }
    let mut links = Vec::new();
    for (number, image) in images {
        links.push(PdfLink {
            url: Url::parse(&image).with_context(|| format!("invalid image URL: {image}"))?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn mdt_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 澳門每日時報：PDF 版次页按日期列出整份报纸的 PDF。
    let url = "https://macaudailytimes.com.mo/pdf-editions";
    let Some(html) = fetch_html(client, url).await? else {
        return Ok(None);
    };
    let target = date.format("%Y-%m-%d").to_string();
    let mut found: Vec<String> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("https://macaudailytimes.com.mo/files/pdf") {
        rest = &rest[position..];
        let Some(end) = rest.find(".pdf") else {
            break;
        };
        let candidate = &rest[..end + 4];
        rest = &rest[end + 4..];
        let Some(date_position) = candidate.find(&target) else {
            continue;
        };
        if !candidate[..date_position].ends_with('-') {
            continue;
        }
        let after = &candidate[date_position + target.len()..];
        if after != ".pdf" && !after.starts_with('-') {
            continue;
        }
        if !found.iter().any(|url| url == candidate) {
            found.push(candidate.to_owned());
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    let plain: Vec<String> = found
        .iter()
        .filter(|url| url.ends_with(&format!("-{target}.pdf")))
        .cloned()
        .collect();
    let selected = if plain.is_empty() { found } else { plain };
    Ok(Some(
        selected
            .into_iter()
            .map(|url| {
                let label = url
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(".pdf")
                    .to_owned();
                PdfLink {
                    section_title: label,
                    news_titles: Vec::new(),
                    url: Url::parse(&url).expect("validated PDF URL"),
                }
            })
            .collect(),
    ))
}

async fn chengpou_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 正報（chengpou.com.mo）：每日一个整份报纸 PDF。
    let stamp = date.format("%Y%m%d").to_string();
    let url = Url::parse(&format!("https://www.chengpou.com.mo/uploads/pdf/{stamp}.pdf"))?;
    let response = client
        .get(url.clone())
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !response.status().is_success() || !content_type.contains("pdf") {
        return Ok(None);
    }
    Ok(Some(vec![PdfLink {
        url,
        section_title: stamp,
        news_titles: Vec::new(),
    }]))
}

async fn ydn_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 台湾青年日报：每日一个整份报纸 PDF。
    let stamp = date.format("%Y%m%d").to_string();
    let url = Url::parse(&format!(
        "https://www.ydn.com.tw/uFiles/Epaper/{}/{}/{stamp}.pdf",
        date.format("%Y"),
        date.format("%Y_%m")
    ))?;
    let response = client
        .get(url.clone())
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !response.status().is_success() || !content_type.contains("pdf") {
        return Ok(None);
    }
    Ok(Some(vec![PdfLink {
        url,
        section_title: stamp,
        news_titles: Vec::new(),
    }]))
}

async fn xxcb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 潇湘晨报：日期接口返回每版 PDF（带签名的临时地址）。
    let url = format!(
        "https://xxcb.cn/api/newspaper/pdfs/get?date={}",
        date.format("%Y-%m-%d")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = response.json().await?;
    let mut pages = Vec::new();
    for row in data["data"]["list"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(pdf) = row["pdfUrl"].as_str() else {
            continue;
        };
        let edition = row["edition"].as_str().unwrap_or("").trim();
        pages.push(PdfLink {
            url: Url::parse(pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title: if edition.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                edition.to_owned()
            },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn cdsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 成都商报：方正翻页器，col01 含全天版面、整版图和文章热区。
    let url = format!(
        "https://e.cdsb.com/epaper/pc/col/{}/col01.html",
        date.format("%Y%m/%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let title_selector = Selector::parse("h3.h3Class").map_err(|error| anyhow!("{error:?}"))?;
    let mut titles = Vec::new();
    for heading in document.select(&title_selector) {
        let text = heading
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let text = parse_edition_text(&text).map(|(title, _)| title).unwrap_or(text);
        if !text.is_empty() && !titles.contains(&text) {
            titles.push(text);
        }
    }
    // 版面导航里隐藏的 data-pdfUrl 按版号给出原版 PDF。
    let mut pdfs: HashMap<u32, String> = HashMap::new();
    let list_selector = Selector::parse("ul[id]").map_err(|error| anyhow!("{error:?}"))?;
    let pdf_selector = Selector::parse("span.pdfUrl").map_err(|error| anyhow!("{error:?}"))?;
    for list in document.select(&list_selector) {
        let Some(id) = list.value().attr("id") else {
            continue;
        };
        let Ok(number) = id.parse::<u32>() else {
            continue;
        };
        if let Some(pdf) = list
            .select(&pdf_selector)
            .next()
            .and_then(|span| span.value().attr("data-pdfUrl"))
        {
            pdfs.insert(number, pdf.to_owned());
        }
    }
    let mut pages = Vec::new();
    for (index, block) in html.split("<div class=\"paper-box\">").skip(1).enumerate() {
        let Some(image) = block.find("data-src=\"").and_then(|start| {
            let rest = &block[start + "data-src=\"".len()..];
            let end = rest.find('"')?;
            Some(&rest[..end])
        }) else {
            continue;
        };
        let mut news_titles = Vec::new();
        let mut rest = block;
        while let Some(position) = rest.find("topic=\"") {
            rest = &rest[position + "topic=\"".len()..];
            let Some(end) = rest.find('"') else {
                break;
            };
            let title = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
            rest = &rest[end + 1..];
        }
        let resource = pdfs
            .get(&(index as u32 + 1))
            .map(String::as_str)
            .unwrap_or(image);
        pages.push(PdfLink {
            url: Url::parse(resource)
                .with_context(|| format!("invalid resource URL: {resource}"))?,
            section_title: titles
                .get(index)
                .cloned()
                .unwrap_or_else(|| format!("第{:02}版", index + 1)),
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

/// 陕西日报：版面页含全天整版图、各版名称与各版文章列表。
async fn sxrb_sn_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://esb.sxdaily.com.cn/pc/layout/{}/node_01.html",
        date.format("%Y%m/%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let title_selector =
        Selector::parse("span.title").map_err(|error| anyhow!("{error:?}"))?;
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let anchor_selector = Selector::parse("a").map_err(|error| anyhow!("{error:?}"))?;
    let names: Vec<String> = document
        .select(&title_selector)
        .map(|span| {
            let text = span
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            match text.find('版') {
                Some(position) => {
                    let number = text[..position].trim();
                    let name = text[position + '版'.len_utf8()..]
                        .trim_start_matches(['：', ':', ' '])
                        .trim();
                    if name.is_empty() {
                        number.to_owned()
                    } else {
                        format!("{number} {name}")
                    }
                }
                None => text,
            }
        })
        .collect();
    let mut images: Vec<String> = Vec::new();
    for img in document.select(&img_selector) {
        // 缩略图在 src（_m.jpg），原图在 data-src。
        for attribute in ["data-src", "src"] {
            let Some(src) = img.value().attr(attribute) else {
                continue;
            };
            if !src.starts_with("https://esb.sxdaily.com.cn/pc/pic/")
                || !src.ends_with(".jpg")
                || src.ends_with("_m.jpg")
                || src.ends_with("_s.jpg")
            {
                continue;
            }
            if !images.iter().any(|existing| existing == src) {
                images.push(src.to_owned());
            }
        }
    }
    let mut links = Vec::new();
    for (index, block) in html.split("<div class=\"item\">").skip(1).enumerate() {
        let Some(image) = images.get(index) else {
            break;
        };
        let fragment = Html::parse_fragment(block);
        let mut news_titles = Vec::new();
        for anchor in fragment.select(&anchor_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            if !href.contains("content") {
                continue;
            }
            let title = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        links.push(PdfLink {
            url: Url::parse(image)?,
            section_title: names
                .get(index)
                .cloned()
                .unwrap_or_else(|| format!("第{:02}版", index + 1)),
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// shenzhenDaily：逐版探测；每版有原版 PDF，站点只给出“版次”，二级标题取文章 h3。
async fn szdaily_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("https://szdaily.sznews.com/PC/layout/{}", date.format("%Y%m/%d"));
    let anchor_selector = Selector::parse("a").map_err(|error| anyhow!("{error:?}"))?;
    let heading_selector = Selector::parse("h3").map_err(|error| anyhow!("{error:?}"))?;
    let nav_selector = Selector::parse("a.nav-item").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let mut news_titles = Vec::new();
        for heading in document.select(&heading_selector) {
            let title = heading
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if title.is_empty() || title == "点击查看报纸版面" || news_titles.contains(&title) {
                continue;
            }
            news_titles.push(title);
        }
        let page_url = Url::parse(&url)?;
        let mut pdf: Option<Url> = None;
        for anchor in document.select(&anchor_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            if href.to_ascii_lowercase().ends_with(".pdf") {
                if let Ok(found) = page_url.join(href) {
                    pdf = Some(found);
                    break;
                }
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        let mut section_title = format!("第{number:02}版");
        for anchor in document.select(&nav_selector) {
            let text = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let Some((nav_number, name)) = text.split_once(' ') else {
                continue;
            };
            if nav_number.parse::<u32>() == Ok(number) && !name.trim().is_empty() {
                section_title.push(' ');
                section_title.push_str(name.trim());
                break;
            }
        }
        links.push(PdfLink {
            url: pdf,
            section_title,
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn dezhou_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 德州日报：vlist 列出各版，版面页含整版图和文章热区。
    let stamp = date.format("%Y%m%d").to_string();
    let vlist = format!(
        "https://dzb.dezhoudaily.com/shtml/dzrb/{}/{stamp}/vlist.shtml",
        date.format("%Y")
    );
    let Some(html) = fetch_html(client, &vlist).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let anchor_selector = Selector::parse("a[href*=\"vA\"]").map_err(|error| anyhow!("{error:?}"))?;
    let base = Url::parse("https://dzb.dezhoudaily.com")?;
    let mut editions: Vec<(String, Url)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.ends_with(".shtml") {
            continue;
        }
        let Ok(url) = base.join(href) else {
            continue;
        };
        if editions.iter().any(|(_, existing)| *existing == url) {
            continue;
        }
        let text = anchor
            .text()
            .collect::<String>()
            .replace(['‹', '›'], "")
            .replace(['：', ':'], " ");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some((_, label)) = text.split_once('第') else {
            continue;
        };
        let Some((version, name)) = label.split_once('版') else {
            continue;
        };
        editions.push((format!("{} {}", version.trim(), name.trim()).trim().to_owned(), url));
    }

    let results: Vec<Result<Option<PdfLink>>> = join_all(editions.into_iter().map(|(label, url)| {
        let client = client.clone();
        async move {
            let Some(page_html) = fetch_html(&client, url.as_str()).await? else {
                return Ok(None);
            };
            let mut image = None;
            let mut rest = page_html.as_str();
            while let Some(position) = rest.find("src=\"") {
                rest = &rest[position + "src=\"".len()..];
                let Some(end) = rest.find('"') else {
                    break;
                };
                let raw = &rest[..end];
                rest = &rest[end..];
                if raw.starts_with("/paperdata/") && raw.ends_with(".jpg") {
                    image = Some(url.join(raw)?);
                    break;
                }
            }
            let Some(image) = image else {
                return Ok(None);
            };
            let mut news_titles = Vec::new();
            let mut rest = page_html.as_str();
            while let Some(position) = rest.find("msg=\"") {
                rest = &rest[position + "msg=\"".len()..];
                let Some(end) = rest.find('"') else {
                    break;
                };
                let title = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
                rest = &rest[end + 1..];
            }
            Ok(Some(PdfLink {
                url: image,
                section_title: label,
                news_titles,
            }))
        }
    }))
    .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const HUAIAN_ENTRY: &str = "https://harb-m.yunpaper.cn/";

async fn huai_issue(client: &Client, date: NaiveDate) -> Result<Option<(String, String)>> {
    // 淮安日报云报：从当期沿「上一期」回溯到指定日期。
    let entry = Url::parse(HUAIAN_ENTRY)?;
    let response = client
        .get(entry)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| "requesting the 淮安日报 entry")?;
    let final_url = response.url().clone();
    let mut html = response.text().await?;
    let Some(issue) = final_url
        .path()
        .split("/mdid/")
        .nth(1)
        .and_then(|rest| rest.split('.').next())
    else {
        return Ok(None);
    };
    let mut issue_id = issue.to_owned();
    for _ in 0..60 {
        let Some(issue_date) = html
            .split("harb/")
            .nth(1)
            .and_then(|rest| rest.get(..10))
            .and_then(|text| NaiveDate::parse_from_str(text, "%Y-%m-%d").ok())
        else {
            return Ok(None);
        };
        if issue_date == date {
            return Ok(Some((html, issue_id)));
        }
        if issue_date < date {
            return Ok(None);
        }
        let media_id = html
            .split("mediaid=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or("112");
        let next_url = format!(
            "https://harb.yunpaper.cn/Home/Page/getnext?mediadateid={issue_id}&mediaid={media_id}&type=1"
        );
        let response = client
            .get(&next_url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("requesting {next_url}"))?;
        let payload: Value = response.json().await?;
        let Some(next_id) = payload["id"][0]["mediadateid"].as_str() else {
            return Ok(None);
        };
        issue_id = next_id.to_owned();
        let page_url = Url::parse(&format!(
            "https://harb.yunpaper.cn/Home/Page/index/mdid/{issue_id}.html"
        ))?;
        let Some(next_html) = fetch_browser_html(client, &page_url).await? else {
            return Ok(None);
        };
        html = next_html;
    }
    Ok(None)
}

async fn huai_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let Some((html, _)) = huai_issue(client, date).await? else {
        return Ok(None);
    };
    let mut page_ids: Vec<String> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("/Page/index/pageid/") {
        rest = &rest[position + "/Page/index/pageid/".len()..];
        let Some(end) = rest.find(".html") else {
            break;
        };
        let id = &rest[..end];
        if id.chars().all(|character| character.is_ascii_digit())
            && !page_ids.iter().any(|existing| existing == id)
        {
            page_ids.push(id.to_owned());
        }
        rest = &rest[end..];
    }
    let mut images: BTreeMap<u32, String> = BTreeMap::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("http://epaper.oss-cn-hangzhou.aliyuncs.com/harb/") {
        rest = &rest[position..];
        let end = rest.find(['\'', '"']).unwrap_or(rest.len());
        let url = &rest[..end];
        rest = &rest[end..];
        if let Some(number) = url
            .split("/P")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .and_then(|number| number.parse::<u32>().ok())
        {
            images.entry(number).or_insert_with(|| url.to_owned());
        }
    }
    if page_ids.is_empty() || images.is_empty() {
        return Ok(None);
    }

    let results: Vec<Result<Option<PdfLink>>> =
        join_all(page_ids.into_iter().enumerate().map(|(index, page_id)| {
            let client = client.clone();
            let images = images.clone();
            async move {
                let url = Url::parse(&format!(
                    "https://harb.yunpaper.cn/Page/index/pageid/{page_id}.html"
                ))?;
                let Some(page_html) = fetch_browser_html(&client, &url).await? else {
                    return Ok(None);
                };
                let document = Html::parse_document(&page_html);
                let selector = Selector::parse("a[href*=\"/Article/index/aid/\"]")
                    .map_err(|error| anyhow!("{error:?}"))?;
                let mut titles = Vec::new();
                for anchor in document.select(&selector) {
                    let title = anchor
                        .text()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
                let Some(image) = images.get(&(index as u32 + 1)) else {
                    return Ok(None);
                };
                Ok(Some(PdfLink {
                    url: Url::parse(image)?,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: titles,
                }))
            }
        }))
        .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn guiyang_pages(
    client: &Client,
    date: NaiveDate,
    host: &str,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 贵阳日报/晚报：按日期索引 meta refresh 到首版，版面页有每版 PDF 和文章列表。
    let index_url = Url::parse(&format!(
        "https://{host}/epaper/{paper}/html/{}/index.htm",
        date.format("%Y-%m/%d")
    ))?;
    let Some(html) = fetch_browser_html(client, &index_url).await? else {
        return Ok(None);
    };
    let Some(target) = meta_refresh_url(&html).map(str::to_owned) else {
        return Ok(None);
    };
    let first_url = index_url.join(&target)?;
    let Some(first_html) = fetch_browser_html(client, &first_url).await? else {
        return Ok(None);
    };
    let mut nodes = vec![first_url.clone()];
    for url in collect_urls(&first_html, "href=\"", &first_url) {
        if url.path().contains("node_") && url.path().ends_with(".htm") && !nodes.contains(&url) {
            nodes.push(url);
        }
    }

    let results: Vec<Result<Option<PdfLink>>> =
        join_all(nodes.into_iter().enumerate().map(|(index, url)| {
            let client = client.clone();
            let first_url = first_url.clone();
            let first_html = first_html.clone();
            async move {
                let html = if url == first_url {
                    first_html
                } else {
                    match fetch_browser_html(&client, &url).await {
                        Ok(Some(html)) => html,
                        _ => return Ok(None),
                    }
                };
                let Some(pdf) = collect_urls(&html, "href=\"", &url)
                    .into_iter()
                    .find(|candidate| candidate.path().to_ascii_lowercase().ends_with(".pdf"))
                else {
                    return Ok(None);
                };
                let document = Html::parse_document(&html);
                let selector = Selector::parse("h2 a").map_err(|error| anyhow!("{error:?}"))?;
                let mut titles = Vec::new();
                for anchor in document.select(&selector) {
                    let title = anchor
                        .text()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
                Ok(Some(PdfLink {
                    url: pdf,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: titles,
                }))
            }
        }))
        .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CANNEWS_BASE: &str = "https://ep.cannews.com.cn";

fn cannews_page_list(html: &str) -> Option<Vec<PdfLink>> {
    let document = Html::parse_document(html);
    let selector = Selector::parse("a[href]").map_err(|error| anyhow!("{error:?}")).ok()?;
    let mut titles: BTreeMap<u32, String> = BTreeMap::new();
    let mut pdfs: BTreeMap<u32, String> = BTreeMap::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if href.contains("sec_") {
            let Some(number) = href
                .split("sec_")
                .nth(1)
                .and_then(|rest| rest.split('.').next())
                .and_then(|number| number.parse::<u32>().ok())
            else {
                continue;
            };
            let text = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let Some(rest) = text.strip_prefix('第') else {
                continue;
            };
            let Some((label, name)) = rest.split_once('版') else {
                continue;
            };
            let name = name.trim_start_matches([':', '：']).trim();
            titles
                .entry(number)
                .or_insert_with(|| format!("{} {}", label.trim(), name).trim().to_owned());
        } else if href.ends_with(".pdf") {
            let Some(head) = href.split(".files/").next() else {
                continue;
            };
            let digits: String = head
                .chars()
                .rev()
                .take_while(|character| character.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let tail = &digits[digits.len().saturating_sub(2)..];
            let Ok(number) = tail.parse::<u32>() else {
                continue;
            };
            let path = href.trim_start_matches('/').trim_start_matches("./");
            pdfs.entry(number).or_insert_with(|| format!("{CANNEWS_BASE}/{path}"));
        }
    }
    let links: Vec<PdfLink> = pdfs
        .into_iter()
        .map(|(number, url)| PdfLink {
            url: Url::parse(&url).expect("absolute PDF URL"),
            section_title: titles
                .remove(&number)
                .unwrap_or_else(|| format!("第{number:02}版")),
            news_titles: Vec::new(),
        })
        .collect();
    if links.is_empty() { None } else { Some(links) }
}

async fn cannews_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 中国航空报：从当期沿「上一期」回溯到指定日期，版面 PDF 与版名同页给出。
    let root = format!("{CANNEWS_BASE}/publish/zghkb7/");
    let Some(html) = fetch_html(client, &root).await? else {
        return Ok(None);
    };
    let Some(target) = meta_refresh_url(&html).map(str::to_owned) else {
        return Ok(None);
    };
    let mut url = Url::parse(&root)?.join(target.trim())?;
    for _ in 0..80 {
        let Some(page_html) = fetch_html(client, url.as_str()).await? else {
            return Ok(None);
        };
        if let Some(stamp) = page_html
            .split("/package/")
            .nth(1)
            .and_then(|rest| rest.split('/').nth(1))
        {
            if let Ok(issue_date) = NaiveDate::parse_from_str(stamp, "%Y%m%d") {
                if issue_date == date {
                    return Ok(cannews_page_list(&page_html));
                }
                if issue_date < date {
                    return Ok(None);
                }
            }
        }
        let Some(position) = page_html.find("上一期") else {
            return Ok(None);
        };
        let before = &page_html[..position];
        let Some(href_start) = before.rfind("href=\"") else {
            return Ok(None);
        };
        let rest = &before[href_start + "href=\"".len()..];
        let Some(end) = rest.find('"') else {
            return Ok(None);
        };
        url = Url::parse(CANNEWS_BASE)?.join(&rest[..end])?;
    }
    Ok(None)
}

async fn kpsb_titles(client: &Client, date: NaiveDate) -> Vec<String> {
    // 科普时报：当期首版的 .bmname 版面目录给出各版名称（仅当期可访问）。
    let index_url = "https://digitalpaper.stdaily.com/http_www.kjrb.com/kjwzb/paperindex.htm";
    let Ok(Some(html)) = fetch_html(client, index_url).await else {
        return Vec::new();
    };
    let Some(target) = meta_refresh_url(&html).map(str::to_owned) else {
        return Vec::new();
    };
    let Ok(first_url) = Url::parse(index_url).and_then(|base| base.join(target.trim())) else {
        return Vec::new();
    };
    let Ok(Some(page_html)) = fetch_browser_html(client, &first_url).await else {
        return Vec::new();
    };
    if find_chinese_date(&page_html) != Some(date) {
        return Vec::new();
    }
    let document = Html::parse_document(&page_html);
    let Ok(selector) = Selector::parse("a#pageLink") else {
        return Vec::new();
    };
    let mut titles = Vec::new();
    let mut seen = HashSet::new();
    for anchor in document.select(&selector) {
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some(rest) = text.strip_prefix('第') else {
            continue;
        };
        let Some((number, name)) = rest.split_once('版') else {
            continue;
        };
        let Ok(number) = number.trim().parse::<u32>() else {
            continue;
        };
        if !seen.insert(number) {
            continue;
        }
        let name = name.trim_start_matches([':', '：']).trim();
        titles.push(format!("{number:02} {name}").trim().to_owned());
    }
    titles
}

async fn kpsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let titles = kpsb_titles(client, date).await;
    let Some(mut pages) = probe_pages(
        client,
        &format!(
            "https://digitalpaper.stdaily.com/http_www.kjrb.com/kjwzb/images/{}/{}/{{page02}}/KJWZB{stamp}{{page02}}.pdf",
            date.format("%Y-%m"),
            date.format("%d")
        ),
    )
    .await?
    else {
        return Ok(None);
    };
    for (index, page) in pages.iter_mut().enumerate() {
        if let Some(title) = titles.get(index) {
            page.section_title = title.clone();
        }
    }
    Ok(Some(pages))
}

async fn cgpnews_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 中国政府采购报：日期接口返回各版名称与高清整版图。
    let url = format!(
        "https://www.cgpnews.cn/app/dzb/edition/find-list?date={}",
        date.format("%Y-%m-%d")
    );
    let Some(data) = fetch_json_value(client, &url).await? else {
        return Ok(None);
    };
    let mut pages = Vec::new();
    for row in data["data"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let image = row["hdImage"]
            .as_str()
            .or_else(|| row["image"].as_str())
            .filter(|value| !value.is_empty());
        let Some(image) = image else {
            continue;
        };
        let number = row["editionNumber"].as_str().unwrap_or("").trim();
        let name = row["name"].as_str().unwrap_or("").trim();
        let label = format!("{number} {name}").trim().to_owned();
        pages.push(PdfLink {
            url: Url::parse(image).with_context(|| format!("invalid image URL: {image}"))?,
            section_title: if label.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                label
            },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn hash_flipbook_pages(
    client: &Client,
    date: NaiveDate,
    root: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 带哈希文件名的方正翻页器（黄石日报、东楚晚报、中国环境报）：入口跳到当期首版，
    // 首版列出各版链接，每版含整版图、版名和文章热区。
    let root_url = Url::parse(root)?;
    let Some(html) = fetch_browser_html(client, &root_url).await? else {
        return Ok(None);
    };
    let target = meta_refresh_url(&html).map(str::to_owned).or_else(|| {
        html.split("location.href").nth(1).and_then(|rest| {
            let start = rest.find(['\'', '"'])?;
            let rest = &rest[start + 1..];
            let end = rest.find(['\'', '"'])?;
            Some(rest[..end].to_owned())
        })
    });
    let Some(target) = target else {
        return Ok(None);
    };
    let first_url = root_url.join(target.trim())?;
    let stamp = first_url
        .path_segments()
        .and_then(|mut segments| {
            segments.find(|segment| {
                segment.len() > 9
                    && segment.as_bytes()[..8].iter().all(u8::is_ascii_digit)
                    && segment.as_bytes()[8] == b'_'
            })
        })
        .and_then(|segment| segment.get(..8))
        .map(str::to_owned);
    let expected = date.format("%Y%m%d").to_string();
    if stamp.as_deref() != Some(expected.as_str()) {
        return Ok(None);
    }
    let Some(first_html) = fetch_browser_html(client, &first_url).await? else {
        return Ok(None);
    };
    let mut page_urls = vec![first_url.clone()];
    let mut rest = first_html.as_str();
    while let Some(position) = rest.find("href=\"../") {
        rest = &rest[position + "href=\"".len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let raw = &rest[..end];
        rest = &rest[end..];
        if raw.ends_with(".html") && raw.contains('_') {
            if let Ok(url) = first_url.join(raw) {
                if !page_urls.contains(&url) {
                    page_urls.push(url);
                }
            }
        }
    }
    page_urls.sort_by_key(|url| {
        url.path_segments()
            .and_then(|mut segments| {
                segments.find(|segment| segment.matches('_').count() >= 2)
            })
            .and_then(|segment| segment.split('_').nth(1))
            .and_then(|number| number.parse::<u32>().ok())
            .unwrap_or(0)
    });

    let results: Vec<Result<Option<PdfLink>>> =
        join_all(page_urls.into_iter().enumerate().map(|(index, url)| {
            let client = client.clone();
            let first_url = first_url.clone();
            let first_html = first_html.clone();
            async move {
                let html = if url == first_url {
                    first_html
                } else {
                    match fetch_browser_html(&client, &url).await {
                        Ok(Some(html)) => html,
                        _ => return Ok(None),
                    }
                };
                let document = Html::parse_document(&html);
                let image_selector = Selector::parse("img#pageImg, img[usemap]")
                    .map_err(|error| anyhow!("{error:?}"))?;
                let Some(image) = document
                    .select(&image_selector)
                    .find(|img| img.value().attr("usemap").is_some())
                    .and_then(|img| img.value().attr("src"))
                else {
                    return Ok(None);
                };
                let title_selector = Selector::parse("h3").map_err(|error| anyhow!("{error:?}"))?;
                let label = document
                    .select(&title_selector)
                    .next()
                    .map(|heading| {
                        let text = heading.text().collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
                        parse_edition_text(&text).map(|(title, _)| title).unwrap_or(text)
                    })
                    .unwrap_or_default();
                let article_selector =
                    Selector::parse("li.resultList h4").map_err(|error| anyhow!("{error:?}"))?;
                let mut news_titles = Vec::new();
                for anchor in document.select(&article_selector) {
                    let text = anchor.text().collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
                    if !text.is_empty() && !news_titles.contains(&text) {
                        news_titles.push(text);
                    }
                }
                Ok(Some(PdfLink {
                    url: url.join(image)?,
                    section_title: if label.is_empty() { format!("第{:02}版", index + 1) } else { label },
                    news_titles,
                }))
            }
        }))
        .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const HKRB_BASE: &str = "https://szb.hkwb.net";

async fn hkrb_get(client: &Client, url: &Url) -> Result<Option<String>> {
    // 该站点连接偶发中断，失败时退避重试。
    for attempt in 0..5 {
        match fetch_browser_html(client, url).await {
            Ok(value) => return Ok(value),
            Err(error) if attempt < 4 => {
                eprintln!("{url}: {error:#}，重试");
                tokio::time::sleep(Duration::from_secs(attempt as u64 + 1)).await;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

async fn hkrb_issue(client: &Client, date: NaiveDate) -> Result<Option<String>> {
    // 海口日报：入口跳转页给出当期地址，沿“上一期”回溯到指定日期。
    let entry = Url::parse(&format!("{HKRB_BASE}/site/epSite.do?method=epaper"))?;
    let entry_client = Client::builder()
        .user_agent(BROWSER_USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .with_context(|| "building the 海口日报 client")?;
    let mut location = String::new();
    for attempt in 0..5 {
        match entry_client
            .get(entry.clone())
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .header(reqwest::header::ACCEPT, "*/*")
            .send()
            .await
        {
            Ok(response) => {
                location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                break;
            }
            Err(error) if attempt < 4 => {
                eprintln!("{entry}: {error}，重试");
                tokio::time::sleep(Duration::from_secs(attempt as u64 + 1)).await;
            }
            Err(error) => {
                return Err(error).with_context(|| "requesting the 海口日报 entry");
            }
        }
    }
    if let Some(rest) = location.strip_prefix("http://") {
        location = format!("https://{rest}");
    }
    for _ in 0..45 {
        if location.is_empty() {
            return Ok(None);
        }
        let url = Url::parse(&location).with_context(|| format!("invalid issue URL: {location}"))?;
        let Some(html) = hkrb_get(client, &url).await? else {
            return Ok(None);
        };
        let issue_date = location
            .split("idate=1_")
            .nth(1)
            .and_then(|rest| rest.get(..10))
            .and_then(|text| NaiveDate::parse_from_str(text, "%Y-%m-%d").ok());
        if let Some(issue_date) = issue_date {
            if issue_date == date {
                return Ok(Some(html));
            }
            if issue_date < date {
                return Ok(None);
            }
        }
        let Some(position) = html.find(">上一期<") else {
            return Ok(None);
        };
        let before = &html[..position];
        let Some(href_start) = before.rfind("href=\"") else {
            return Ok(None);
        };
        let rest = &before[href_start + "href=\"".len()..];
        let Some(end) = rest.find('"') else {
            return Ok(None);
        };
        location = rest[..end].replace("http://", "https://");
        if !location.starts_with("http") {
            location = format!("{HKRB_BASE}{location}");
        }
    }
    Ok(None)
}

async fn hkrb_articles(client: &Client, url: &Url) -> Vec<String> {
    let Ok(Some(html)) = hkrb_get(client, url).await else {
        return Vec::new();
    };
    let Some(start) = html.find(">本版标题<") else {
        return Vec::new();
    };
    let rest = &html[start..];
    let (Some(ul_start), Some(ul_end)) = (rest.find("<ul>"), rest.find("</ul>")) else {
        return Vec::new();
    };
    let document = Html::parse_fragment(&rest[ul_start..ul_end]);
    let Ok(selector) = Selector::parse("a") else {
        return Vec::new();
    };
    let mut titles = Vec::new();
    for anchor in document.select(&selector) {
        let title = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !title.is_empty() && !titles.contains(&title) {
            titles.push(title);
        }
    }
    titles
}

async fn hkrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = hkrb_issue(client, date).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let item_selector = Selector::parse("div.list li").map_err(|error| anyhow!("{error:?}"))?;
    let read_selector =
        Selector::parse("a[href*=\"read.do\"]").map_err(|error| anyhow!("{error:?}"))?;
    let pdf_selector = Selector::parse("a[href$=\".pdf\"]").map_err(|error| anyhow!("{error:?}"))?;
    let label_selector = Selector::parse(".listTitleL").map_err(|error| anyhow!("{error:?}"))?;

    let mut entries = Vec::new();
    for item in document.select(&item_selector) {
        let read = item.select(&read_selector).next().and_then(|a| a.value().attr("href"));
        let pdf = item.select(&pdf_selector).next().and_then(|a| a.value().attr("href"));
        let label = item.select(&label_selector).next().map(|element| {
            element
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        });
        let (Some(read), Some(pdf)) = (read, pdf) else {
            continue;
        };
        let base = Url::parse(HKRB_BASE)?;
        entries.push((
            label.unwrap_or_default(),
            base.join(read)?,
            base.join(pdf)?,
        ));
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let articles = join_all(entries.iter().map(|(_, read, _)| hkrb_articles(client, read))).await;
    let mut links = Vec::new();
    for ((label, _, pdf), news_titles) in entries.into_iter().zip(articles) {
        links.push(PdfLink {
            url: pdf,
            section_title: label,
            news_titles,
        });
    }
    Ok(Some(links))
}

async fn download_and_merge_hkrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "海口日报", |day| hkrb_pages(client, day)).await
}



async fn download_and_merge_world_journal(
    client: &Client,
    date: NaiveDate,
    edition_code: &str,
    edition_name: &str,
    output_prefix: &str,
) -> Result<()> {
    let label = format!("{output_prefix}（{edition_name}）");
    println!("Fetching {label} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(&label, date, |day| {
        world_journal_pages(client, day, edition_code)
    })
    .await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{output_prefix}-{edition_code}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(
        client,
        links,
        &output_dir,
        output_name,
        &format!("wj_{}", edition_code.to_ascii_lowercase()),
        Some("https://ep.worldjournal.com/"),
    )
    .await
}

async fn download_and_merge_weiboo(
    client: &Client,
    date: NaiveDate,
    paper_code: &str,
    paper_name: &str,
) -> Result<()> {
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(paper_name, date, |day| weiboo_pages(client, day, paper_code)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{paper_name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(
        client,
        links,
        &output_dir,
        output_name,
        &paper_code.to_ascii_lowercase(),
        None,
    )
    .await
}

async fn download_and_merge_amuc(
    client: &Client,
    date: NaiveDate,
    paper_code: &str,
    paper_name: &str,
    layout_template: &str,
) -> Result<()> {
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(paper_name, date, |day| {
        amuc_pages(client, day, layout_template)
    })
    .await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{paper_name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, paper_code, None).await
}

async fn download_and_merge_jingji(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "经济日报", |day| jingji_pages(client, day)).await
}

fn parse_edition_text(text: &str) -> Option<(String, String)> {
    let mut search = 0;
    while let Some(offset) = text[search..].find('版') {
        let position = search + offset;
        let before = &text[..position];
        let start = before
            .char_indices()
            .rev()
            .find(|(_, c)| !c.is_ascii_alphanumeric())
            .map(|(index, c)| index + c.len_utf8())
            .unwrap_or(0);
        let raw_version = &before[start..];
        let valid = !raw_version.is_empty()
            && raw_version.chars().all(|c| c.is_ascii_alphanumeric())
            && raw_version.chars().any(|c| c.is_ascii_digit());
        if valid {
            let mut version = raw_version.to_owned();
            if version.chars().all(|c| c.is_ascii_digit()) {
                version = format!("{:02}", version.parse::<u32>().unwrap_or(0));
            }
            let label = text[position + '版'.len_utf8()..]
                .trim_start_matches(|c: char| {
                    c.is_whitespace() || c == '：' || c == ':' || c == '_' || c == '-'
                })
                .split(['_', '<'])
                .next()
                .unwrap_or("")
                .trim();
            let title = if label.is_empty() {
                format!("第{version}版")
            } else {
                format!("{version} {label}")
            };
            return Some((title, version));
        }
        search = position + '版'.len_utf8();
    }
    None
}

fn current_edition(document: &Html) -> Option<(String, String)> {
    for pattern in ["#layout", "title"] {
        let Ok(selector) = Selector::parse(pattern) else {
            continue;
        };
        if let Some(element) = document.select(&selector).next() {
            let text = element.text().collect::<String>();
            if let Some(edition) = parse_edition_text(&text) {
                return Some(edition);
            }
        }
    }
    None
}

async fn listed_edition_pages(client: &Client, url: &str) -> Result<Option<Vec<PdfLink>>> {
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let html = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let document = Html::parse_document(&html);
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let base = Url::parse(url)?;
    let mut current = current_edition(&document);
    let mut entries: Vec<(String, Option<String>, Url)> = Vec::new();
    let mut nodes: BTreeMap<String, Url> = BTreeMap::new();
    let mut edition_order: Vec<String> = Vec::new();
    let mut titles_by_version: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_title: Option<String> = None;
    let mut pending_version: Option<String> = None;
    let mut seen = HashSet::new();
    let mut paired: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if let Some(rest) = text.strip_prefix('第').or(Some(text.as_str())) {
            if let Some((version, name)) = rest.split_once('版') {
                let is_version = !version.is_empty()
                    && version.chars().all(|c| c.is_ascii_alphanumeric())
                    && version.chars().any(|c| c.is_ascii_digit());
                if is_version {
                    let name = name.trim_start_matches([':', '：']).trim();
                    let version = if version.chars().all(|c| c.is_ascii_digit()) {
                        format!("{:02}", version.parse::<u32>().unwrap_or(0))
                    } else {
                        version.to_owned()
                    };
                    pending_title = Some(if name.is_empty() {
                        format!("第{version}版")
                    } else {
                        format!("{version} {name}")
                    });
                    let path = href.split('?').next().unwrap_or(href).to_ascii_lowercase();
                    if path.ends_with(".html") || path.ends_with(".htm") {
                        if let Ok(node) = base.join(href) {
                            nodes.entry(version.clone()).or_insert(node);
                        }
                    }
                    titles_by_version.insert(version.clone(), pending_title.clone().unwrap_or_default());
                    if !edition_order.contains(&version) {
                        edition_order.push(version.clone());
                    }
                    pending_version = Some(version);
                    continue;
                }
            }
        }
        if href.split('?').next().unwrap_or(href).to_ascii_lowercase().ends_with(".pdf") {
            let mut title = pending_title
                .take()
                .unwrap_or_else(|| format!("第{:02}版", entries.len() + 1));
            let mut version = pending_version.take();
            let absolute = base.join(href)?;
            if version.is_some() {
                paired
                    .entry(absolute.to_string())
                    .or_insert_with(|| (title.clone(), version.clone()));
            } else if !seen.contains(&absolute.to_string()) {
                // 页首的当前版 PDF 链接没有标题，用本页 #layout/标题里的版号补上。
                if let Some((current_title, current_version)) = current.take() {
                    title = current_title;
                    if !edition_order.contains(&current_version) {
                        edition_order.insert(0, current_version.clone());
                    }
                    version = Some(current_version);
                }
            }
            if seen.insert(absolute.to_string()) {
                entries.push((title, version, absolute));
            }
        }
    }
    // 页首的当前版 PDF 链接出现在版面标题列表之前，若该 PDF 稍后又带标题出现，
    // 再用列表里的标题覆盖。
    for entry in &mut entries {
        if entry.1.is_none() {
            if let Some((title, version)) = paired.get(entry.2.as_str()) {
                entry.0 = title.clone();
                entry.1 = version.clone();
            }
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let mut fetched: BTreeMap<String, String> = BTreeMap::new();
    fetched.insert(url.to_owned(), html);
    let mut covered: HashSet<String> = entries.iter().filter_map(|(_, version, _)| version.clone()).collect();
    // 部分报纸（如晶报）首页只列出第 1 版 PDF，其余版面要逐版抓取。
    for version in &edition_order {
        if covered.contains(version) {
            continue;
        }
        let Some(node) = nodes.get(version) else {
            continue;
        };
        let key = node.to_string();
        if !fetched.contains_key(&key) {
            let node_html = fetch_html(client, &key).await?.unwrap_or_default();
            fetched.insert(key.clone(), node_html);
        }
        let node_html = fetched.get(&key).cloned().unwrap_or_default();
        let mut pdfs: Vec<&str> = Vec::new();
        for chunk in node_html.split("href=\"").skip(1) {
            let raw = chunk.split('"').next().unwrap_or("");
            if raw.split('?').next().unwrap_or(raw).to_ascii_lowercase().ends_with(".pdf") {
                pdfs.push(raw);
            }
        }
        if pdfs.is_empty() {
            continue;
        }
        let index = edition_order.iter().position(|item| item == version).unwrap_or(0);
        let raw = pdfs.get(index).copied().unwrap_or(pdfs[0]);
        let Ok(absolute) = node.join(raw) else {
            continue;
        };
        if seen.insert(absolute.to_string()) {
            let title = titles_by_version
                .get(version)
                .cloned()
                .unwrap_or_else(|| format!("第{version}版"));
            entries.push((title, Some(version.clone()), absolute));
            covered.insert(version.clone());
        }
    }
    let order: BTreeMap<String, usize> = edition_order
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, version)| (version, index))
        .collect();
    entries.sort_by_key(|(_, version, _)| {
        version
            .as_ref()
            .and_then(|version| order.get(version).copied())
            .unwrap_or(usize::MAX)
    });
    let mut links = Vec::new();
    for (title, version, pdf) in entries {
        let mut news = Vec::new();
        if let Some(version) = version {
            if let Some(node) = nodes.get(&version) {
                let key = node.to_string();
                if !fetched.contains_key(&key) {
                    let html = fetch_html(client, &key).await?.unwrap_or_default();
                    fetched.insert(key.clone(), html);
                }
                if let Some(node_html) = fetched.get(&key) {
                    news = news_titles(node_html)?;
                }
            }
        }
        links.push(PdfLink {
            url: pdf,
            section_title: title,
            news_titles: news,
        });
    }
    Ok(Some(links))
}

async fn download_and_merge_listed<F>(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    url_for_day: F,
) -> Result<()>
where
    F: Fn(NaiveDate) -> String,
{
    download_and_merge_pdf(client, date, paper_name, |day| {
        let url = url_for_day(day);
        async move { listed_edition_pages(client, &url).await }
    })
    .await
}

fn expand_date_template(template: &str, day: NaiveDate) -> String {
    template
        .replace("{stamp}", &day.format("%Y%m/%d").to_string())
        .replace("{ymd}", &day.format("%Y%m%d").to_string())
        .replace("{ym}", &day.format("%Y-%m").to_string())
        .replace("{day}", &format!("{:02}", day.day()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditionResource {
    Pdf,
    Image,
}

struct NodePaper {
    code: &'static str,
    name: &'static str,
    prefix: &'static str,
    template: &'static str,
    resource: EditionResource,
    marker: Option<&'static str>,
    strip_suffixes: &'static [&'static str],
    skip_suffixes: &'static [&'static str],
    sort_nodes: bool,
    single_page: bool,
}

const NODE_PAPERS: &[NodePaper] = &[
    NodePaper {
        code: "ylrb_gx", name: "玉林日报", prefix: "ylrb_gx",
        template: "http://www.gxylnews.com.cn:8003/PC/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dxalrb", name: "大兴安岭日报", prefix: "dxalrb",
        template: "http://paper.dxalrb.org.cn/dxalrb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tlrb_nm", name: "通辽日报", prefix: "tlrb_nm",
        template: "https://epaper.tongliaowang.com/paper/pc/layout/{stamp}/node_1B.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ytrb_yt", name: "烟台日报", prefix: "ytrb_yt",
        template: "https://www.shm.com.cn/szb/ytrb/paper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hxjb", name: "华夏酒报", prefix: "hxjb",
        template: "https://www.shm.com.cn/szb/hxjb/paper/pc/layout/{stamp}/node_JB01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zzrb_hun", name: "株洲日报", prefix: "zzrb_hun",
        template: "https://zzrb.zznews.gov.cn/{stamp}/node01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hdrb_qh", name: "海东日报", prefix: "hdrb_qh",
        template: "http://epaper.haidongrbs.cn/html/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hbrb_huaibei", name: "淮北日报", prefix: "hbrb_huaibei",
        template: "http://epaper.hbnews.net/epaper/hbrb/PC/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tzrb_zj", name: "台州日报", prefix: "tzrb_zj",
        template: "http://paper.taizhou.com.cn/taizhou/tzrb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tzwb_tz", name: "台州晚报", prefix: "tzwb_tz",
        template: "http://paper.taizhou.com.cn/taizhou/tzwb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lyrb", name: "临沂日报", prefix: "lyrb",
        template: "http://lyrb.langya.cn/paper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zjjrb", name: "张家界日报", prefix: "zjjrb",
        template: "http://paper.zjjnews.cn:8081/zjjrbpc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ztrb", name: "昭通日报", prefix: "ztrb",
        template: "https://dubao.ztnews.net/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ycrb_yun", name: "运城日报", prefix: "ycrb_yun",
        template: "https://epaper.yunchengdaily.cn/rbpaper/pc/column/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/rbpaper/pc/pic/"),
        strip_suffixes: &[], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ycwb_yun", name: "运城晚报", prefix: "ycwb_yun",
        template: "https://epaper.yunchengdaily.cn/wbpaper/pc/column/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/wbpaper/pc/pic/"),
        strip_suffixes: &[], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hbrb", name: "河北日报", prefix: "hbrb",
        template: "https://hbrb.hebnews.cn/pc/paper/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jlrb", name: "吉林日报", prefix: "jlrb",
        template: "http://jlrbszb.dajilin.com/pc/paper/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nxrb", name: "宁夏日报", prefix: "nxrb",
        template: "https://szb.nxrb.cn/nxrb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "qhrb", name: "青海日报", prefix: "qhrb",
        template: "https://epaper.tibet3.com/qhrb/html/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gsrb", name: "甘肃日报", prefix: "gsrb",
        template: "https://szb.gansudaily.com.cn/gsrb/pc/layout/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nfrb", name: "南方日报", prefix: "nfrb",
        template: "http://epaper.southcn.com/nfdaily/html/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/res/"),
        strip_suffixes: &[".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zjgrrb", name: "浙江工人日报", prefix: "zjgrrb",
        template: "https://www.zjgrrb.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nfgb", name: "南方工报", prefix: "nfgb",
        template: "https://epaper.nfgb.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zgshkx", name: "中国社会科学报", prefix: "zgshkx",
        template: "https://epaper.csstoday.cn/sscp/epaper/pc/column/{stamp}/colA01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "btrb", name: "兵团日报", prefix: "btrb",
        template: "http://epaper.bingtuannet.com/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gzdaily", name: "广州日报", prefix: "gzrb",
        template: "http://gzdaily.dayoo.com/pc/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Image, marker: Some("/resfile/"),
        strip_suffixes: &["_s"], skip_suffixes: &[], sort_nodes: false, single_page: false,
    },
    NodePaper {
        code: "ycwb", name: "羊城晚报", prefix: "ycwb",
        template: "https://ep.ycwb.com/epaper/ycwb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: Some("/resfile/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xhdsb", name: "西海都市报", prefix: "xhdsb",
        template: "https://epaper.tibet3.com/xhdsb/html/{stamp}/node_A1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xxxb", name: "新消息报", prefix: "xxxb",
        template: "https://szb.nxrb.cn/xxxb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nxfzb", name: "宁夏法治报", prefix: "nxfzb",
        template: "https://szb.nxrb.cn/nxfzb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "fzb_ah", name: "安徽法治报", prefix: "fzb_ah",
        template: "https://szb.ahnews.com.cn/fzb/pc/layout/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jhsb", name: "江淮时报", prefix: "jhsb",
        template: "https://szb.ahnews.com.cn/jhsb/pc/layout/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ahsb", name: "安徽商报", prefix: "ahsb",
        template: "https://ahsbszb.ahnews.com.cn/pc/layout/{stamp}/node_1.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".2", ".1"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xzsb", name: "西藏商报", prefix: "xzsb",
        template: "https://e.xzxw.com/xzsb/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xzfzb", name: "西藏法制报", prefix: "xzfzb",
        template: "https://e.xzxw.com/fzb/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "njrb", name: "南京日报", prefix: "njrb",
        template: "http://njrb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lswb", name: "辽沈晚报", prefix: "lswb",
        template: "https://epaper.lnd.com.cn/lswbepaper/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cwb", name: "大连晚报", prefix: "cwb",
        template: "https://epaper.lnd.com.cn/cwbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lnfzb", name: "辽宁法治报", prefix: "lnfzb",
        template: "https://epaper.lnd.com.cn/lnfzbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "szwb", name: "深圳晚报", prefix: "szwb",
        template: "http://wb.sznews.com/PC/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "szsb", name: "深圳商报", prefix: "szsb",
        template: "http://szsb.sznews.com/PC/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "sztqb", name: "深圳特区报", prefix: "sztqb",
        template: "http://sztqb.sznews.com/PC/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "sjzrb", name: "石家庄日报", prefix: "sjzrb",
        template: "http://sjzrb.sjzdaily.com.cn/sjzrbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nnwb", name: "南宁晚报", prefix: "nnwb",
        template: "http://nnwb.nnnews.net/pc/column/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "sanqin", name: "三秦都市报", prefix: "sanqin",
        template: "https://epaper.sanqin.com/html/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/pc/pic/"),
        strip_suffixes: &[], skip_suffixes: &["_l.jpg", "_m.jpg", "_s.jpg"], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "xzrbzw", name: "西藏日报藏文版", prefix: "xzrbzw",
        template: "https://e.xzxw.com/xzrbzw/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "rmrbzw", name: "人民日报藏文版", prefix: "rmrbzw",
        template: "https://e.xzxw.com/rmrbzw/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "qhzwb", name: "青海藏文报", prefix: "qhzwb",
        template: "https://epaper.tibet3.com/qhzwb/html/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hxdb", name: "海峡导报", prefix: "hxdb",
        template: "http://epaper.taihainet.com/pc/col/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lsrb", name: "拉萨日报", prefix: "lsrb",
        template: "https://www.lasaribao.com/lsrb/pc/layout/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "akrb", name: "安康日报", prefix: "akrb",
        template: "https://sjk.akxw.cn/pad/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pad/pic/"),
        strip_suffixes: &[], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "gyrb", name: "固原日报", prefix: "gyrb",
        template: "https://szb.gyxww.net/html/{stamp}/node_1.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gsjjrb", name: "甘肃经济日报", prefix: "gsjjrb",
        template: "https://szb.gansudaily.com.cn/gsjjrb/pc/layout/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cena", name: "中国电子报", prefix: "cena",
        template: "http://epaper.cena.com.cn/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xxrb", name: "新乡日报", prefix: "xxrb",
        template: "http://rb.xxrb.com.cn/epaper/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hngrrb", name: "河南工人日报", prefix: "hngrrb",
        template: "http://www.hngrrb.cn/paper/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "mm111", name: "茂名日报", prefix: "mm111",
        template: "https://www.mm111.net/mpaper/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yyrb", name: "岳阳日报", prefix: "yyrb",
        template: "https://papers.803.com.cn/yyrb/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zgcbb", name: "中国船舶报", prefix: "zgcbb",
        template: "https://zgcbb.cnepaper.com/zgcbb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zgggb", name: "中国改革报", prefix: "zgggb",
        template: "http://www.cfgw.net.cn/epaper/{stamp}/node_01.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "qnzj", name: "中国青年作家报", prefix: "qnzj",
        template: "https://qnzj.cyol.com/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lhsb", name: "联合时报", prefix: "lhsb",
        template: "https://www.xepaper.com/lhsb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gaoyou", name: "高邮日报", prefix: "gaoyou",
        template: "https://epaper.gytoday.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yfdzb", name: "盐阜大众报", prefix: "yfdzb",
        template: "https://paper.ycnews.cn/rb/pc/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ycrb", name: "盐城晚报", prefix: "ycrb",
        template: "https://paper.ycnews.cn/wb/pc/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "czwb", name: "常州晚报", prefix: "czwb",
        template: "https://epaper.cz001.com.cn/czwbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yzrb", name: "扬州日报", prefix: "yzrb",
        template: "http://www.yzrb.com/yzrb2/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zlnsb", name: "中老年时报", prefix: "zlnsb",
        template: "http://jinwanbaoepaper.enorth.com.cn/zlnsb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "shfzb", name: "上海法治报", prefix: "shfzb",
        template: "http://www.shfzb.com.cn/shfzb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xsdb", name: "学生导报", prefix: "xsdb",
        template: "http://www.why.com.cn/epublish/xsdb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "wxrb", name: "无锡日报", prefix: "wxrb",
        template: "http://szb.wxbyjt.cn/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jnwb_wx", name: "江南晚报", prefix: "jnwb_wx",
        template: "http://szb.wxbyjt.cn/jnwb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ldbs", name: "劳动报", prefix: "ldbs",
        template: "https://www.xepaper.com/ldbs/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gjsb", name: "国际商报", prefix: "gjsb",
        template: "https://epa.comnews.cn/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ctax", name: "中国税务报", prefix: "ctax",
        template: "https://www.ctaxnews.net.cn/paper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zggyb", name: "中国工业报", prefix: "zggyb",
        template: "https://dzb.cinn.cn/zggyb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jjrb_jj", name: "靖江日报", prefix: "jjrb_jj",
        template: "https://www.xepaper.com/jjrb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gxqb", name: "常州高新区报", prefix: "gxqb",
        template: "https://epaper.cz001.com.cn/gxqbpaper/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "njcb", name: "南京晨报", prefix: "njcb",
        template: "http://njcb.xhby.net/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xdkb", name: "现代快报", prefix: "xdkb",
        template: "https://szb.xdplus.cn/xdkb/pc/column/{stamp}/node_A1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "czrb_cz", name: "常州日报", prefix: "czrb_cz",
        template: "https://epaper.cz001.com.cn/czrbpaper/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tzrb_tz", name: "泰州日报", prefix: "tzrb_tz",
        template: "https://sz.tznews.cn/tzrb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tzwb", name: "泰州晚报", prefix: "tzwb",
        template: "https://sz.tznews.cn/tzwb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "rarb", name: "瑞安日报", prefix: "rarb",
        template: "http://www.rarb.cn/html/{ym}/{day}/node_2.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gongyishibao", name: "公益时报", prefix: "gongyishibao",
        template: "http://www.gongyishibao.com/newdzb/html/{ym}/{day}/node_1.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "222_2", name: "南宁日报", prefix: "222_2",
        template: "http://222.84.252.8/html/{ym}/{day}/node_102.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "szb_6", name: "邵阳日报", prefix: "szb_6",
        template: "https://szb.shaoyangnews.net/szb/syrb/html/{ym}/{day}/node_3.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "wyb", name: "文艺报", prefix: "wyb",
        template: "https://wyb.chinawriter.com.cn/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cfsn", name: "中国食品安全报", prefix: "cfsn",
        template: "http://paper.cfsn.cn/content/{ym}/{day}/node_2.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xyshjj", name: "中国县域经济报", prefix: "xyshjj",
        template: "https://www.xyshjj.cn/szb/pc/column/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: Some("/attachment/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "zhgnj", name: "农村金融时报", prefix: "zhgnj",
        template: "https://www.zhgnj.com/szb/pc/column/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: Some("/attachment/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "zgnyb", name: "中国能源报", prefix: "zgnyb",
        template: "http://paper.people.com.cn/zgnyb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "stcn", name: "证券时报", prefix: "stcn",
        template: "https://epaper.stcn.com/col/{stamp}/node_A001.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cjxxb", name: "岳阳晚报", prefix: "cjxxb",
        template: "https://papers.803.com.cn/cjxxb/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xcgbb", name: "乡村干部报", prefix: "xcgbb",
        template: "http://epaper.dxscg.com.cn/pc/layout/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jnwb", name: "济宁晚报", prefix: "jnwb",
        template: "http://epaper.jn001.com/paperwb/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zswb", name: "舟山晚报", prefix: "zswb",
        template: "https://epaper.zhoushan.cn/zswb/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jhrb", name: "金华日报", prefix: "jhrb",
        template: "https://epaper.jhnews.com.cn/jhrb/jhrbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pc/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jrwb", name: "金华晚报", prefix: "jrwb",
        template: "https://epaper.jhnews.com.cn/jrwb/jhwbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pc/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lzrb", name: "兰州日报", prefix: "lzrb",
        template: "http://lzby.lzep.cn:8088/lzrb/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/lzrb/"),
        strip_suffixes: &[".2", ".1"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ncb", name: "安徽农村版", prefix: "ncb",
        template: "https://szb.ahnews.com.cn/ncb/pc/layout/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zgcsb", name: "中国城市报", prefix: "zgcsb",
        template: "http://paper.people.com.cn/zgcsb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "fcyym", name: "讽刺与幽默", prefix: "fcyym",
        template: "http://paper.people.com.cn/fcyym/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lnb", name: "辽宁农民报", prefix: "lnb",
        template: "https://epaper.lnd.com.cn/lnbepaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zglyb", name: "中国旅游报", prefix: "zglyb",
        template: "https://www.ctnews.com.cn/paper/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "fjrb", name: "福建日报", prefix: "fjrb",
        template: "https://fjrb.fjdaily.com/pc/col/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xyrb", name: "襄阳日报", prefix: "xyrb",
        template: "https://xyrb.hj.cn/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xywb_xy", name: "襄阳晚报", prefix: "xywb_xy",
        template: "https://xywb.hj.cn/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cdm", name: "China Daily", prefix: "cdm",
        template: "https://mobile.chinadaily.com.cn/html5/{ym}/{day}/node_1.htm",
        resource: EditionResource::Image, marker: Some("/resfile/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nbrb", name: "宁波日报", prefix: "nbrb",
        template: "http://epaper.cnnb.com.cn/nbrb/pc/layout/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nbwb", name: "宁波晚报", prefix: "nbwb",
        template: "http://epaper.cnnb.com.cn/nbwb/pc/layout/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xdjb", name: "现代金报", prefix: "xdjb",
        template: "http://epaper.cnnb.com.cn/xdjb/pc/layout/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lcrb", name: "聊城日报", prefix: "lcrb",
        template: "https://lcrb.lcxw.cn/paper/pc/layout/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lcwb", name: "聊城晚报", prefix: "lcwb",
        template: "https://lcrb.lcxw.cn/lcwb/pc/layout/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dnzb", name: "东南早报", prefix: "dnzb",
        template: "http://szb.qzwb.com/dnzb/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "qzwb_qz", name: "泉州晚报", prefix: "qzwb_qz",
        template: "http://szb.qzwb.com/qzwb/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "qzsb", name: "泉州商报", prefix: "qzsb",
        template: "http://szb.qzwb.com/qzsb/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yicai", name: "第一财经日报", prefix: "yicai",
        template: "https://www.yicai.com/epaper/pc/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/images/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "sxrb_3", name: "三峡日报", prefix: "sxrb_3",
        template: "https://epaper1.cn3x.com.cn/sxrb/column/{stamp}/index.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "sxsb", name: "三峡商报", prefix: "sxsb",
        template: "https://epaper1.cn3x.com.cn/sxsb/column/{stamp}/index.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &["_m.jpg", "_s.jpg"], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "esrb", name: "恩施日报", prefix: "esrb",
        template: "https://szb.enshi.cn/esrb/column/{stamp}/index.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "eswb", name: "恩施晚报", prefix: "eswb",
        template: "https://szb.enshi.cn/eswb/column/{stamp}/index.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hxdsb_fj", name: "海峡都市报", prefix: "hxdsb_fj",
        template: "https://hxdsb.fjdaily.com/pc/col/{stamp}/index.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "fjwsb", name: "福建卫生报", prefix: "fjwsb",
        template: "https://fjwsb.fjdaily.com/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jjjjb", name: "晋江经济报", prefix: "jjjjb",
        template: "https://jjjjb.fjdaily.com/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hssb", name: "海丝商报", prefix: "hssb",
        template: "https://hssb.fjdaily.com/pc/col/{stamp}/index.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "mbrb", name: "闽北日报", prefix: "mbrb",
        template: "https://mbrb.greatwuyi.com/column/{stamp}/col1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lzrb_gx", name: "柳州日报", prefix: "lzrb_gx",
        template: "https://nginx-lzrm.lzdaily.com.cn/lzrm/epaper/lzrb/pc/column/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lzwb_gx", name: "柳州晚报", prefix: "lzwb_gx",
        template: "https://nginx-lzrm.lzdaily.com.cn/lzrm/epaper/lzwb/pc/column/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gzzrb", name: "甘孜日报", prefix: "gzzrb",
        template: "http://paper.kbcmw.com/pc/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "trrb", name: "铜仁日报", prefix: "trrb",
        template: "http://szb.tongren.gov.cn/trrb/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zyrb_gs", name: "张掖日报", prefix: "zyrb_gs",
        template: "http://www.gs-zy.com/{stamp}/node_ZYRB01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nhwb", name: "南湖晚报", prefix: "nhwb",
        template: "http://nhwb.cnjxol.com/nhwbPaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hfrb", name: "合肥日报", prefix: "hfrb",
        template: "http://newspaper.hf365.com/hfrb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hfwb", name: "合肥晚报", prefix: "hfwb",
        template: "http://newspaper.hf365.com/hfwb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jhcb", name: "江淮晨报", prefix: "jhcb",
        template: "http://newspaper.hf365.com/jhcb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "chck", name: "巢湖晨刊", prefix: "chck",
        template: "http://newspaper.hf365.com/chck/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "nqnews", name: "滁州日报南谯新闻", prefix: "nqnews",
        template: "http://szbk.chuzhou.cn/czrb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "czdaily", name: "潮州日报", prefix: "czdaily",
        template: "https://www.chaozhoudaily.com/upload/column/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dlrb", name: "大理日报", prefix: "dlrb",
        template: "https://dalidaily.dlzrm.cn/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ayrbs", name: "安阳日报", prefix: "ayrbs",
        template: "https://www.ayrbs.com/szb/pad/column/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "sqrb_hn", name: "商丘日报", prefix: "sqrb_hn",
        template: "https://epaper.sqrb.com.cn/sqrb/pad/col/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lbnews", name: "来宾日报", prefix: "lbnews",
        template: "https://epaper.lbnews.com.cn/pad/col/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "czrb_hb", name: "沧州日报", prefix: "czrb_hb",
        template: "http://czrb.bohaitoday.com/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hebirb", name: "鹤壁日报", prefix: "hebirb",
        template: "https://hbrb.hebiw.com/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zbrb", name: "淄博日报", prefix: "zbrb",
        template: "http://paper.zbnews.net/zbrb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zbwb", name: "淄博晚报", prefix: "zbwb",
        template: "http://paper.zbnews.net/zbwb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ykrb", name: "营口日报", prefix: "ykrb",
        template: "http://www.ykd.com.cn/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cswb", name: "城市晚报", prefix: "cswb",
        template: "http://www.cswbszb.com/cswb/pad/paper/layout/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/p/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ytwb", name: "烟台晚报", prefix: "ytwb",
        template: "https://www.shm.com.cn/szb/ytwb/paper/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zzxb", name: "浙中新报", prefix: "zzxb",
        template: "https://epaper.jhnews.com.cn/zzxb/zzxbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pc/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "kmrb", name: "昆明日报", prefix: "kmrb",
        template: "https://kmrb-paper.kmdaily.kmrmt.cn/epaper_pc/paper-{ymd}.html",
        resource: EditionResource::Image, marker: Some("e-newspaper-vcdn.ynkmit.cn/e_paper/kmrb/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "dssb", name: "都市时报", prefix: "dssb",
        template: "https://dssb-paper.kmdaily.kmrmt.cn/epaper_pc/paper-{ymd}.html",
        resource: EditionResource::Image, marker: Some("e-newspaper-vcdn.ynkmit.cn/e_paper/dssb/"),
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "qhfzb", name: "青海法治报", prefix: "qhfzb",
        template: "https://epaper.tibet3.com/qhfzb/html/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dlrb_dl", name: "大连日报", prefix: "dlrb_dl",
        template: "https://szb.dltv.cn/epaper/dlrb/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cqsb", name: "重庆商报", prefix: "cqsb",
        template: "https://e.chinacqsb.com/html/{stamp}/node_001.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ceic", name: "国家能源集团报", prefix: "ceic",
        template: "https://epaper.ceic.com/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "rmtd", name: "人民铁道报", prefix: "rmtd",
        template: "https://www.peoplerail.com/newszb/html/{ym}/{day}/node_1.htm",
        resource: EditionResource::Image, marker: Some("/resfile/"),
        strip_suffixes: &["_s"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "rkb", name: "中国人口报", prefix: "rkb",
        template: "https://rkb.jkb.com.cn/pc/layout/{stamp}/node_01版.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "bhrb", name: "北海日报", prefix: "bhrb",
        template: "https://epaper.gxbhxww.cn/bhrb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "qlwb", name: "齐鲁晚报", prefix: "qlwb",
        template: "https://epaper.qlwb.com.cn/qlwb/content/{ymd}/PageArticleIndexLB.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "shb", name: "生活报", prefix: "shb",
        template: "http://epaper.hljnews.cn/shb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lnrb_hlj", name: "老年日报", prefix: "lnrb_hlj",
        template: "http://epaper.hljnews.cn/lnrb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hebxbqb", name: "哈尔滨新区报", prefix: "hebxbqb",
        template: "http://epaper.hljnews.cn/hebxqb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zgmdb", name: "中国煤炭报", prefix: "zgmdb",
        template: "http://paper.ccoalnews.com/{stamp}/colm1.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tsgb", name: "图书馆报", prefix: "tsgb",
        template: "http://www.cnepaper.com/tsgb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lzxqb", name: "兰州新区报", prefix: "lzxqb",
        template: "https://szb.gansudaily.com.cn/lzxqb/pc/layout/{stamp}/col01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jjwb", name: "京九晚报", prefix: "jjwb",
        template: "https://epaper.sqrb.com.cn/jjwb/pc/col/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "fxb", name: "拂晓报", prefix: "fxb",
        template: "http://www.zgfxnews.com/mp/fxb/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yzdsb", name: "燕赵都市报", prefix: "yzdsb",
        template: "https://yzdsb.hbfzb.com/yzdsbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "szb_cq", name: "石柱报", prefix: "szb_cq",
        template: "http://www.cnepaper.com/szb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "kmb", name: "夔门报", prefix: "kmb",
        template: "http://www.cnepaper.com/kmb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lpb", name: "梁平日报", prefix: "lpb",
        template: "https://www.xepaper.com/lpb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "djb", name: "垫江日报", prefix: "djb",
        template: "http://paper.djxww.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "spbb", name: "沙坪坝报", prefix: "spbb",
        template: "https://cnepaper.com/spbb/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "byrb", name: "巴渝都市报", prefix: "byrb",
        template: "https://epaper.fulingwx.cn/PC/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ljxq", name: "两江时报", prefix: "ljxq",
        template: "http://epaper.cqljxqnews.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hcb", name: "合川报", prefix: "hcb",
        template: "https://szb.jrhcw.com/hcb/pc/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "kzrb", name: "开州日报", prefix: "kzrb",
        template: "https://enewspaper.kzrmt.cn/kzrb/{ymd}/html/index.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: true,
    },
    NodePaper {
        code: "yzwb_zy", name: "燕赵晚报", prefix: "yzwb_zy",
        template: "http://yzwb.sjzdaily.com.cn/yzwbpaper/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "czwb_hb", name: "沧州晚报", prefix: "czwb_hb",
        template: "http://czwb.bohaitoday.com/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yzlnb", name: "燕赵老年报", prefix: "yzlnb",
        template: "http://yzlnb.sjzdaily.com.cn/yzlnbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "bzrb_sly", name: "巴音郭楞日报", prefix: "bzrb_sly",
        template: "https://rb-sly.loulannews.com/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xzb_xt", name: "邢州报", prefix: "xzb_xt",
        template: "http://xtrbs.xtxcm.com/epaper/ncwb/pc/col/{stamp}/col_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dtwb", name: "大同晚报", prefix: "dtwb",
        template: "http://epaper.dtnews.cn/dtwb/html/{ym}/{day}/node_1.htm",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "btrb_bt", name: "包头日报", prefix: "btrb_bt",
        template: "https://btrb.baotounews.com.cn/paper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "btwb_bt", name: "包头晚报", prefix: "btwb_bt",
        template: "https://btwb.baotounews.com.cn/paper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xtrb", name: "邢台日报", prefix: "xtrb",
        template: "http://xtrbs.xtxcm.com/epaper/xtrb/pc/col/{stamp}/col_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "cdrb_hb", name: "承德日报", prefix: "cdrb_hb",
        template: "https://paper.hehechengde.cn/cdrb/pc/col/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dqrb", name: "大庆日报", prefix: "dqrb",
        template: "https://epaper.dqdaily.com/rb/pc/layout/{stamp}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "dqwb", name: "大庆晚报", prefix: "dqwb",
        template: "https://epaper.dqdaily.com/wb/pad/layout/{stamp}/node_1.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },

    NodePaper {
        code: "strb", name: "汕头日报", prefix: "strb",
        template: "https://strbmob.strtv.cn/col/{stamp}/col01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "tqqnb", name: "特区青年报", prefix: "tqqnb",
        template: "https://strbmob.strtv.cn/qnbmob/col/{stamp}/col01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yzwb_yz", name: "扬州晚报", prefix: "yzwb_yz",
        template: "http://www.yznews.com.cn/yzwb2/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Image, marker: Some("/pic/"),
        strip_suffixes: &[".1", ".2"], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "ymwb", name: "沂蒙晚报", prefix: "ymwb",
        template: "https://ymwb.langya.cn/paper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "xss", name: "新苏商", prefix: "xss",
        template: "http://xinsushang.xhby.net/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "yinchao", name: "银潮", prefix: "yinchao",
        template: "https://yc.xhby.net/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hrsk", name: "华人时刊", prefix: "hrsk",
        template: "http://hrsk.xhby.net/pc/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hdrb", name: "邯郸日报", prefix: "hdrb",
        template: "https://szb.handannews.com.cn/rbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "hdwb", name: "邯郸晚报", prefix: "hdwb",
        template: "https://szb.handannews.com.cn/wbpaper/pc/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zzwb_sd", name: "枣庄晚报", prefix: "zzwb_sd",
        template: "http://www.zzrbw.com/zzwbPaper/PC/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zkrb", name: "周口日报", prefix: "zkrb",
        template: "http://epaper.zhld.com/zkrb/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zkwb", name: "周口晚报", prefix: "zkwb",
        template: "http://epaper.zhld.com/zkwb/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "gmxw", name: "光明新闻", prefix: "gmxw",
        template: "https://gmxw.sznews.com/PC/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "lhxw", name: "龙华新闻", prefix: "lhxw",
        template: "https://lhxw.sznews.com/PC/layout/{stamp}/node_01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "szjy", name: "南方教育时报", prefix: "szjy",
        template: "https://szjy.sznews.com/PC/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "barb", name: "宝安日报", prefix: "barb",
        template: "https://barb.sznews.com/PC/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "mmwb", name: "茂名晚报", prefix: "mmwb",
        template: "https://www.mm111.net/mmwb/{ym}/{day}/node_1.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "zjrb_zj", name: "镇江日报", prefix: "zjrb_zj",
        template: "https://zjrb.jrzjapp.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "jjwb_zj", name: "京江晚报", prefix: "jjwb_zj",
        template: "https://jjwb.jrzjapp.cn/html/{ym}/{day}/node_1.htm?v=1",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "djwb", name: "大江晚报", prefix: "djwb",
        template: "https://epaper.wuhunews.cn/pc/djwb/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
    NodePaper {
        code: "whrb_wuhu", name: "芜湖日报", prefix: "whrb_wuhu",
        template: "https://epaper.wuhunews.cn/pc/whrb/layout/{stamp}/node_A01.html",
        resource: EditionResource::Pdf, marker: None,
        strip_suffixes: &[], skip_suffixes: &[], sort_nodes: true, single_page: false,
    },
];

const LISTED_PAPERS: &[(&str, &str, &str)] = &[
    ("gzjyb", "贵州教育报", "https://gzjyb.eyesnews.cn/pc/layout/{stamp}/node_01.html"),
    ("hzrb_gx", "贺州日报", "http://szb.gxhzxw.cn/paper/s1/t1/hzrb/{ymd}/01/t1_page.html"),
    ("lfrb", "临汾日报", "https://www.xepaper.com/lfrb/html/{ym}/{day}/node_1.htm"),
    ("xzwb", "忻州晚报", "https://szb.xzrbw.com/xzwb/{ym}/{day}/node_1.html"),
    ("lnlnb", "辽宁老年报", "https://epaper.lnd.com.cn/lnbepaper/pc/layout/{stamp}/node_01.html"),
    ("slrb", "商洛日报", "http://eslrb.slrbs.com/slrb/{ymd}/html/index.htm"),
    ("czrb_chi", "池州日报", "http://czrb.chiznews.com:8081/czrb/{ymd}/html/index.htm"),
    ("lbwb", "鲁北晚报", "https://lbwb.binzhouw.com/lbwb/{ymd}/html/index.htm"),
    ("dxrb", "定西日报", "http://dxs-szb.gansujsl.com:8887/paper/s1/t2/dxrb/{ymd}/01/t2_page.html"),
    ("zjrb_gd", "湛江日报", "https://paper.gdzjdaily.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tcrb_tc", "铜川日报", "https://szb.tcsrm.cn/tcrb/{ymd}/html/index.htm"),
    ("hzrb_hz", "汉中日报", "https://epaper.hanzhongnews.cn/hzrb/{ymd}/html/index.htm"),
    ("bhwb", "北海晚报", "https://epaper.gxbhxww.cn/bhrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("klmyrb", "克拉玛依日报", "https://szb.kelamayi.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("btl", "博尔塔拉报", "https://epaper.boznews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tjrb", "天津日报", "https://epaper.tianjinwe.com/tjrb/html/{ym}/{day}/node_1.htm"),
    ("jwb", "今晚报", "http://jinwanbaoepaper.enorth.com.cn/jwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("nmgrb", "内蒙古日报", "http://szb.northnews.cn/nmgrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("bfxb", "北方新报", "https://szb.northnews.cn/bfxb/html/{ym}/{day}/node_1.htm?v=1"),
    ("zqbao", "中国企业报", "http://epaper.zqbao.com.cn/content/{ym}/{day}/node_2.htm"),
    ("harb", "海南日报", "https://news.hndaily.cn/html/{ym}/{day}/node_1.htm"),
    ("hnrb", "河南日报", "https://newpaper.dahe.cn/hnrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("ahrb", "安徽日报", "https://szb.ahnews.com.cn/ahrb/layout/{stamp}/node_01.html"),
    ("gzrb", "贵州日报", "https://szb.eyesnews.cn/pc/layout/{stamp}/node_01.html"),
    ("lnrb", "辽宁日报", "https://epaper.lnd.com.cn/lnrbepaper/pc/layout/{stamp}/node_01.html"),
    ("xhrb", "新华日报", "https://xh.xhby.net/pc/layout/{stamp}/node_1.html"),
    ("jcrb", "检察日报", "https://newspaper.jcrb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yzwb", "扬子晚报", "https://epaper.yzwb.net/pc/layout/{stamp}/node_A01.html"),
    ("xptb", "新普陀报", "http://xptb.shpt.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hongkouweekly", "虹口报", "http://hongkouweekly.xinmin.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("fxdzb", "奉贤报", "http://fxdzb.fengxian.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("yongchuanwang", "渝西都市报", "https://epaper.yongchuanwang.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zzxw", "忠州日报", "http://epaper.zzxw.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("wlrb", "武隆日报", "http://wlrb.cqwulong.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("wsb_2", "万盛日报", "http://wsb.cqwsnews.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("xdjtb", "现代家庭报", "http://xdjtb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hyqss", "衡阳日报", "http://epaper.hyqss.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("szb_7", "平凉日报", "http://szb.plxww.com/paper/s1/t1/plrb/{ymd}/01/t1_page.html"),
    ("chinateacher", "中国教师报", "http://chinateacher.jyb.cn/zgjsb/html/{ym}/{day}/node_22.htm"),
    ("yqb", "延庆报", "http://yqb.bjyq.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("smnews", "新三门", "http://epaper.smnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ahscb_2", "市场星报", "http://www.ahscb.com/html/{ym}/{day}/node_2.htm"),
    ("zzwb", "郑州晚报", "https://zzwb.zynews.cn/html/{ym}/{day}/node_102.htm"),
    ("cnepaper", "鄞州日报", "https://www.cnepaper.com/yzrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("chinatradenews", "中国贸易报", "https://www.chinatradenews.com.cn/epaper/content/{ym}/{day}/node_2.htm"),
    ("zqrb", "证券日报", "http://epaper.zqrb.cn/html/{ym}/{day}/node_2.htm"),
    ("dianzibao", "中国经营报", "http://dianzibao.cb.com.cn/html/{ym}/{day}/node_1.htm"),
    ("szb", "重庆法治报", "https://szb.cqfzb.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("ribao", "信阳日报", "http://ribao.xyxww.com.cn/html/{ym}/{day}/node_2.htm"),
    ("wanbao", "信阳晚报", "http://wanbao.xyxww.com.cn/html/{ym}/{day}/node_47.htm"),
    ("szb_2", "西部晨风", "http://szb.ismx.cn/xbcf/html/{ym}/{day}/node_1.htm"),
    ("szb_3", "三门峡日报", "http://szb.ismx.cn/smxrb/html/{ym}/{day}/node_17.htm"),
    ("rb", "漯河日报", "http://rb.lhrb.com.cn/html/{ym}/{day}/node_2.htm"),
    ("01ny", "南阳日报", "http://epaper.01ny.cn/http_rb/html/{ym}/{day}/node_5.htm"),
    ("01ny_2", "南阳晚报", "http://epaper.01ny.cn/http_wb/html/{ym}/{day}/node_21.htm"),
    ("01ny_3", "南都晨报", "http://epaper.01ny.cn/http_cb/html/{ym}/{day}/node_181.htm"),
    ("pdsxww", "平顶山日报", "http://epaper.pdsxww.com/pdsrb/html/{ym}/{day}/node_2.htm"),
    ("pdsxww_2", "平顶山晚报", "http://epaper.pdsxww.com/pdswb/html/{ym}/{day}/node_42.htm"),
    ("szb_4", "咸宁日报", "http://szb.xnnews.com.cn/xnrb/html/{ym}/{day}/node_5.htm"),
    ("szb_5", "香城都市报", "http://szb.xnnews.com.cn/newb/html/{ym}/{day}/node_53.htm"),
    ("zgsyb_2", "中国水运报", "http://epaper.zgsyb.com/html/{ym}/{day}/node_2.htm"),
    ("zjfzb", "浙江法制报", "http://zjfzb.zjol.com.cn/html/{ym}/{day}/node_2958.htm"),
    ("msb", "美术报", "http://msb.zjol.com.cn/html/{ym}/{day}/node_199.htm"),
    ("zjlnb", "浙江老年报", "http://zjlnb.zjol.com.cn/html/{ym}/{day}/node_36.htm"),
    ("daily", "宁波日报", "http://daily.cnnb.com.cn/nbrb/html/{ym}/{day}/node_2.htm"),
    ("qjwb", "钱江晚报", "http://qjwb.thehour.cn/html/{ym}/{day}/node_77.htm"),
    ("jnyb", "江南游报", "http://jnyb.zjol.com.cn/html/{ym}/{day}/node_2617.htm"),
    ("zjjyb", "浙江教育报", "http://www.zjjyb.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zjfzb_2", "浙江法治报", "http://zjfzb.zjol.com.cn/html/{ym}/{day}/node_2958.htm"),
    ("xyjb", "仙游今报", "http://xyjb.ptxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("dzb", "海西晨报", "http://dzb.sunnews.cn/html/{ym}/{day}/node_2.htm"),
    ("jyb", "家庭医生报", "http://jyb.ncrbw.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("222", "泰山晚报", "http://222.132.157.151:9989/html/{ym}/{day}/node_69.htm"),
    ("zjwb_2", "珠江晚报", "http://zjwb.hizh.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("news", "证券导报", "http://news.zqdb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zyrb_2", "遵义日报", "http://zyrb.zunyiol.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("bsrb", "保山日报", "http://bsrb.xepaper.com/epaper/html/{ym}/{day}/node_1.htm?v=1"),
    ("geermurb", "格尔木日报", "http://www.geermurb.com/html/{ym}/{day}/node_2.htm"),
    ("shangyu", "上虞日报", "https://www.xepaper.com/shangyu/html/{ym}/{day}/node_1.htm?v=1"),
    ("ksrb", "昆山日报", "https://epaper.ksrmtzx.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("tcrb", "太仓日报", "https://www.taicangdaily.cn/tcrbszb/html/{ym}/{day}/node_1.htm"),
    ("jlwb", "金陵晚报", "http://jlwb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jssb", "江苏商报", "http://jssb.njdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("qdwb", "青岛晚报", "https://epaper.qingdaonews.com/qdwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("qdzb", "青岛早报", "https://epaper.qingdaonews.com/qdzb/html/{ym}/{day}/node_1.htm?v=1"),
    ("ngdsb", "南国都市报", "https://szb.ngdsb.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jxrb", "江西日报", "https://epaper.jxxw.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("cjrb", "长江日报", "http://cjrb.cjn.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zzrb", "郑州日报", "http://zzrb.zynews.cn/html/{ym}/{day}/node_3.htm"),
    ("whwb", "武汉晚报", "https://whwb.cjn.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("fsrb", "佛山日报", "http://epaper.fsonline.com.cn/fsrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dhb", "大河报", "https://newpaper.dahe.cn/dhb/html/{ym}/{day}/node_1.htm?v=1"),
    ("tjb", "团结报", "http://paper.tuanjiewang.cn/tjb/html/{ym}/{day}/node_1.htm"),
    ("hnsb", "河南商报", "https://newpaper.dahe.cn/hnsb/html/{ym}/{day}/node_1.htm?v=1"),
    ("sanyarb", "三亚日报", "http://epaper.sanyarb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hntqb", "海南特区报", "http://www.hntqb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("myrb", "绵阳日报", "https://myrbepaper.myxwcm.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zyrb", "资阳日报", "http://paper.zyrb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zhdaily", "珠海特区报", "http://www.zhuhaidaily.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zjwb", "湛江晚报", "http://www.zjwb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("dyrb", "东阳日报", "http://dyrb.dynews.zj.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("cxrb", "慈溪日报", "http://epaper.cxnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("dtrb", "大同日报", "http://epaper.dtnews.cn/dtrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("hhrb", "红河日报", "http://epaper.hh.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hywb", "衡阳晚报", "http://epaper.hyqss.cn/hywb/html/{ym}/{day}/node_1.htm?v=1"),
    ("czrb", "长治日报", "http://epaper.ichangzhi.com.cn/czrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("sdwb", "上党晚报", "http://epaper.ichangzhi.com.cn/sdwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("smrb", "三明日报", "http://epaper.smnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ssrb", "石狮日报", "http://epaper.ssrb.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("sznews_sz", "今日嵊州", "http://epaper.sznews.zj.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tyrb", "太原日报", "http://epaper.tyrbw.com/tyrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("tywb", "太原晚报", "http://epaper.tyrbw.com/tywb/html/{ym}/{day}/node_1.htm?v=1"),
    ("yqrb", "阳泉日报", "http://epaper.yqnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("yqwb", "阳泉晚报", "http://epaper.yqnews.com.cn/yqwb/html/{ym}/{day}/node_1.htm?v=1"),
    ("ggrb", "贵港日报", "http://ggrb.ggnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jrdz", "今日儋州", "http://jrdz.danzhoudaily.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qdh", "今日千岛湖", "http://paper.qdhnews.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("qzrb", "衢州日报", "http://qzrb.qz828.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qzwb", "衢州晚报", "http://qzwb.qz828.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("bjrb_bj", "毕节日报", "http://rb.bjsyqw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("snrb", "遂宁日报", "http://snrb.snxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("mzrb", "湄洲日报", "http://szb.ptxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yyb", "酉阳报", "http://szb.yyxww.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("zgtyb", "中国体育报", "http://www.chinasportsdaily.cn/tyb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dfcxb", "东方城乡报", "http://www.dfcxb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("hsrb", "黄山日报", "http://www.hsdaily.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("lyb", "联谊报", "http://www.lybs.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ncrb", "南昌日报", "http://www.ncrbw.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tzrb", "滕州日报", "http://www.tzdaily.com.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("zywb", "遵义晚报", "http://zywb.zunyiol.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("syrb", "沈阳日报", "https://epaper.syd.com.cn/syrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("sywb", "沈阳晚报", "https://epaper.syd.com.cn/sywb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dftobacco", "东方烟草报", "https://paper.eastobacco.com/html/{ym}/{day}/node_1.htm"),
    ("psrb", "彭水日报", "https://szb.cqps.gov.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("tlrb", "铜梁报", "https://www.xepaper.com/tlrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("hnrbncb", "河南日报农村版", "https://newpaper.dahe.cn/hnrbncb/html/{ym}/{day}/node_1.htm?v=1"),
    ("jrab", "河南法治报", "https://newpaper.dahe.cn/jrab/html/{ym}/{day}/node_1.htm?v=1"),
    ("dhjkb", "大河健康报", "https://newpaper.dahe.cn/dhjkb/html/{ym}/{day}/node_1.htm?v=1"),
    ("dhmsb", "大河美术报", "https://newpaper.dahe.cn/dhmsb/html/{ym}/{day}/node_1.htm?v=1"),
    ("fydaily", "富阳日报", "https://fydaily.xepaper.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("lssb", "中国绿色时报", "http://www.greentimes.com/greentimepaper/html/{ym}/{day}/node_2.htm"),
    ("jxrb_zj", "嘉兴日报", "https://jxrb.cnjxol.com/jxrbPaper/pc/layout/{stamp}/node_01.html"),
    ("xwcb_gd", "中国新闻出版广电报", "https://epaper.chinaxwcb.com/epaper/{ym}/{day}/node_1.html"),
    ("xcrb", "许昌日报", "https://epaper.ourxuchang.com/{ym}/{day}/node_1.html"),
    ("xzrb_sx", "忻州日报", "https://szb.xzrbw.com/epaper/{ym}/{day}/node_1.html"),
    ("jryh", "今日玉环", "http://jryh.yhrmt.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("qntv", "黔南日报", "http://paper.qntv.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("zghjb", "中国黄金报", "http://epaper.gold.org.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hyrb", "河源日报", "http://epaper.hyrbnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("xbfzb", "西部法治报", "http://esb.xbfzb.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("htrb", "和田日报", "http://htrb.xjmty.com/html/{ym}/{day}/node_1.htm?v=2"),
    ("gjlydsb", "国际旅游岛商报", "http://paper.hndnews.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yxrb", "宜兴日报", "http://paper.tdcm.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("gnrb", "赣南日报", "http://szb.gnrbs.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("fzsb", "法治时报", "http://szb.hnfazhi.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("pxrb", "萍乡日报", "http://szb.pxnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("hzrb", "菏泽日报", "http://www.heze.cn/hzrb/pc/layout/{stamp}/node_A1.html"),
    ("mdwb", "牡丹晚报", "http://www.heze.cn/mdwb/pc/layout/{stamp}/node_A01.html"),
    ("ncwb", "南昌晚报", "http://www.ncwbw.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("yhcb", "余杭时报", "http://yhcb.eyh.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("ytrb", "鹰潭日报", "http://ytpaper.ytnews.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("altrb", "阿勒泰日报", "https://alt-szb.xjmty.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("hainingrb", "海宁日报", "https://hnrb.cnepaper.com/hnrb/html/{ym}/{day}/node_1.htm?v=1"),
    ("xsrb", "萧山日报", "https://xsrb.xsnet.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("jmrb", "荆门日报", "http://paper.jmnews.cn/jmrb/html/{ym}/{day}/node_3.htm"),
    ("jmwb", "荆门晚报", "http://paper.jmnews.cn/jmwb/html/{ym}/{day}/node_35.htm"),
    ("jzrb", "晋中日报", "http://paper.jzxww.com.cn/jzrb/html/{ym}/{day}/node_2.htm"),
    ("jb", "晶报", "http://jb.sznews.com/PC/layout/{stamp}/node_01.html"),
    ("bsb", "璧山报", "http://bsszb.bswxw.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("zzb", "忠州报", "http://epaper.zzxw.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("wlb", "武隆报", "http://wlrb.cqwulong.cn/html/{ym}/{day}/node_1.htm?v=1"),
    ("wsb", "万盛报", "http://wsb.cqwsnews.net/html/{ym}/{day}/node_1.htm?v=1"),
    ("xhb", "徐汇报", "http://www.xuhuibao.com/html/{ym}/{day}/node_1.htm?v=1"),
    ("yzb", "渝中报", "http://yzb.cqyznews.com/html/{ym}/{day}/node_1.htm?v=1"),    ("qjrb_cq", "綦江日报", "https://qjszb.cqqjnews.cn/pc/{stamp}/node_01.html"),
    ("hnrb_hn", "淮南日报", "https://hnrb.huainannet.com/{stamp}/node_01.html"),
    ("hhzb", "淮河早报", "https://hhzb.huainannet.com/{stamp}/node_01.html"),
    ("mnrb", "闽南日报", "http://zzxww.com/{stamp}/node_01.html"),
    ("zzrb_zz", "枣庄日报", "http://www.zzrbw.com/zzrbPaper/PC/layout/{stamp}/node_01.html"),
    ("qjrb", "曲靖日报", "http://epaper.qjrb.cn/column/{stamp}/col01.html"),
    ("szqb", "深圳侨报", "http://www.sz-qb.com/PC/layout/{stamp}/node_A01.html"),
    ("cqcb", "重庆晨报", "https://epaper.cqcb.com/html/{stamp}/node_001.html"),
    ("sxrb_2", "绍兴日报", "http://epaper.shaoxing.com.cn/sxrb/pc/column/{stamp}/node_01.html"),
    ("sxwb_2", "绍兴晚报", "http://epaper.shaoxing.com.cn/sxwb/pc/column/{stamp}/node_01.html"),
    ("ycrb_yc", "宜春日报", "https://epaper.newsyc.com:9443/ycrb/pc/{stamp}/node_01.html"),
    ("lzwb", "兰州晚报", "http://lzwb.lzbs.com.cn/column/{stamp}/node_A01.html"),
    ("nmgdlb", "内蒙古电力报", "https://www.impc.com.cn/paper/pc/layout/{stamp}/node_01.html"),
    ("jsjjb", "江苏经济报", "http://jsjjb.xhby.net/pc/layout/{stamp}/node_A01.html"),
    ("jsfzb", "江苏法治报", "http://jsfzb.xhby.net/pc/layout/{stamp}/node_A01.html"),
    ("jnsb", "江南时报", "http://jnsb.xhby.net/pc/layout/{stamp}/node_A01.html"),
    ("xzrb_xz", "徐州日报", "https://szb.cnxz.com.cn/xzrb/pc/layout/{stamp}/node_01.html"),
    ("dscb", "都市晨报", "https://szb.cnxz.com.cn/dscb/pc/layout/{stamp}/node_01.html"),
    ("zgtssb", "中国出版传媒商报", "https://dzzy.cbbr.com.cn/szb/html/{ym}/{day}/node_1.htm"),
];

const ISSUE_PAPERS: &[(&str, &str, &str, &str, EditionResource)] = &[
    ("dzrb", "大众日报", "dzrb", "http://paper.dzwww.com/dzrb/content/{ymd}/IssueIndex.htm", EditionResource::Pdf),
    ("jjdb_sd", "经济导报", "jjdb_sd", "http://jjdb.sdenews.com/content/{ymd}/IssueIndex.htm", EditionResource::Pdf),
    ("fzrb", "法治日报", "fzrb", "http://epaper.legaldaily.com.cn/fzrb/content/{ymd}/IssueIndex.htm", EditionResource::Pdf),
    ("glrb", "桂林日报", "glrb", "https://epaper.guilinlife.com/glrbpc/glrb/{ymd}/IssueIndex.htm", EditionResource::Pdf),
    ("glwb", "桂林晚报", "glwb", "https://epaper.guilinlife.com/glwbpc/glwb/{ymd}/IssueIndex.htm", EditionResource::Pdf),
    ("tsrb_ts", "天水日报", "tsrb", "http://dzb.tsrb.com.cn/epaper/tsrb/content/{ymd}/IssueIndex.htm", EditionResource::Image),
    ("ylrb_yl", "伊犁日报", "ylrb", "https://www.ylxw.com.cn/epaper/ylrb/content/{ymd}/IssueIndex.htm", EditionResource::Image),
];

async fn fetch_html(client: &Client, url: &str) -> Result<Option<String>> {
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND || response.status().is_server_error() {
        return Ok(None);
    }
    let html = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    Ok(Some(html))
}

fn node_urls(base: &Url, html: &str) -> Result<Vec<Url>> {
    let selector = Selector::parse("a").map_err(|error| anyhow!("invalid anchor selector: {error:?}"))?;
    let document = Html::parse_document(html);
    let mut urls: Vec<Url> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let path = href
            .split(['?', '#'])
            .next()
            .unwrap_or(href)
            .to_ascii_lowercase();
        if !(path.contains("node") || path.contains("col") || path.contains("nbs")) {
            continue;
        }
        if !(path.ends_with(".html") || path.ends_with(".htm")) {
            continue;
        }
        let Ok(url) = base.join(href) else {
            continue;
        };
        if url.host_str() != base.host_str() {
            continue;
        }
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    Ok(urls)
}

fn node_number(url: &Url) -> u32 {
    let file = url.path().rsplit('/').next().unwrap_or("");
    let stem = file.split('.').next().unwrap_or(file);
    stem.chars()
        .filter(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

fn edition_titles(html: &str) -> Vec<String> {
    let Ok(selector) = Selector::parse("a") else {
        return Vec::new();
    };
    let document = Html::parse_document(html);
    let mut titles = Vec::new();
    for anchor in document.select(&selector) {
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some(rest) = text.strip_prefix('第').or(Some(text.as_str())) else {
            continue;
        };
        let Some((version, tail)) = rest.split_once('版') else {
            continue;
        };
        if version.is_empty()
            || !version.chars().all(|c| c.is_ascii_alphanumeric())
            || !version.chars().any(|c| c.is_ascii_digit())
        {
            continue;
        }
        let label = tail.trim_start_matches([':', '：']).trim();
        if label.is_empty() {
            continue;
        }
        // 站点目录里的“第N版：N”没有真实版名，只保留版号。
        let entry = if label == version {
            format!("第{version}版")
        } else {
            format!("{version} {label}")
        };
        if !titles.contains(&entry) {
            titles.push(entry);
        }
    }
    titles
}

fn clean_title(html: &str, ordinal: usize) -> String {
    let titles = edition_titles(html);
    if let Some(title) = titles.get(ordinal) {
        return title.clone();
    }
    if let Some(start) = html.find("<title>") {
        let rest = &html[start + "<title>".len()..];
        let end = rest.find("</title>").unwrap_or(rest.len());
        let title = rest[..end].trim();
        let label = title.split('-').next().unwrap_or(title).trim();
        if !label.is_empty() {
            return format!("{:02} {label}", ordinal + 1);
        }
    }
    format!("第{:02}版", ordinal + 1)
}

fn content_titles(html: &str) -> Result<Vec<String>> {
    let selector = Selector::parse("a").map_err(|error| anyhow!("invalid anchor selector: {error:?}"))?;
    let document = Html::parse_document(html);
    let mut titles = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !(href.contains("content") || href.contains("/c/")) {
            continue;
        }
        let title = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !title.is_empty() && !titles.contains(&title) {
            titles.push(title);
        }
    }
    Ok(titles)
}

fn page_resources(
    html: &str,
    kind: EditionResource,
    marker: Option<&str>,
    base: &Url,
) -> Result<Vec<Url>> {
    let attribute = match kind {
        EditionResource::Pdf => "href",
        EditionResource::Image => "src",
    };
    let needle = format!("{attribute}=");
    let mut resources: Vec<Url> = Vec::new();
    for chunk in html.split(&needle).skip(1) {
        let chunk = chunk.strip_prefix('"').unwrap_or(chunk);
        let end = chunk
            .find(|c: char| c == '"' || c == '>' || c.is_whitespace())
            .unwrap_or(chunk.len());
        let raw = &chunk[..end];
        if kind == EditionResource::Pdf && !raw.to_ascii_lowercase().ends_with(".pdf") {
            continue;
        }
        if let Some(marker) = marker {
            if !raw.contains(marker) {
                continue;
            }
        }
        let Ok(url) = base.join(raw) else {
            continue;
        };
        if !resources.contains(&url) {
            resources.push(url);
        }
    }
    Ok(resources)
}

fn strip_resource(url: Url, suffixes: &[&str]) -> Url {
    let mut text = url.as_str().to_owned();
    for suffix in suffixes {
        let with_jpg = format!("{suffix}.jpg");
        if text.ends_with(&with_jpg) {
            text = format!("{}.jpg", &text[..text.len() - with_jpg.len()]);
        } else if text.ends_with(suffix) {
            text.truncate(text.len() - suffix.len());
        }
    }
    Url::parse(&text).unwrap_or(url)
}

async fn layout_node_pages(
    client: &Client,
    index_url: &str,
    paper: &NodePaper,
) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = fetch_html(client, index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(index_url)?;
    let mut nodes = node_urls(&base, &html)?;
    if paper.sort_nodes {
        nodes.sort_by_key(|url| node_number(url));
    }
    let mut pages = Vec::new();
    let mut seen = HashSet::new();
    for (ordinal, node) in nodes.iter().enumerate() {
        let Some(node_html) = fetch_html(client, node.as_str()).await? else {
            continue;
        };
        let mut resources = page_resources(&node_html, paper.resource, paper.marker, node)?;
        resources.retain(|url| {
            !paper
                .skip_suffixes
                .iter()
                .any(|suffix| url.as_str().ends_with(suffix))
        });
        let mut unique: Vec<Url> = Vec::new();
        for resource in resources {
            let resource = strip_resource(resource, paper.strip_suffixes);
            if !unique.contains(&resource) {
                unique.push(resource);
            }
        }
        if unique.is_empty() {
            continue;
        }
        let resource = if unique.len() > 1 && ordinal < unique.len() {
            unique[ordinal].clone()
        } else {
            unique[0].clone()
        };
        if !seen.insert(resource.to_string()) {
            continue;
        }
        pages.push(PdfLink {
            url: resource,
            section_title: clean_title(&node_html, ordinal),
            news_titles: content_titles(&node_html)?,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn single_page_edition_pages(
    client: &Client,
    index_url: &str,
    paper: &NodePaper,
) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = fetch_html(client, index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(index_url)?;
    let mut resources = page_resources(&html, paper.resource, paper.marker, &base)?;
    resources.retain(|url| {
        !paper
            .skip_suffixes
            .iter()
            .any(|suffix| url.as_str().ends_with(suffix))
    });
    let mut pages = Vec::new();
    for (ordinal, resource) in resources.into_iter().enumerate() {
        pages.push(PdfLink {
            url: resource,
            section_title: clean_title(&html, ordinal),
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_node(client: &Client, date: NaiveDate, paper: &NodePaper) -> Result<()> {
    if paper.single_page {
        if paper.resource == EditionResource::Image {
            download_and_merge_image(client, date, paper.name, paper.prefix, |day| {
                let url = expand_date_template(paper.template, day);
                async move { single_page_edition_pages(client, &url, paper).await }
            })
            .await
        } else {
            download_and_merge_pdf(client, date, paper.name, |day| {
                let url = expand_date_template(paper.template, day);
                async move { single_page_edition_pages(client, &url, paper).await }
            })
            .await
        }
    } else if paper.resource == EditionResource::Image {
        download_and_merge_image(client, date, paper.name, paper.prefix, |day| {
            let url = expand_date_template(paper.template, day);
            async move { layout_node_pages(client, &url, paper).await }
        })
        .await
    } else {
        download_and_merge_pdf(client, date, paper.name, |day| {
            let url = expand_date_template(paper.template, day);
            async move { layout_node_pages(client, &url, paper).await }
        })
        .await
    }
}

async fn issue_index_pages(
    client: &Client,
    index_url: &str,
    resource: EditionResource,
) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = fetch_html(client, index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(index_url)?;
    let first = if let Some(position) = html.find("URL=") {
        let rest = &html[position + "URL=".len()..];
        let end = rest
            .find(|c: char| c == '"' || c == '>' || c == '\'' || c.is_whitespace())
            .unwrap_or(rest.len());
        base.join(rest[..end].trim()).unwrap_or(base.clone())
    } else {
        base.clone()
    };
    let Some(first_html) = fetch_html(client, first.as_str()).await? else {
        return Ok(None);
    };
    let selector = Selector::parse("a").map_err(|error| anyhow!("invalid anchor selector: {error:?}"))?;
    let document = Html::parse_document(&first_html);
    let mut page_urls: Vec<Url> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let path = href.split(['?', '#']).next().unwrap_or(href);
        let file = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        if file.starts_with("page")
            && file[4..].starts_with(|c: char| c.is_ascii_digit())
            && (file.ends_with(".htm") || file.ends_with(".html"))
        {
            if let Ok(url) = first.join(href) {
                if !page_urls.contains(&url) {
                    page_urls.push(url);
                }
            }
        }
    }
    page_urls.sort();
    if page_urls.is_empty() {
        page_urls.push(first.clone());
    }
    let mut pages = Vec::new();
    for url in page_urls {
        let page_html = if url.as_str() == first.as_str() {
            first_html.clone()
        } else {
            match fetch_html(client, url.as_str()).await? {
                Some(page_html) => page_html,
                None => continue,
            }
        };
        let file = url.path().rsplit('/').next().unwrap_or("");
        let number: u32 = file
            .strip_prefix("Page")
            .unwrap_or("")
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap_or((pages.len() + 1) as u32);
        let marker = format!("第{number}版");
        let title = if let Some(position) = page_html.find(&marker) {
            let rest = &page_html[position + marker.len()..];
            let label: String = rest
                .trim_start_matches([':', '：'])
                .chars()
                .take_while(|c| !matches!(c, '<' | '"' | '>'))
                .collect();
            let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
            if label.is_empty() {
                format!("第{number:02}版")
            } else {
                format!("{number:02} {label}")
            }
        } else {
            format!("第{number:02}版")
        };
        let page_document = Html::parse_document(&page_html);
        let resource_url = match resource {
            EditionResource::Pdf => {
                let mut pdfs: Vec<Url> = Vec::new();
                for anchor in page_document.select(&selector) {
                    let Some(href) = anchor.value().attr("href") else {
                        continue;
                    };
                    if !href.to_ascii_lowercase().ends_with(".pdf") {
                        continue;
                    }
                    if let Ok(url) = url.join(href) {
                        if !pdfs.contains(&url) {
                            pdfs.push(url);
                        }
                    }
                }
                let target = format!("/{number}.pdf");
                let padded = format!("/{number:02}.pdf");
                pdfs.iter()
                    .find(|url| url.path().ends_with(&target) || url.path().ends_with(&padded))
                    .or_else(|| pdfs.first())
                    .cloned()
            }
            EditionResource::Image => {
                let mut images: Vec<Url> = Vec::new();
                for img in page_document.select(
                    &Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?,
                ) {
                    let Some(src) = img.value().attr("src") else {
                        continue;
                    };
                    if !src.contains("/IMAGE/") {
                        continue;
                    }
                    if let Ok(url) = url.join(src) {
                        if !images.contains(&url) {
                            images.push(url);
                        }
                    }
                }
                // 高清图 -B 通常以 <a href> 给出，而缩略图是 <img src>。
                for anchor in page_document.select(&selector) {
                    let Some(href) = anchor.value().attr("href") else {
                        continue;
                    };
                    if !href.contains("/IMAGE/") {
                        continue;
                    }
                    if let Ok(url) = url.join(href) {
                        if !images.contains(&url) {
                            images.push(url);
                        }
                    }
                }
                let page_marker = format!("/{number:02}/");
                let big = images.iter().find(|url| {
                    url.path().contains(&page_marker) && url.path().ends_with("-B.jpg")
                });
                if let Some(url) = big {
                    Some(url.clone())
                } else {
                    let index = (number as usize).saturating_sub(1);
                    images.get(index).or_else(|| images.first()).cloned()
                }
            }
        };
        if let Some(resource_url) = resource_url {
            pages.push(PdfLink {
                url: resource_url,
                section_title: title,
                news_titles: Vec::new(),
            });
        }
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_issue(
    client: &Client,
    date: NaiveDate,
    paper_name: &str,
    prefix: &str,
    template: &str,
    resource: EditionResource,
) -> Result<()> {
    match resource {
        EditionResource::Pdf => {
            download_and_merge_pdf(client, date, paper_name, |day| {
                let url = expand_date_template(template, day);
                async move { issue_index_pages(client, &url, EditionResource::Pdf).await }
            })
            .await
        }
        EditionResource::Image => {
            download_and_merge_image(client, date, paper_name, prefix, |day| {
                let url = expand_date_template(template, day);
                async move { issue_index_pages(client, &url, EditionResource::Image).await }
            })
            .await
        }
    }
}

async fn sichuan_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let base = Url::parse(&format!("https://epaper.scdaily.cn/shtml/scrb/{stamp}/"))?;
    let list_url = base.join("vlist.html")?;
    let Some(html) = fetch_html(client, list_url.as_str()).await? else {
        return Ok(None);
    };
    let selector = Selector::parse("a").map_err(|error| anyhow!("invalid anchor selector: {error:?}"))?;
    let document = Html::parse_document(&html);
    let mut titles: Vec<(u32, String)> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(rest) = href.strip_prefix('v') else {
            continue;
        };
        let Some(file) = rest.strip_suffix(".html") else {
            continue;
        };
        let Ok(number) = file.parse::<u32>() else {
            continue;
        };
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some((page, name)) = text.split_once(' ') else {
            continue;
        };
        if page.parse::<u32>() != Ok(number) {
            continue;
        }
        if !titles.iter().any(|(existing, _)| *existing == number) {
            titles.push((number, format!("{number:02} {name}")));
        }
    }
    titles.sort();
    // 有 PDF 就一律用 PDF：版面页虽未给出 PDF 链接，但 /paperdata/scrb/{date}/{NN}.pdf 存在。
    let pdf_available = match titles.first() {
        Some((number, _)) => client
            .head(format!("https://epaper.scdaily.cn/paperdata/scrb/{stamp}/{number:02}.pdf"))
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false),
        None => false,
    };
    let mut pages = Vec::new();
    for (number, title) in titles {
        let page_url = base.join(&format!("v{number:02}.html"))?;
        let Some(page_html) = fetch_html(client, page_url.as_str()).await? else {
            continue;
        };
        let page_document = Html::parse_document(&page_html);
        let resource = if pdf_available {
            Url::parse(&format!("https://epaper.scdaily.cn/paperdata/scrb/{stamp}/{number:02}.pdf"))?
        } else {
            base.join(&format!("/paperdata/scrb/{stamp}/page_{number:02}.jpg"))?
        };
        // 新闻标题取自 class="title_art" 的链接：title 属性 + 正文。
        let art_selector = Selector::parse("a.title_art")
            .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
        let mut news: Vec<String> = Vec::new();
        for anchor in page_document.select(&art_selector) {
            let body = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let title = anchor
                .value()
                .attr("title")
                .map(|title| decode_html_title(title))
                .filter(|title| !title.is_empty())
                .unwrap_or(body);
            if !title.is_empty() && !news.contains(&title) {
                news.push(title);
            }
        }
        let heading_selector = Selector::parse("h1")
            .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
        let section = page_document
            .select(&heading_selector)
            .next()
            .map(|heading| heading.text().collect::<Vec<_>>().join(" "))
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
            .map(|text| {
                text.strip_prefix(&format!("第{number:02}版"))
                    .map(|rest| rest.trim_start_matches(['：', ':']).trim().to_owned())
                    .unwrap_or(text)
            })
            .filter(|section| !section.is_empty());
        let section_title = match section {
            Some(section) => format!("{number:02} {section}"),
            None => title,
        };
        pages.push(PdfLink {
            url: resource,
            section_title,
            news_titles: news,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_sichuan(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "四川日报", "scrb", |day| sichuan_pages(client, day)).await
}

async fn yunnan_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    yunnan_pages_for(client, date, "https://yndaily.yunnan.cn").await
}

async fn yunnan_pages_for(
    client: &Client,
    date: NaiveDate,
    origin: &str,
) -> Result<Option<Vec<PdfLink>>> {
    // 云南网数字报：period 索引确认当日有效，data.json 给出各版 PDF（缺失时用整版图）与文章标题。
    let stamp = date.format("%Y%m%d").to_string();
    let period_url = format!("{origin}/period/yearMonthDay.json");
    let Some(period_text) = fetch_html(client, &period_url).await? else {
        return Ok(None);
    };
    let periods: Value = serde_json::from_str(&period_text).unwrap_or(Value::Null);
    let mut days: HashSet<String> = HashSet::new();
    if let Some(years) = periods.as_object() {
        for months in years.values().filter_map(Value::as_object) {
            for entries in months.values().filter_map(Value::as_array) {
                for day in entries.iter().filter_map(Value::as_str) {
                    days.insert(day.to_owned());
                }
            }
        }
    }
    if !days.contains(&stamp) {
        return Ok(None);
    }
    let data_url = format!("{origin}/html/{}/{stamp}/data.json", date.format("%Y"));
    let Some(text) = fetch_html(client, &data_url).await? else {
        return Ok(None);
    };
    let json: Value = serde_json::from_str(&text)
        .with_context(|| format!("parsing JSON from {data_url}"))?;
    let base = Url::parse(&data_url)?;
    let mut entries: Vec<(String, PdfLink)> = Vec::new();
    for page in json.as_array().into_iter().flatten() {
        let resource = page["pagePdfPath"]
            .as_str()
            .filter(|value| !value.is_empty())
            .or_else(|| page["pageImg"].as_str().filter(|value| !value.is_empty()));
        let Some(resource) = resource else {
            continue;
        };
        let number = page["pageNo"].as_str().unwrap_or("").trim();
        let number = number
            .parse::<u32>()
            .map(|value| format!("{value:02}"))
            .unwrap_or_else(|_| number.to_owned());
        let name = page["pageName"].as_str().unwrap_or("").trim();
        let mut titles: Vec<String> = Vec::new();
        if let Some(articles) = page["onePageArticleList"].as_array() {
            for article in articles {
                if let Some(title) = article["mainTitle"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
            }
        }
        entries.push((
            number.clone(),
            PdfLink {
                url: base
                    .join(resource)
                    .with_context(|| format!("invalid resource URL: {resource}"))?,
                section_title: format!("{number} {name}").trim().to_owned(),
                news_titles: titles,
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_yunnan(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "云南日报", "ynrb", |day| yunnan_pages(client, day)).await
}

async fn download_and_merge_chuncheng(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "春城晚报", "ccwb", |day| {
        yunnan_pages_for(client, day, "http://ccwb.yunnan.cn")
    })
    .await
}

async fn download_and_merge_mzsb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "民族时报", "mzsb", |day| {
        yunnan_pages_for(client, day, "https://mzsb.yunnan.cn")
    })
    .await
}

fn quoted_tokens(html: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = html.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut value = String::new();
        let mut escaped = false;
        while let Some(ch) = chars.next() {
            if escaped {
                value.push('\\');
                value.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                break;
            } else {
                value.push(ch);
            }
        }
        tokens.push(value);
    }
    tokens
}

/// 中国文化报：npaper 页面内嵌每版 PDF 地址（JSON 转义）。
async fn ccmapp_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!("https://npaper.ccmapp.cn/zh-CN/?date={}", date.format("%Y-%m-%d"));
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let tokens = quoted_tokens(&html);
    let mut pages = Vec::new();
    let mut index = 0;
    while index + 1 < tokens.len() {
        let number = tokens[index].parse::<u32>();
        let pdf = &tokens[index + 1];
        if let (Ok(number), true) = (number, pdf.ends_with(".pdf")) {
            let title = tokens
                .get(index + 2)
                .filter(|value| !value.starts_with("https"))
                .cloned()
                .unwrap_or_default();
            let title = if title.chars().all(|c| c.is_ascii_alphabetic() || c == '-') {
                String::new()
            } else {
                title
            };
            let label = if title.is_empty() {
                format!("第{number:02}版")
            } else {
                format!("{number:02} {title}")
            };
            pages.push(PdfLink {
                url: Url::parse(&pdf.replace("\\u002F", "/"))?,
                section_title: label,
                news_titles: Vec::new(),
            });
            index += 2;
        }
        index += 1;
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_ccmedaily(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "中国文化报", |day| ccmapp_pages(client, day)).await
}

async fn hxdsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!("https://e.thecover.cn/shtml/hxdsb/{stamp}/index.shtml");
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&url)?;
    let mut entries: Vec<(String, Url)> = Vec::new();
    for chunk in html.split("href=\"").skip(1) {
        let Some(end) = chunk.find('"') else {
            continue;
        };
        let raw = &chunk[..end];
        if !raw.split('?').next().unwrap_or(raw).to_ascii_lowercase().ends_with(".pdf") {
            continue;
        }
        let Ok(pdf) = base.join(raw) else {
            continue;
        };
        let label = pdf
            .path()
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim_end_matches(".pdf")
            .to_owned();
        if !entries.iter().any(|(existing, _)| *existing == label) {
            entries.push((label, pdf));
        }
    }
    entries.sort_by_key(|(label, _)| {
        (
            label.chars().next().unwrap_or('A'),
            label
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .unwrap_or(0),
        )
    });
    let pages: Vec<PdfLink> = entries
        .into_iter()
        .map(|(label, url)| PdfLink {
            url,
            section_title: format!("{label}版"),
            news_titles: Vec::new(),
        })
        .collect();
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn worker_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 版面页 #pageUrl 列出全天各版 PDF，#pageTitle 列出本版文章标题。
    let base = format!(
        "https://www.workercn.cn/papers/grrb/{}/{}/{}",
        date.format("%Y"),
        date.format("%m"),
        date.format("%d")
    );
    let first_url = format!("{base}/1/page.html");
    let Some(html) = fetch_html(client, &first_url).await? else {
        return Ok(None);
    };
    let base_url = Url::parse(&first_url)?;
    let item_selector = Selector::parse("ul#pageUrl li").expect("valid selector");
    let anchor_selector = Selector::parse("a").expect("valid selector");
    let document = Html::parse_document(&html);
    let mut editions: Vec<(String, Url, Option<Url>)> = Vec::new();
    for item in document.select(&item_selector) {
        let mut pdf = None;
        let mut page = None;
        for anchor in item.select(&anchor_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            let Ok(url) = base_url.join(href) else {
                continue;
            };
            if href.to_ascii_lowercase().ends_with(".pdf") {
                pdf = Some(url);
            } else if href.ends_with("page.html") {
                let label = anchor.text().collect::<String>().trim().to_string();
                page = Some((url, label));
            }
        }
        let Some(pdf) = pdf else {
            continue;
        };
        if editions.iter().any(|(_, existing, _)| *existing == pdf) {
            continue;
        }
        let (label, page_url) = match page {
            Some((url, label)) if !label.is_empty() => (label, Some(url)),
            _ => (format!("{:02}", editions.len() + 1), None),
        };
        editions.push((label.trim_end_matches('版').to_string(), pdf, page_url));
    }
    if editions.is_empty() {
        let stamp = date.format("%Y%m%d").to_string();
        return probe_pages(client, &format!("{base}/{{page}}/grrb{stamp}{{page}}.pdf")).await;
    }
    let title_selector = Selector::parse("ul#pageTitle a").expect("valid selector");
    let mut pages = Vec::new();
    for (index, (label, pdf, page_url)) in editions.into_iter().enumerate() {
        let page_html = if index == 0 {
            Some(html.clone())
        } else if let Some(page_url) = page_url {
            fetch_html(client, page_url.as_str()).await?
        } else {
            None
        };
        let mut news_titles: Vec<String> = Vec::new();
        if let Some(page_html) = page_html {
            let document = Html::parse_document(&page_html);
            for anchor in document.select(&title_selector) {
                let title = anchor.text().collect::<Vec<_>>().join(" ");
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
            }
        }
        pages.push(PdfLink {
            url: pdf,
            section_title: format!("{label}版"),
            news_titles,
        });
    }
    Ok(Some(pages))
}

const WORKER_PUNCT: &str = "·•・（）()《》〈〉「」『』【】";

struct WorkerHeaderText {
    top: f64,
    chars: Vec<(f64, f64, f64, String)>, // y、x、结束 x、文字
}

impl pdf_extract::OutputDev for WorkerHeaderText {
    fn begin_page(
        &mut self,
        _page_num: u32,
        media_box: &pdf_extract::MediaBox,
        _art_box: Option<(f64, f64, f64, f64)>,
    ) -> std::result::Result<(), pdf_extract::OutputError> {
        self.top = media_box.ury;
        Ok(())
    }

    fn end_page(&mut self) -> std::result::Result<(), pdf_extract::OutputError> {
        Ok(())
    }

    fn output_character(
        &mut self,
        trm: &pdf_extract::Transform,
        width: f64,
        _spacing: f64,
        _font_size: f64,
        character: &str,
    ) -> std::result::Result<(), pdf_extract::OutputError> {
        if trm.m32 >= self.top - 150.0 {
            self.chars
                .push((trm.m32, trm.m31, trm.m31 + width, character.to_string()));
        }
        Ok(())
    }

    fn begin_word(&mut self) -> std::result::Result<(), pdf_extract::OutputError> {
        Ok(())
    }

    fn end_word(&mut self) -> std::result::Result<(), pdf_extract::OutputError> {
        Ok(())
    }

    fn end_line(&mut self) -> std::result::Result<(), pdf_extract::OutputError> {
        Ok(())
    }
}

fn worker_pdf_label(path: &Path) -> Option<String> {
    // 网站 HTML 不提供版名，从首页 PDF 顶部报头文字中取。
    let document = pdf_extract::Document::load(path).ok()?;
    let mut header = WorkerHeaderText {
        top: 0.0,
        chars: Vec::new(),
    };
    pdf_extract::output_doc_page(&document, &mut header, 1).ok()?;
    let mut chars = header.chars;
    if chars.is_empty() {
        return None;
    }
    chars.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut lines: Vec<Vec<(f64, f64, f64, String)>> = Vec::new();
    for item in chars {
        match lines.last_mut() {
            Some(line) if (line[0].0 - item.0).abs() <= 3.0 => line.push(item),
            _ => lines.push(vec![item]),
        }
    }
    let date_line = lines.iter().find(|line| {
        let text: String = line.iter().map(|item| item.3.as_str()).collect();
        (text.contains('年') && text.contains('月') && text.contains('日')) || text.contains("星期")
    });
    let mut line: Vec<(f64, f64, f64, String)> = match date_line {
        Some(line) => line.clone(),
        None => {
            let top_y = lines.first()?.first()?.0;
            lines
                .iter()
                .flatten()
                .filter(|item| item.0 >= top_y - 15.0)
                .cloned()
                .collect()
        }
    };
    line.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
    let mut entries: Vec<(f64, f64, String)> = Vec::new(); // x、结束 x、文字
    for (_, x, end_x, text) in &line {
        match entries.last_mut() {
            Some((_, last_end, token)) if (*x - *last_end).abs() <= 20.0 => {
                token.push_str(text);
                *last_end = *end_x;
            }
            _ => entries.push((*x, *end_x, text.clone())),
        }
    }
    let mut kept: Vec<String> = Vec::new();
    let mut has_date = false;
    let mut has_number = false;
    let mut duty_x: Option<f64> = None;
    for (x, _, text) in &entries {
        if !text.is_empty()
            && text.chars().count() <= 4
            && text.chars().all(|c| c.is_ascii_digit())
        {
            has_number = true;
            continue;
        }
        if text.contains('年')
            || text.contains('月')
            || text.contains('日')
            || text.contains("星期")
        {
            has_date = true;
            continue;
        }
        if text.contains("责任编辑") {
            duty_x = Some(*x);
            continue;
        }
        if let Some(duty) = duty_x {
            if *x >= duty && *x - duty < 60.0 {
                continue;
            }
        }
        let lower = text.to_lowercase();
        if lower.contains("mail")
            || lower.contains('@')
            || lower.contains(".com")
            || lower.contains("http")
        {
            continue;
        }
        if text == "E" || text == "－" || text == "-" {
            continue;
        }
        if text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
            || WORKER_PUNCT.contains(text.as_str())
        {
            kept.push(text.clone());
        }
    }
    let label = kept.concat();
    if label.is_empty()
        || label.chars().count() > 14
        || !(has_date || has_number)
        || label.chars().any(|c| "，。！？；".contains(c))
    {
        return None;
    }
    Some(label)
}

async fn sxqnb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!("https://www.sxqnb.com.cn/paperdata/sxqnb/{stamp}/edition_{{page02}}.jpg"),
    )
    .await
}

async fn gjdb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(client, &format!("https://paper.gjnews.cn/gjdb/{stamp}/gjdb{stamp}{{page02}}.pdf")).await
}

async fn fzshb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(client, &format!("https://szb.fzshb.cn/fzshb/{stamp}/{{page02}}.pdf")).await
}

async fn xjrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let mut pages = Vec::new();
    for number in 1..=100u32 {
        let url = format!("http://xjrb.ts.cn/xjrb/{stamp}/{number}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            break;
        };
        let base = Url::parse(&url)?;
        let image = html
            .split("src=\"")
            .skip(1)
            .map(|chunk| &chunk[..chunk.find('"').unwrap_or(0)])
            .find(|src| src.starts_with("LA") && src.ends_with(".jpg"))
            .and_then(|src| base.join(src).ok());
        let Some(image) = image else {
            break;
        };
        pages.push(PdfLink {
            url: image,
            section_title: format!("第{number:02}版"),
            news_titles: content_titles(&html)?,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn ht_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let Some(html) = fetch_html(client, "https://epaper.hindustantimes.com/").await? else {
        return Ok(None);
    };
    let Some(pages_start) = html.find("\"pages\":[") else {
        return Ok(None);
    };
    let region = &html[pages_start + "\"pages\":[".len()..];
    // 找到 pages 数组的结尾（跳过字符串内容）
    let mut depth = 1i32;
    let mut in_string = false;
    let mut escaped = false;
    let mut region_end = region.len();
    for (index, byte) in region.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        region_end = index;
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    let mut entries: Vec<(u64, String, String)> = Vec::new();
    let mut rest = &region[..region_end];
    while let Some(position) = rest.find("\"id\":\"") {
        rest = &rest[position + "\"id\":\"".len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let id = &rest[..end];
        rest = &rest[end..];
        let number = rest
            .find("\"pageNumber\":")
            .and_then(|position| {
                rest[position + "\"pageNumber\":".len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .ok()
            });
        let name = rest.find("\"pageName\":\"").and_then(|position| {
            let label = &rest[position + "\"pageName\":\"".len()..];
            label.find('"').map(|end| label[..end].to_owned())
        });
        if let (Some(number), Some(name)) = (number, name) {
            if !entries.iter().any(|(existing, _, _)| *existing == number) {
                entries.push((number, id.to_owned(), name));
            }
        }
    }
    let Some(first) = entries.first() else {
        return Ok(None);
    };
    if !first.1.ends_with(&stamp) {
        return Ok(None);
    }
    let page_image = html
        .split('"')
        .find(|chunk| {
            chunk.starts_with("https://epaper.hindustantimes.com/ep-img/") && chunk.contains("_p.webp")
        })
        .unwrap_or("");
    let Some(position) = page_image.find("/pages/") else {
        return Ok(None);
    };
    let edition_start = position + "/pages/".len();
    let Some(edition_end) = page_image[edition_start..].find('/') else {
        return Ok(None);
    };
    let prefix = &page_image[..edition_start + edition_end + 1];
    entries.sort();
    let pages: Vec<PdfLink> = entries
        .into_iter()
        .map(|(number, id, name)| PdfLink {
            url: Url::parse(&format!("{prefix}{id}_p.webp")).expect("valid page url"),
            section_title: if name.is_empty() { format!("第{number:02}版") } else { format!("{number:02} {name}") },
            news_titles: Vec::new(),
        })
        .collect();
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn ttindia_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let mut pages = Vec::new();
    for number in 1..=100u32 {
        let url = format!("https://epaper.telegraphindia.com/calcutta-edition/29/{day}/page-{number}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            break;
        };
        let image = html.split('"').find(|chunk| {
            chunk.starts_with("https://assets-abp.ttef.in/ttlive/")
                && chunk.ends_with(".png")
                && !chunk.contains("/thumbs/")
        });
        let Some(image) = image else {
            break;
        };
        let title = html
            .find("| ")
            .map(|position| {
                let rest = &html[position + 2..];
                let end = rest.find(" - ").or_else(|| rest.find('<')).unwrap_or(rest.len());
                let label = rest[..end].trim();
                if label.is_empty() {
                    format!("第{number:02}版")
                } else {
                    format!("{number:02} {label}")
                }
            })
            .unwrap_or_else(|| format!("第{number:02}版"));
        pages.push(PdfLink {
            url: Url::parse(image)?,
            section_title: title,
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn scfzb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!("https://dzb.scfzbs.com/paperdata/scfzb/{stamp}/page_{{page02}}.jpg"),
    )
    .await
}

/// xpaper 数字报刊系统：首页列出当天各版 PDF，按出现顺序编号。
async fn xpaper_pages(client: &Client, date: NaiveDate, origin: &str) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let Some(html) = fetch_html(client, origin).await? else {
        return Ok(None);
    };
    let base = Url::parse(origin)?;
    let needle = format!("/upload/xpaper/{day}/");
    let mut pages = Vec::new();
    let mut seen = HashSet::new();
    for chunk in html.split("href=\"").skip(1) {
        let Some(end) = chunk.find('"') else {
            continue;
        };
        let raw = &chunk[..end];
        if !raw.contains(&needle) || !raw.to_ascii_lowercase().ends_with(".pdf") {
            continue;
        }
        let Ok(url) = base.join(raw) else {
            continue;
        };
        if !seen.insert(url.to_string()) {
            continue;
        }
        pages.push(PdfLink {
            url,
            section_title: format!("第{:02}版", pages.len() + 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn bzrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(client, &format!("https://paper.bzrb.net/bzrb/{stamp}//{{page02}}.pdf")).await
}

async fn gdkjb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(client, &format!("https://cdn.gdkjb.com/epaper/kejibao/{stamp}/{{page}}_Print.pdf")).await
}

async fn xinmin_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let ymd = date.format("%Y-%m-%d").to_string();
    let mmdd = date.format("%m%d").to_string();
    let mut pages = Vec::new();
    for number in 1..=100u32 {
        let url = format!("https://paper.xinmin.cn/html/xmwb/{ymd}/{number}/");
        let Some(html) = fetch_html(client, &url).await? else {
            break;
        };
        let needle = format!("//img1.xinmin.cn/xmwb/{ymd}/{number}{mmdd}.pdf");
        if !html.contains(&needle) {
            break;
        }
        let marker = format!("第{number}版");
        let section_title = match html.find(&marker) {
            Some(position) => {
                let rest = &html[position + marker.len()..];
                let label: String = rest
                    .trim_start_matches([':', '：'])
                    .chars()
                    .take_while(|c| !matches!(c, '<' | '"' | '>'))
                    .collect();
                let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
                if label.is_empty() {
                    format!("第{number:02}版")
                } else {
                    format!("{number:02} {label}")
                }
            }
            None => format!("第{number:02}版"),
        };
        pages.push(PdfLink {
            url: Url::parse(&format!("https:{needle}"))?,
            section_title,
            news_titles: content_titles(&html)?,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

fn expand_page_template(template: &str, number: u32) -> String {
    template
        .replace("{page}", &number.to_string())
        .replace("{page02}", &format!("{number:02}"))
        .replace("{page03}", &format!("{number:03}"))
}

/// 逐版探测：从第 1 版起，连续缺版（或非 200）时结束。
async fn probe_pages(client: &Client, template: &str) -> Result<Option<Vec<PdfLink>>> {
    probe_pages_with(client, template, 2).await
}

async fn probe_pages_with(client: &Client, template: &str, max_misses: u32) -> Result<Option<Vec<PdfLink>>> {
    let mut pages = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = expand_page_template(template, number);
        let response = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_resource = content_type.starts_with("image/") || content_type.contains("pdf");
        if !response.status().is_success() || (!content_type.is_empty() && !is_resource) {
            misses += 1;
            if misses >= max_misses || number == 1 {
                break;
            }
            continue;
        }
        misses = 0;
        pages.push(PdfLink {
            url: Url::parse(&url)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn guangxi_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!("https://ssw.gxrb.com.cn/newspaper/epaper/gxrb/{day}/{{page03}}/gxrb{stamp}{{page03}}.pdf"),
    )
    .await
}

async fn jjsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages_with(client, &format!("https://jjsb.cet.com.cn/zgjjsb/{stamp}/A{{page02}}.pdf"), 4).await
}

async fn zjrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!("https://zjrb.jrzjapp.cn/resfile/{day}/{{page02}}/ZJRB{stamp}{{page02}}.pdf"),
    )
    .await
}

async fn taianrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!(
            "http://222.132.157.151:9988/page/1/{}-{:02}/{:02}/{{page02}}/{stamp}{{page02}}_pdf.pdf",
            date.format("%Y"),
            date.month(),
            date.day()
        ),
    )
    .await
}

async fn bjmtgnews_pages(client: &Client, _date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    probe_pages(client, "https://www.bjmtgnews.com/uploads/paper/2050/pdf/A{page}.pdf").await
}

async fn jydb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let api = format!(
        "https://jydb.scedumedia.com/DocumentElectronic/api.aspx?action=SelectDate&Date={day}"
    );
    let response = client
        .post(&api)
        .header(reqwest::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body("{}")
        .send()
        .await
        .with_context(|| format!("requesting {api}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&response.text().await?)?;
    let Some(issue) = data.get("d").and_then(Value::as_str) else {
        return Ok(None);
    };
    let page_url = format!("https://jydb.scedumedia.com/DocumentElectronic/{issue}.html");
    let Some(html) = fetch_html(client, &page_url).await? else {
        return Ok(None);
    };
    let mut pdfs: Vec<Url> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("https://w.scedumedia.com/DocumentPic/") {
        rest = &rest[position..];
        let end = rest
            .find(|c: char| c == '"' || c.is_whitespace())
            .unwrap_or(rest.len());
        let candidate = &rest[..end];
        if candidate.to_ascii_lowercase().ends_with(".pdf") {
            if let Ok(parsed) = Url::parse(candidate) {
                if !pdfs.contains(&parsed) {
                    pdfs.push(parsed);
                }
            }
        }
        rest = &rest[end..];
    }
    Ok(if pdfs.is_empty() {
        None
    } else {
        Some(
            pdfs.into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

async fn zgxfz_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!("https://zxb.ccn.com.cn/paperdata/zxb/{stamp}/edition_{{page02}}.jpg"),
    )
    .await
}

const RMFYB_BASE: &str = "https://www.rmfyb.com";

fn chinese_date(html: &str) -> Option<NaiveDate> {
    let year_end = html.find('年')?;
    let year: i32 = html[year_end.checked_sub(4)?..year_end].parse().ok()?;
    let after_year = &html[year_end + '年'.len_utf8()..];
    let month_end = after_year.find('月')?;
    let month: u32 = after_year[..month_end].trim().parse().ok()?;
    let after_month = &after_year[month_end + '月'.len_utf8()..];
    let day_end = after_month.find('日')?;
    let day: u32 = after_month[..day_end].trim().parse().ok()?;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn rmfyb_issue_date(html: &str) -> Option<NaiveDate> {
    let start = html.find("operate_data")?;
    chinese_date(&html[start..])
}

async fn rmfyb_issue(client: &Client, date: NaiveDate) -> Result<Option<String>> {
    // 日期入口现在总是 302 到当期，沿「上一期」回溯到指定日期。
    let mut url = Url::parse(&format!(
        "{RMFYB_BASE}/content/{}/node_1.html",
        date.format("%Y%m/%d")
    ))?;
    let Some(mut html) = fetch_browser_html(client, &url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&format!("{RMFYB_BASE}/"))?;
    for _ in 0..40 {
        let Some(issue_date) = rmfyb_issue_date(&html) else {
            return Ok(None);
        };
        if issue_date == date {
            return Ok(Some(html));
        }
        if issue_date < date {
            return Ok(None);
        }
        let Some(position) = html.find("上一期") else {
            return Ok(None);
        };
        let before = &html[..position];
        let Some(href_start) = before.rfind("href=\"") else {
            return Ok(None);
        };
        let rest = &before[href_start + "href=\"".len()..];
        let Some(end) = rest.find('"') else {
            return Ok(None);
        };
        url = base.join(&rest[..end])?;
        let Some(next) = fetch_browser_html(client, &url).await? else {
            return Ok(None);
        };
        html = next;
    }
    Ok(None)
}

async fn rmfyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = rmfyb_issue(client, date).await? else {
        return Ok(None);
    };
    // 版面标题与 PDF 来自右侧「版面目录」，各版文章列表在左侧 bmInfor 中。
    let base = Url::parse(&format!("{RMFYB_BASE}/"))?;
    let mut entries: Vec<(String, Option<Url>, Url)> = Vec::new();
    for block in html.split("<div class=\"directory_item\"").skip(1) {
        let page = block.find("href=\"/content/").and_then(|start| {
            let rest = &block[start + "href=\"".len()..];
            let end = rest.find('"')?;
            base.join(&rest[..end]).ok()
        });
        let title = block.find("title=\"第").and_then(|start| {
            let rest = &block[start + "title=\"".len()..];
            let end = rest.find('"')?;
            Some(rest[..end].to_owned())
        });
        let pdf = block.find("href=\"https://images.183read.cc/").and_then(|start| {
            let rest = &block[start + "href=\"".len()..];
            let end = rest.find('"')?;
            Url::parse(&rest[..end]).ok()
        });
        let Some(pdf) = pdf else {
            continue;
        };
        let (version, name) = title
            .as_deref()
            .and_then(|text| text.strip_prefix('第'))
            .and_then(|text| text.split_once('版'))
            .map(|(version, name)| {
                (
                    version.trim().to_owned(),
                    name.trim_start_matches([':', '：']).trim().to_owned(),
                )
            })
            .unwrap_or_else(|| (format!("{:02}", entries.len() + 1), String::new()));
        let label = [version.as_str(), name.as_str()]
            .iter()
            .map(|part| part.trim())
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        entries.push((label, page, pdf));
    }
    if entries.is_empty() {
        let mut pdfs: Vec<Url> = Vec::new();
        let mut rest = html.as_str();
        while let Some(position) = rest.find("href=\"https://images.183read.cc/") {
            rest = &rest[position + "href=\"".len()..];
            let Some(end) = rest.find('"') else {
                break;
            };
            let candidate = &rest[..end];
            if candidate.to_ascii_lowercase().ends_with(".pdf") {
                if let Ok(url) = Url::parse(candidate) {
                    if !pdfs.contains(&url) {
                        pdfs.push(url);
                    }
                }
            }
            rest = &rest[end..];
        }
        return Ok(if pdfs.is_empty() {
            None
        } else {
            Some(
                pdfs.into_iter()
                    .enumerate()
                    .map(|(index, url)| PdfLink {
                        url,
                        section_title: format!("第{:02}版", index + 1),
                        news_titles: Vec::new(),
                    })
                    .collect(),
            )
        });
    }

    let article_results = join_all(entries.iter().map(|(_, page, _)| {
        let client = client.clone();
        let page = page.clone();
        async move {
            let Some(page) = page else {
                return Vec::new();
            };
            let Ok(Some(html)) = fetch_browser_html(&client, &page).await else {
                return Vec::new();
            };
            let document = Html::parse_document(&html);
            let Ok(selector) = Selector::parse("li[data-src]") else {
                return Vec::new();
            };
            let mut titles = Vec::new();
            for item in document.select(&selector) {
                let Some(src) = item.value().attr("data-src") else {
                    continue;
                };
                if !src.contains("article") {
                    continue;
                }
                let title = item
                    .text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !title.is_empty() && !titles.contains(&title) {
                    titles.push(title);
                }
            }
            titles
        }
    }))
    .await;

    let mut links = Vec::new();
    for ((label, _, pdf), news_titles) in entries.into_iter().zip(article_results) {
        links.push(PdfLink {
            url: pdf,
            section_title: label,
            news_titles,
        });
    }
    Ok(Some(links))
}

async fn cnpharm_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    probe_pages(
        client,
        &format!(
            "https://bk.cnpharm.com/zgyyb/{}/{}/{:02}/{{page02}}.pdf",
            date.format("%Y"),
            date.format("%m"),
            date.day()
        ),
    )
    .await
}

async fn jjckb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let ymd = date.format("%Y%m%d").to_string();
    probe_pages_with(
        client,
        &format!(
            "http://dz.jjckb.cn/www/pages/webpage2009/images/1/{}-{:02}/{:02}/A{{page02}}/{ymd}A{{page02}}_brief.jpg",
            date.format("%Y"),
            date.month(),
            date.day()
        ),
        4,
    )
    .await
}

async fn qxb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let response = client
        .post("http://epaper.zgqxb.com.cn/reader/layout/findBmMenu.do")
        .form(&[("docPubTime", stamp)])
        .send()
        .await
        .context("requesting 中国气象报 版面接口")?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&response.text().await?)?;
    let base = Url::parse("http://epaper.zgqxb.com.cn/")?;
    let mut pages = Vec::new();
    for entry in data.as_array().cloned().unwrap_or_default() {
        let Some(pdf) = entry.get("PDPATH").and_then(Value::as_str) else {
            continue;
        };
        let title = ["BC", "BM"]
            .iter()
            .filter_map(|key| entry.get(*key).and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        pages.push(PdfLink {
            url: base.join(pdf)?,
            section_title: if title.is_empty() { format!("第{:02}版", pages.len() + 1) } else { title },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const JJJCB_BASE: &str = "https://jjjcb.ccdi.gov.cn";
// 该站限制访问频次，即使提高了 --threads，也最多按 3 个并发请求处理。
const JJJCB_MAX_DOWNLOADS: usize = 3;
const JJJCB_REQUEST_DELAY: Duration = Duration::from_secs(3);

type JjjcbCookies = Arc<Mutex<HashMap<String, String>>>;

fn jjjcb_cookies() -> JjjcbCookies {
    Arc::new(Mutex::new(HashMap::new()))
}

fn cookie_header(cookies: &HashMap<String, String>) -> Option<String> {
    if cookies.is_empty() {
        return None;
    }
    // HashMap 的迭代顺序不稳定；排序可使请求头在多次运行间保持可复现。
    let mut pairs: Vec<_> = cookies.iter().collect();
    pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
    Some(
        pairs
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn capture_set_cookies(
    cookies: &mut HashMap<String, String>,
    headers: &reqwest::header::HeaderMap,
) {
    for header in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(header) = header.to_str() else { continue };
        let mut parts = header.split(';');
        let Some(pair) = parts.next() else { continue };
        let Some((name, value)) = pair.split_once('=') else { continue };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }

        // Respect explicit cookie deletion. Keep parsing deliberately limited to
        // the name/value and Max-Age attributes; do not interpret challenge JS.
        let expired = parts.any(|attribute| {
            let Some((key, value)) = attribute.trim().split_once('=') else {
                return false;
            };
            key.trim().eq_ignore_ascii_case("max-age")
                && value.trim().parse::<i64>().is_ok_and(|seconds| seconds <= 0)
        });
        if expired {
            cookies.remove(name);
        } else {
            cookies.insert(name.to_owned(), value.trim().to_owned());
        }
    }
}

fn jjjcb_is_captcha(status: reqwest::StatusCode, body: &[u8], location: Option<&str>) -> bool {
    if location.is_some_and(|value| {
        let lower = value.to_ascii_lowercase();
        lower.contains("captcha") || lower.contains("seccaptcha") || lower.contains("error/cc")
    }) {
        return true;
    }
    let sample = &body[..body.len().min(16 * 1024)];
    let text = String::from_utf8_lossy(sample).to_ascii_lowercase();
    status == reqwest::StatusCode::FORBIDDEN
        || text.contains("seccaptcha")
        || text.contains("haplat")
        || text.contains("滑块验证")
        || text.contains("安全验证")
}

fn jjjcb_check_response(
    url: &str,
    status: reqwest::StatusCode,
    body: &[u8],
    location: Option<&str>,
) -> Result<()> {
    if jjjcb_is_captcha(status, body, location) {
        bail!(
            "{url}: 站点返回安全验证/验证码页面。程序不会尝试绕过 WAF；请在浏览器中按站点提示完成验证后再重试。"
        );
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.as_u16() == 420 {
        bail!("{url}: 站点限流（HTTP {status}），请降低请求频率并稍后重试");
    }
    if status.is_redirection() {
        bail!(
            "{url}: 收到未处理的重定向（HTTP {status}，Location={})",
            location.unwrap_or("<missing>")
        );
    }
    if !status.is_success() {
        bail!("{url}: HTTP 请求失败（{status}）");
    }
    Ok(())
}

/// 获取首页会话 Cookie。
///
/// 某些服务端会先以同 URL 的 302 下发会话 Cookie，再要求客户端携带
/// Cookie 重访首页。这里仅在该响应确实包含 Set-Cookie 时重试一次；
/// 不跟随其他重定向，不执行验证码/WAF 挑战，也不进行无限重试。
async fn jjjcb_refresh_cookies(client: &Client, cookies: &JjjcbCookies) -> Result<()> {
    let url = format!("{JJJCB_BASE}/epaper/");
    let current_url = Url::parse(&url)?;

    for attempt in 0..2 {
        let mut request = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .header(
                reqwest::header::ACCEPT,
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            );
        {
            let jar = cookies.lock().unwrap();
            if let Some(header) = cookie_header(&jar) {
                request = request.header(reqwest::header::COOKIE, header);
            }
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        let status = response.status();
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let has_set_cookie = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .next()
            .is_some();

        // 必须先保存服务端正式下发的 Cookie，再决定是否进行有限重访。
        {
            let mut jar = cookies.lock().unwrap();
            capture_set_cookies(&mut jar, response.headers());
        }

        if status == reqwest::StatusCode::FOUND && attempt == 0 && has_set_cookie {
            if let Some(location_value) = location.as_deref() {
                let next_url = current_url.join(location_value)?;
                if next_url == current_url {
                    // 同 URL 302 + Set-Cookie：带新 Cookie 重访首页一次。
                    drop(response);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    continue;
                }
            }
        }

        let body = response.bytes().await?.to_vec();
        jjjcb_check_response(&url, status, &body, location.as_deref())?;
        if body.is_empty() {
            bail!("{url}: 首页响应为空");
        }
        return Ok(());
    }

    bail!("{url}: 首页会话初始化失败；同 URL 重定向重试次数已用尽")
}

/// 发起单次请求；不自动跟随重定向、不自动重试验证码或限流响应。
async fn jjjcb_request(
    client: &Client,
    cookies: &JjjcbCookies,
    method: reqwest::Method,
    url: &str,
    form: Option<&[(&str, String)]>,
) -> Result<Vec<u8>> {
    let mut request = client
        .request(method, url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT);
    {
        let jar = cookies.lock().unwrap();
        if let Some(header) = cookie_header(&jar) {
            request = request.header(reqwest::header::COOKIE, header);
        }
    }
    if let Some(form) = form {
        request = request.form(form);
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = response.status();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let content_length = response.content_length();
    {
        let mut jar = cookies.lock().unwrap();
        capture_set_cookies(&mut jar, response.headers());
    }
    // 目录和详情接口只应返回小型 JSON；限制响应体，避免异常页面或错误响应占用过多内存。
    const MAX_API_BODY: u64 = 16 * 1024 * 1024;
    if content_length.is_some_and(|length| length > MAX_API_BODY) {
        bail!("{url}: API 响应超过 16 MiB 限制");
    }
    let body = response.bytes().await?.to_vec();
    if body.len() as u64 > MAX_API_BODY {
        bail!("{url}: API 响应超过 16 MiB 限制");
    }
    jjjcb_check_response(url, status, &body, location.as_deref())?;
    Ok(body)
}

struct JjjcbPage {
    link: PdfLink,
    image: Option<Url>,
}

async fn jjjcb_pages(
    client: &Client,
    date: NaiveDate,
    cookies: &JjjcbCookies,
) -> Result<Option<Vec<JjjcbPage>>> {
    jjjcb_refresh_cookies(client, cookies).await?;
    let stamp = date.format("%Y%m%d").to_string();
    let slash = date.format("%Y/%m/%d").to_string();
    let body = jjjcb_request(
        client,
        cookies,
        reqwest::Method::POST,
        &format!("{JJJCB_BASE}/reader/layout/findBmMenu.do"),
        Some(&[("docPubTime", stamp)]),
    )
    .await?;
    // Keep API calls paced as well as PDF downloads to avoid burst traffic.
    tokio::time::sleep(JJJCB_REQUEST_DELAY).await;
    let menu: Value = serde_json::from_slice(&body)
        .context("解析中国纪检监察报版面目录 JSON 失败；响应可能不是预期 API 数据")?;
    let Some(entries) = menu.as_array() else {
        bail!("中国纪检监察报版面目录响应不是 JSON 数组");
    };
    let base = Url::parse(&format!("{JJJCB_BASE}/epaper/"))?;
    let mut rows: Vec<(i64, JjjcbPage)> = Vec::new();
    for entry in entries {
        let Some(pdf) = entry.get("PDPATH").and_then(Value::as_str) else {
            continue;
        };
        let catalog = match entry.get("IRCATELOG") {
            Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
            Some(Value::Number(number)) => number.as_i64().unwrap_or(0),
            _ => 0,
        };
        let title = format!(
            "{:02} {}",
            catalog,
            entry.get("BM").and_then(Value::as_str).unwrap_or("").trim()
        )
        .trim()
        .to_owned();
        let detail_body = jjjcb_request(
            client,
            cookies,
            reqwest::Method::POST,
            &format!("{JJJCB_BASE}/reader/layout/getBmDetail.do"),
            Some(&[("bc", catalog.to_string()), ("docpubtime", slash.clone())]),
        )
        .await?;
        tokio::time::sleep(JJJCB_REQUEST_DELAY).await;
        let detail: Value = serde_json::from_slice(&detail_body)
            .context("解析中国纪检监察报版面详情 JSON 失败")?;
        let mut news_titles = Vec::new();
        if let Some(articles) = detail.as_array() {
            for article in articles {
                let article_title = decode_html_title(
                    article.get("DOCTITLE").and_then(Value::as_str).unwrap_or(""),
                );
                if !article_title.is_empty() && !news_titles.contains(&article_title) {
                    news_titles.push(article_title);
                }
            }
        }
        let pdf_url = base.join(pdf)?;
        if pdf_url.scheme() != "https" || pdf_url.host_str() != base.host_str() {
            bail!("版面目录包含非本站 HTTPS PDF 地址，拒绝下载：{}", pdf_url);
        }
        let image_url = entry
            .get("BM_JPG_URL")
            .and_then(|variants| {
                variants
                    .get("JPPATH_ZT")
                    .or_else(|| variants.get("JPPATH"))
            })
            .or_else(|| entry.get("JPPATH"))
            .and_then(Value::as_str)
            .filter(|image| !image.is_empty())
            .and_then(|image| base.join(image).ok())
            .filter(|url| url.scheme() == "https" && url.host_str() == base.host_str());
        rows.push((
            catalog,
            JjjcbPage {
                link: PdfLink {
                    url: pdf_url,
                    section_title: if title.is_empty() {
                        format!("第{:02}版", rows.len() + 1)
                    } else {
                        title
                    },
                    news_titles,
                },
                image: image_url,
            },
        ));
    }
    rows.sort_by_key(|(catalog, _)| *catalog);
    rows.dedup_by(|left, right| left.0 == right.0);
    Ok(if rows.is_empty() {
        None
    } else {
        Some(rows.into_iter().map(|(_, page)| page).collect())
    })
}

/// 流式下载中国纪检监察报 PDF，避免将整份文件一次性载入内存。
/// 文件先写入 .part，验证 PDF 文件头和 Content-Length 后再原子改名。
async fn jjjcb_download_pdf(
    client: &Client,
    cookies: &JjjcbCookies,
    url: &Url,
    output_path: &Path,
) -> Result<u64> {
    const MAX_PDF_SIZE: u64 = 200 * 1024 * 1024;
    const PDF_MAGIC: &[u8; 5] = b"%PDF-";

    if url.scheme() != "https" || url.host_str() != Some("jjjcb.ccdi.gov.cn") {
        bail!("拒绝下载非本站 HTTPS PDF：{url}");
    }

    let mut request = client
        .get(url.clone())
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header(reqwest::header::ACCEPT, "application/pdf,*/*;q=0.8");
    {
        let jar = cookies.lock().unwrap();
        if let Some(header) = cookie_header(&jar) {
            request = request.header(reqwest::header::COOKIE, header);
        }
    }

    let mut response = request
        .send()
        .await
        .with_context(|| format!("requesting PDF {url}"))?;
    let status = response.status();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let content_length = response.content_length();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    {
        let mut jar = cookies.lock().unwrap();
        capture_set_cookies(&mut jar, response.headers());
    }

    if !status.is_success() {
        let body = response
            .bytes()
            .await
            .unwrap_or_default();
        jjjcb_check_response(url.as_str(), status, &body, location.as_deref())?;
        bail!("{url}: PDF 请求返回非成功状态 {status}");
    }
    if content_type.starts_with("text/html") || content_type.starts_with("application/json") {
        bail!("{url}: PDF 地址返回了非 PDF 内容类型：{content_type}");
    }
    if content_length.is_some_and(|length| length > MAX_PDF_SIZE) {
        bail!("{url}: PDF 超过大小限制（{} MB）", MAX_PDF_SIZE / 1024 / 1024);
    }

    let temp_path = output_path.with_extension("pdf.part");
    if fs::try_exists(&temp_path).await.unwrap_or(false) {
        fs::remove_file(&temp_path).await.with_context(|| {
            format!("removing stale partial file {}", temp_path.display())
        })?;
    }

    let result: Result<u64> = async {
        let file = fs::File::create(&temp_path)
            .await
            .with_context(|| format!("creating {}", temp_path.display()))?;
        let mut writer = BufWriter::with_capacity(DOWNLOAD_WRITE_BUFFER_SIZE, file);
        let mut total = 0u64;
        let mut prefix = Vec::with_capacity(PDF_MAGIC.len());

        while let Some(chunk) = response.chunk().await.context("reading PDF response stream")? {
            if total.saturating_add(chunk.len() as u64) > MAX_PDF_SIZE {
                bail!("{url}: PDF 下载超过大小限制");
            }

            let mut offset = 0;
            if prefix.len() < PDF_MAGIC.len() {
                let needed = PDF_MAGIC.len() - prefix.len();
                let take = needed.min(chunk.len());
                prefix.extend_from_slice(&chunk[..take]);
                offset = take;
                if prefix.len() == PDF_MAGIC.len() {
                    if !prefix.starts_with(PDF_MAGIC) {
                        let sample = String::from_utf8_lossy(&prefix);
                        bail!("{url}: 响应不是 PDF，文件头为 {sample:?}；可能返回了 HTML 或验证页面");
                    }
                    writer.write_all(&prefix).await?;
                    total += prefix.len() as u64;
                }
            }

            if offset < chunk.len() {
                writer.write_all(&chunk[offset..]).await?;
                total += (chunk.len() - offset) as u64;
            }
        }

        if prefix.len() < PDF_MAGIC.len() {
            bail!("{url}: PDF 响应过短，文件头不完整");
        }
        if total == 0 {
            bail!("{url}: PDF 响应为空");
        }
        if content_length.is_some_and(|expected| expected != total) {
            bail!("{url}: PDF 长度不完整，期望 {content_length:?} 字节，实际 {total} 字节");
        }

        writer.flush().await?;
        drop(writer);
        fs::rename(&temp_path, output_path)
            .await
            .with_context(|| format!("renaming {} to {}", temp_path.display(), output_path.display()))?;
        Ok(total)
    }
    .await;

    if result.is_err() {
        let _ = fs::remove_file(&temp_path).await;
    }
    result
}

/// 下载整版图并转换为单页 PDF。WAF 先以同 URL 的 302 下发 Cookie，带新 Cookie 重访一次；
/// 不执行挑战脚本、不跟随其他重定向。
async fn jjjcb_download_image(
    client: &Client,
    cookies: &JjjcbCookies,
    url: &Url,
    output_path: &Path,
) -> Result<u64> {
    if url.scheme() != "https" || url.host_str() != Some("jjjcb.ccdi.gov.cn") {
        bail!("拒绝下载非本站 HTTPS 图片：{url}");
    }
    let mut body = Vec::new();
    let mut content_type = String::new();
    for attempt in 0..2 {
        let mut request = client
            .get(url.clone())
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .header(reqwest::header::ACCEPT, "image/*,*/*;q=0.8");
        {
            let jar = cookies.lock().unwrap();
            if let Some(header) = cookie_header(&jar) {
                request = request.header(reqwest::header::COOKIE, header);
            }
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("requesting image {url}"))?;
        let status = response.status();
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        {
            let mut jar = cookies.lock().unwrap();
            capture_set_cookies(&mut jar, response.headers());
        }
        body = response.bytes().await?.to_vec();
        let same_url_redirect = location
            .as_deref()
            .and_then(|target| url.join(target).ok())
            .is_some_and(|target| target == *url);
        if attempt == 0 && status.is_redirection() && same_url_redirect {
            tokio::time::sleep(Duration::from_millis(300)).await;
            continue;
        }
        jjjcb_check_response(url.as_str(), status, &body, location.as_deref())?;
        break;
    }
    if !body.starts_with(b"\xff\xd8") && !body.starts_with(b"\x89PNG") {
        bail!("{url}: 响应不是图片（Content-Type={content_type}）");
    }
    let pdf = image_to_pdf(&body)?;
    fs::write(output_path, &pdf).await?;
    Ok(pdf.len() as u64)
}

async fn download_and_merge_jjjcb(client: &Client, date: NaiveDate) -> Result<()> {
    println!(
        "中国纪检监察报限制访问频次：下载线程数最多为 {}（当前配置 {}，逐版下载）",
        JJJCB_MAX_DOWNLOADS,
        max_concurrent_downloads()
    );
    println!("Fetching 中国纪检监察报 pages for {}", date.format("%Y-%m-%d"));
    let cookies = jjjcb_cookies();
    let (day, pages) = recent_days("中国纪检监察报", date, |day| {
        let cookies = cookies.clone();
        async move { jjjcb_pages(client, day, &cookies).await }
    }, 14)
    .await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    let downloads = output_dir.join(DOWNLOAD_DIR);
    fs::create_dir_all(&downloads).await?;
    for page in &pages {
        println!("{} {}", page.link.section_title, page.link.url);
    }
    let mut files = Vec::new();
    let mut failed = Vec::new();
    for (index, page) in pages.into_iter().enumerate() {
        let JjjcbPage { link, image } = page;
        let name = link
            .url
            .path_segments()
            .and_then(|segments| segments.last())
            .filter(|name| !name.is_empty())
            .unwrap_or("page.pdf");
        // URL 路径段不直接作为文件名，避免特殊字符或路径分隔符影响本地路径。
        let safe_name: String = name
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') { ch } else { '_' })
            .collect();
        let path = downloads.join(format!("{:02}_{}", index + 1, safe_name));
        let mut source = link.url.clone();
        let mut downloaded = None;
        match jjjcb_download_pdf(client, &cookies, &link.url, &path).await {
            Ok(size) => downloaded = Some(size),
            Err(error) => {
                if image.is_some() {
                    eprintln!("PDF 不可用（{error:#}），改用版面图");
                } else {
                    eprintln!("Failed to download {}: {error:#}", link.url);
                    failed.push(link.section_title.clone());
                }
            }
        }
        if downloaded.is_none() {
            if let Some(image) = &image {
                source = image.clone();
                match jjjcb_download_image(client, &cookies, image, &path).await {
                    Ok(size) => downloaded = Some(size),
                    Err(error) => {
                        eprintln!("Failed to download {}: {error:#}", image);
                        failed.push(link.section_title.clone());
                    }
                }
            }
        }
        if let Some(size) = downloaded {
            println!(
                "Successfully downloaded {} ({} bytes) to {}",
                source,
                size,
                path.display()
            );
            files.push((link.section_title, link.news_titles, path));
        }
        tokio::time::sleep(JJJCB_REQUEST_DELAY).await;
    }
    if files.is_empty() {
        bail!("中国纪检监察报：所有版面下载失败");
    }
    if !failed.is_empty() {
        eprintln!("警告: {} 个版面下载失败：{}", failed.len(), failed.join("、"));
    }
    let output_path = output_dir.join(format!("中国纪检监察报-{}.pdf", day.format("%Y%m%d")));
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

async fn ccrb_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
    suffix: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://epaper.changchunews.cn/{paper}/column/{}/{:02}/col01{suffix}.html",
        date.format("%Y%m"),
        date.day()
    );
    h3_class_pages(client, &url).await
}

/// 方正 h3.h3Class + ul.ulClass 版面页：版名、每版 PDF 与文章标题。
async fn h3_class_pages(client: &Client, url: &str) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = fetch_html(client, url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let heading_selector = Selector::parse("h3.h3Class").expect("valid heading selector");
    let list_selector = Selector::parse("ul.ulClass").expect("valid list selector");
    let link_selector = Selector::parse("li.article-link a").expect("valid link selector");
    let headings: Vec<_> = document.select(&heading_selector).collect();
    let lists: Vec<_> = document.select(&list_selector).collect();
    let mut pages = Vec::new();
    for (heading, list) in headings.iter().zip(lists.iter()) {
        let Some(pdf) = heading.value().attr("data-pdfurl") else {
            continue;
        };
        let Ok(url) = Url::parse(pdf) else {
            continue;
        };
        let text = heading
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        // "01B版：封面" -> "01B 封面"
        let title = match text.split_once("版：") {
            Some((number, name)) => format!("{} {}", number.trim(), name.trim()),
            None => text,
        };
        let mut news_titles = Vec::new();
        for anchor in list.select(&link_selector) {
            let news = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !news.is_empty() && !news_titles.contains(&news) {
                news_titles.push(news);
            }
        }
        pages.push(PdfLink {
            url,
            section_title: title,
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_ccrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "长春日报", |day| ccrb_pages(client, day, "ccrb", "")).await
}

/// 随州日报：col01 页列出全部版面的 PDF 与文章标题。
async fn suizhou_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    h3_class_pages(
        client,
        &format!(
            "https://epaper.suiw.cn/column/{}/{:02}/col01.html",
            date.format("%Y%m"),
            date.day()
        ),
    )
    .await
}

async fn download_and_merge_ccwb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "长春晚报", |day| ccrb_pages(client, day, "ccwb", "B")).await
}

const CDRB_API: &str = "https://epaperprod.cdrb.com.cn/epaper_data_server/api/tourist/article/";

async fn cdrb_json(client: &Client, endpoint: &str, query: &[(&str, String)]) -> Result<Option<Value>> {
    let response = client
        .get(format!("{CDRB_API}{endpoint}"))
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .query(query)
        .send()
        .await
        .with_context(|| format!("requesting {CDRB_API}{endpoint}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let payload: Value = serde_json::from_str(&response.text().await?)?;
    if payload.get("code").and_then(Value::as_i64) != Some(200) {
        return Ok(None);
    }
    Ok(payload.get("data").cloned())
}

async fn cdrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = [
        ("year", date.format("%Y").to_string()),
        ("month", date.format("%m").to_string()),
        ("day", date.format("%d").to_string()),
    ];
    let mut edition_query = base.to_vec();
    edition_query.push(("tel", String::new()));
    let Some(editions) = cdrb_json(client, "findEdition", &edition_query).await? else {
        return Ok(None);
    };
    let mut pages = Vec::new();
    for edition in editions.as_array().cloned().unwrap_or_default() {
        let Some(image) = edition.get("edition_cover").and_then(Value::as_str) else {
            continue;
        };
        let number = edition
            .get("edition_no")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let name = edition
            .get("edition_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let mut article_query = base.to_vec();
        article_query.push(("edition_no", number.clone()));
        article_query.push(("tel", String::new()));
        let articles = cdrb_json(client, "findArticleList", &article_query).await?;
        let mut news_titles = Vec::new();
        for article in articles.as_ref().and_then(Value::as_array).cloned().unwrap_or_default() {
            let title = article
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        let section_title = format!("{number} {name}").trim().to_owned();
        pages.push(PdfLink {
            url: Url::parse(image)?,
            section_title: if section_title.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                section_title
            },
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_cdrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "成都日报", "cdrb", |day| cdrb_pages(client, day)).await
}

const JX_EPAPER_INDEX: &str = "https://jiangxi.jxnews.com.cn/pdf/index.shtml";

// 页面是 GB2312 编码且不依赖中文匹配：只在锚文本里核对 ASCII 日期。
async fn jx_issue_url(
    client: &Client,
    list_url: &str,
    fm_code: Option<&str>,
    date: NaiveDate,
) -> Result<Option<String>> {
    let Some(html) = fetch_html(client, list_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let selector = Selector::parse("a").expect("valid anchor selector");
    let target = date.format("%Y-%m-%d").to_string();
    let anchors: Vec<(String, String)> = document
        .select(&selector)
        .filter_map(|anchor| {
            let href = anchor.value().attr("href")?.to_owned();
            let text = anchor.text().collect::<String>();
            Some((href, text))
        })
        .collect();
    let is_issue = |href: &str| {
        href.contains("/system/") && href.split('?').next().unwrap_or(href).ends_with(".shtml")
    };
    let range_end = match fm_code {
        // 每个报纸区块以“更多>>>>”链接结尾（同一 fm 地址在前面的图片链接也出现一次），
        // 取最后一次出现的位置，再向前找该区块的期次链接。
        Some(code) => match anchors
            .iter()
            .rposition(|(href, _)| href.contains(&format!("/pdf/{code}fm/")))
        {
            Some(position) => position,
            None => anchors.len(),
        },
        None => anchors.len(),
    };
    for (href, text) in anchors[..range_end].iter().rev() {
        if is_issue(href) && text.contains(&target) {
            return Ok(Some(Url::parse(list_url)?.join(href)?.to_string()));
        }
    }
    Ok(None)
}

async fn jx_pages(client: &Client, date: NaiveDate, fm_code: &str) -> Result<Option<Vec<PdfLink>>> {
    let mut url = jx_issue_url(client, JX_EPAPER_INDEX, Some(fm_code), date).await?;
    if url.is_none() {
        let list = format!("https://jiangxi.jxnews.com.cn/pdf/{fm_code}fm/index.shtml");
        url = jx_issue_url(client, &list, None, date).await?;
    }
    let Some(url) = url else {
        return Ok(None);
    };
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let selector = Selector::parse("a").expect("valid anchor selector");
    let mut images: Vec<Url> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.contains("szpt") {
            continue;
        }
        let Ok(image) = Url::parse(&url)?.join(href) else {
            continue;
        };
        if image.path().to_ascii_lowercase().ends_with(".jpg") && !images.contains(&image) {
            images.push(image);
        }
    }
    let pages = images
        .into_iter()
        .enumerate()
        .map(|(index, url)| PdfLink {
            url,
            section_title: format!("第{:02}版", index + 1),
            news_titles: Vec::new(),
        })
        .collect::<Vec<_>>();
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_jndsb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "江南都市报", "jndsb", |day| jx_pages(client, day, "jndsb")).await
}

async fn download_and_merge_jxfzb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "新法治报", "jxfzb", |day| jx_pages(client, day, "xfzb")).await
}

async fn hrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let base = format!("https://harbin.joyhua.cn/hebrb/{stamp}/mhtml/");
    let Some(html) = fetch_html(client, &format!("{base}index.htm")).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let heading_selector = Selector::parse("div.nav-panel-heading").expect("valid heading selector");
    let list_selector = Selector::parse("ul.nav-list-group").expect("valid list selector");
    let link_selector = Selector::parse("a").expect("valid link selector");
    let headings: Vec<_> = document.select(&heading_selector).collect();
    let lists: Vec<_> = document.select(&list_selector).collect();
    let mut pages = Vec::new();
    for (heading, list) in headings.iter().zip(lists.iter()) {
        let text = heading
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some((title, version)) = parse_edition_text(&text) else {
            continue;
        };
        let number = version.parse::<u32>().unwrap_or(0);
        if number == 0 {
            continue;
        }
        // 第 1 版是 index.jpg，第 N 版（N≥2）是 page_{N-1:02d}.jpg。
        let image = if number == 1 {
            "index".to_owned()
        } else {
            format!("page_{:02}", number - 1)
        };
        let mut news_titles = Vec::new();
        for anchor in list.select(&link_selector) {
            let news = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !news.is_empty() && !news_titles.contains(&news) {
                news_titles.push(news);
            }
        }
        pages.push(PdfLink {
            url: Url::parse(&format!("{base}{image}_h.jpg"))?,
            section_title: title,
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_hrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "哈尔滨日报", "hrb", |day| hrb_pages(client, day)).await
}

const JOYHUA_XWB: &str = "https://xwb.joyhua.cn";

/// 新晚报：Joyhua 微报纸，索引页列出各版文章；整版图为 page_{N:02}_h.jpg。
async fn xwb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let base = format!("{JOYHUA_XWB}/xwb/{stamp}/mhtml/");
    let Some(html) = fetch_html(client, &format!("{base}index.htm")).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let heading_selector = Selector::parse("div.nav-panel-heading").expect("valid heading selector");
    let list_selector = Selector::parse("ul.nav-list-group").expect("valid list selector");
    let link_selector = Selector::parse("a").expect("valid link selector");
    let headings: Vec<_> = document.select(&heading_selector).collect();
    let lists: Vec<_> = document.select(&list_selector).collect();
    let mut pages = Vec::new();
    for (heading, list) in headings.iter().zip(lists.iter()) {
        let text = heading
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some((_, version)) = parse_edition_text(&text) else {
            continue;
        };
        let number = version.parse::<u32>().unwrap_or(0);
        if number == 0 {
            continue;
        }
        let mut news_titles = Vec::new();
        for anchor in list.select(&link_selector) {
            let news = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !news.is_empty() && !news_titles.contains(&news) {
                news_titles.push(news);
            }
        }
        pages.push(PdfLink {
            url: Url::parse(&format!("{base}page_{number:02}_h.jpg"))?,
            section_title: text,
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_xwb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "新晚报", "xwb", |day| xwb_pages(client, day)).await
}

const BBT_API: &str = "https://epaperapi.bbtnews.com.cn/api/newspaper";
const BBT_ORIGIN: &str = "https://epaper.bbtnews.com.cn";

/// 北京商报：接口按日期给出各版原版 PDF、版名与整版图。
async fn bbt_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let response = client
        .post(format!("{BBT_API}/getPageNewList"))
        .header(reqwest::header::REFERER, format!("{BBT_ORIGIN}/"))
        .form(&[("id", "0".to_owned()), ("date", date.format("%Y%m%d").to_string())])
        .send()
        .await
        .context("requesting 北京商报 pages")?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let payload: Value = response.json().await.context("parsing 北京商报 pages")?;
    let rows = payload
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut entries: Vec<(u64, PdfLink)> = Vec::new();
    for row in rows {
        let Some(pdf) = row.get("pdf").and_then(Value::as_str) else {
            continue;
        };
        let order = row.get("pageorder").and_then(Value::as_u64).unwrap_or(0);
        let number = row.get("pageno").and_then(Value::as_str).unwrap_or("");
        let name = row.get("pagename").and_then(Value::as_str).unwrap_or("");
        let section_title = match (number.is_empty(), name.is_empty()) {
            (true, true) => "版面".to_owned(),
            (true, false) => name.to_owned(),
            (false, true) => format!("第{number}版"),
            (false, false) => format!("第{number}版 {name}"),
        };
        entries.push((
            order,
            PdfLink {
                url: Url::parse(&format!(
                    "https://epaperapi.bbtnews.com.cn/upload/music/{pdf}"
                ))?,
                section_title,
                news_titles: Vec::new(),
            },
        ));
    }
    entries.sort_by_key(|(order, _)| *order);
    let links: Vec<PdfLink> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 逐版探测 HTML 页面，用 extract 从每版页面取资源 URL。
async fn probe_edition_pages<F, G>(
    client: &Client,
    url_for: F,
    extract: G,
) -> Result<Option<Vec<PdfLink>>>
where
    F: Fn(u32) -> String,
    G: Fn(&str) -> Option<String>,
{
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = url_for(number);
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let Some(resource) = extract(&html) else {
            continue;
        };
        let Ok(url) = Url::parse(&url) else {
            continue;
        };
        let Ok(resource_url) = url.join(&resource) else {
            continue;
        };
        links.push(PdfLink {
            url: resource_url,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 取页面里第一个指向指定标记的 PDF 链接。
fn first_pdf(html: &str, marker: &str) -> Option<String> {
    let mut rest = html;
    while let Some(position) = rest.find("href=\"") {
        let after = &rest[position + 6..];
        let end = after.find('"')?;
        let href = &after[..end];
        if href.to_ascii_lowercase().ends_with(".pdf") && href.contains(marker) {
            return Some(href.to_owned());
        }
        rest = &after[end..];
    }
    None
}

async fn download_and_merge_bbt(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 北京商报 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("北京商报", date, |day| bbt_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("北京商报-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(
        client,
        links,
        &output_dir,
        output_name,
        "bjsb",
        Some("https://epaper.bbtnews.com.cn/"),
    )
    .await
}

/// 吕梁日报/晚报：版面页 l1…lN 互链，每版一个带哈希文件名的 PDF。
async fn luliang_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "https://www.sxllnews.cn/{paper}/pc/col/{}",
        date.format("%Y%m/%d")
    );
    probe_edition_pages(
        client,
        |number| format!("{base}/l{number}.html"),
        |html| first_pdf(html, ""),
    )
    .await
}

async fn download_and_merge_luliang(
    client: &Client,
    date: NaiveDate,
    paper: &str,
    name: &str,
    prefix: &str,
) -> Result<()> {
    download_and_merge_image(client, date, name, prefix, |day| {
        luliang_pages(client, day, paper)
    })
    .await
}

const FY_BASE: &str = "https://epaper.fyxw.com.cn";

/// 阜阳日报/颍州晚报：每版 PDF 为 xml/{paper}/{stamp}/{paper}_{Y}_{M}_{D} {N}.pdf，逐版探测。
async fn fuyang_pages(client: &Client, date: NaiveDate, paper: &str) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let name = format!(
        "{paper}_{}_{}_{}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let mut links = Vec::new();
    for number in 1..=100u32 {
        let url = format!("{FY_BASE}/epaper/xml/{paper}/{stamp}/{name}%20{number}.pdf");
        let response = client
            .get(&url)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let usable = (response.status().is_success()
            || response.status() == reqwest::StatusCode::PARTIAL_CONTENT)
            && content_type.starts_with("application/pdf");
        if !usable {
            break;
        }
        links.push(PdfLink {
            url: Url::parse(&url)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const HSB_BASE: &str = "http://ehsb.hspress.net";

/// 华商报：A 叠版面页列出全天版面；b_page 为缩略图，page 为高清整版图。
async fn hsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let first_url = format!("{HSB_BASE}/shtml/hsb/{stamp}/vA1.shtml");
    let Some(first) = fetch_html(client, &first_url).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let img_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let title_selector =
        Selector::parse("title").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&first);
    let mut editions: Vec<String> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.starts_with("/shtml/hsb/") || !href.ends_with(".shtml") {
            continue;
        }
        if !editions.iter().any(|existing| existing == href) {
            editions.push(href.to_owned());
        }
    }
    let mut links = Vec::new();
    for href in editions {
        let url = format!("{HSB_BASE}{href}");
        let html = if url == first_url {
            first.clone()
        } else {
            match fetch_html(client, &url).await? {
                Some(html) => html,
                None => continue,
            }
        };
        let page_document = Html::parse_document(&html);
        let Some(image) = page_document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("/paperdata/"))
        else {
            continue;
        };
        let title_text = page_document
            .select(&title_selector)
            .next()
            .map(|title| title.text().collect::<String>())
            .unwrap_or_default();
        let section_title = match title_text.find('第') {
            Some(start) => {
                let rest = &title_text[start..];
                let end = rest.find(' ').unwrap_or(rest.len());
                rest[..end].replace(':', " ").trim().to_owned()
            }
            None => format!("第{:02}版", links.len() + 1),
        };
        links.push(PdfLink {
            url: Url::parse(&format!("{HSB_BASE}{}", image.replace("/b_page_", "/page_")))?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const JGSB_BASE: &str = "http://szb.jgsdaily.com:9999/epaper/jgsb/html";

/// 井冈山报：版面索引 boardpicurl.htm 列出各版，整版图为 images/back.jpg。
async fn jgsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "{JGSB_BASE}/{}/{:02}/{:02}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(board) = fetch_gbk(client, &format!("{base}/boardpicurl.htm")).await? else {
        return Ok(None);
    };
    let mut numbers: Vec<u32> = Vec::new();
    for chunk in board.split("/default.htm") {
        let digits: String = chunk
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if let Ok(number) = digits.parse::<u32>() {
            if !numbers.contains(&number) {
                numbers.push(number);
            }
        }
    }
    numbers.sort();
    let mut links = Vec::new();
    for number in numbers {
        links.push(PdfLink {
            url: Url::parse(&format!("{base}/{number:02}/images/back.jpg"))?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const FZRB_BASE: &str = "https://ipaper.zgfznews.com";

/// 抚州日报：静态目录 assets/bz/{stamp}/ 列出各版 jpg 与 _h.pdf，优先 PDF。
async fn fzrb_jx_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!("{FZRB_BASE}/assets/bz/{}/", date.format("%Y%m%d"));
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&html);
    let base = Url::parse(&url)?;
    let mut pdfs: BTreeMap<u32, String> = BTreeMap::new();
    let mut images: BTreeMap<u32, String> = BTreeMap::new();
    for anchor in document.select(&anchor_selector) {
        let Some(name) = anchor.value().attr("href") else {
            continue;
        };
        let Some(rest) = name.strip_prefix("FZRB") else {
            continue;
        };
        let Some((number, _)) = rest.split_once('B') else {
            continue;
        };
        let Ok(number) = number.parse::<u32>() else {
            continue;
        };
        if name.ends_with("_h.pdf") {
            pdfs.entry(number).or_insert_with(|| name.to_owned());
        } else if (name.ends_with(".jpg") || name.ends_with(".jpeg")) && !name.contains("_S.") {
            images.entry(number).or_insert_with(|| name.to_owned());
        }
    }
    let numbers: std::collections::BTreeSet<u32> = pdfs.keys().chain(images.keys()).copied().collect();
    let mut links = Vec::new();
    for number in numbers {
        let Some(resource) = pdfs.get(&number).or_else(|| images.get(&number)) else {
            continue;
        };
        links.push(PdfLink {
            url: base.join(resource)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const XY_NEWS_API: &str = "https://ra.newsxy.com/epaper/getLayouts";

/// 新余日报：getLayouts 接口给出各版版名、整版图和原版 PDF。
async fn xyrb_jx_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "{XY_NEWS_API}?id=1&date={}-{:02}-{:02}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let response = client.get(&url).send().await?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = response.json().await?;
    let layouts = data
        .get("layouts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut pages = Vec::new();
    for layout in layouts {
        let pdf = layout
            .get("extField")
            .and_then(|ext| ext.get("pdfUrl"))
            .and_then(Value::as_str);
        let image = layout.get("imageUrl").and_then(Value::as_str);
        let Some(resource) = pdf.or(image) else {
            continue;
        };
        let raw = layout
            .get("layoutName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let section_title = parse_edition_text(&raw)
            .map(|(title, _)| title)
            .unwrap_or(raw);
        pages.push(PdfLink {
            url: Url::parse(resource)?,
            section_title: if section_title.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                section_title
            },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

/// 九江日报：日期页列出各版，PDF 按 JJRB_{stamp}_{版}_{版}C.files/…pdf 命名。
async fn jjrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!(
        "https://jjrb.jjxw.cn/publish/jjrb146/html/{}/index.html",
        date.format("%Y-%m/%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let mut pages: Vec<PdfLink> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for chunk in html.split("第A").skip(1) {
        let Some((number, rest)) = chunk.split_once('版') else {
            continue;
        };
        let code = format!("A{number}");
        if !seen.insert(code.clone()) {
            continue;
        }
        let name = rest
            .split(['<', '"', '\n'])
            .next()
            .unwrap_or("")
            .trim_start_matches(['：', ':', ' '])
            .trim();
        let is_issue_number = name
            .strip_prefix('第')
            .and_then(|rest| rest.strip_suffix('期'))
            .is_some_and(|inner| !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()));
        let name = if is_issue_number { "" } else { name };
        let pdf = format!(
            "https://jjrb.jjxw.cn/package/1/{stamp}//{stamp}/JJRB_{stamp}_{code}_{code}C.files/JJRB_{stamp}_{code}_{code}C.pdf"
        );
        pages.push(PdfLink {
            url: Url::parse(&pdf)?,
            section_title: if name.is_empty() {
                format!("第{code}版")
            } else {
                format!("第{code}版 {name}")
            },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const HS_API: &str = "http://szb.yiitai.com/api";

/// 衡水日报/晚报：接口给出各版 PDF、版名与文章标题。
async fn hengshui_pages(
    client: &Client,
    date: NaiveDate,
    access: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let date_text = date.format("%Y-%m-%d").to_string();
    let response = client
        .get(format!("{HS_API}/tablePageController/getTablePageList"))
        .query(&[("pageDate", date_text.as_str()), ("accessName", access)])
        .send()
        .await
        .context("requesting 衡水日报 pages")?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = response.json().await.context("parsing 衡水日报 pages")?;
    let rows = data
        .get("list")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if rows.is_empty() {
        return Ok(None);
    }
    let mut links = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let number = index + 1;
        let directory = format!(
            "http://szb.yiitai.com/upload/{access}/{access}/{}/{:02}/{:02}/{number:02}",
            date.format("%Y"),
            date.month(),
            date.day()
        );
        let pdf_name = row.get("pdfFile").and_then(Value::as_str).unwrap_or("").trim();
        let resource = if pdf_name.is_empty() {
            format!(
                "{directory}/{}",
                row.get("originalFile").and_then(Value::as_str).unwrap_or("")
            )
        } else {
            format!("{directory}/{pdf_name}")
        };
        let news_response = client
            .get(format!("{HS_API}/tableNewsController/getTableNewsList"))
            .query(&[
                ("ids", row.get("id").and_then(Value::as_str).unwrap_or("")),
                ("accessName", access),
            ])
            .send()
            .await?;
        let news: Value = news_response.json().await.unwrap_or(Value::Null);
        let mut news_titles = Vec::new();
        for item in news.get("list").and_then(Value::as_array).into_iter().flatten() {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        let name = row.get("pageName").and_then(Value::as_str).unwrap_or("").trim();
        let section_title = if name.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("{number:02} {name}")
        };
        links.push(PdfLink {
            url: Url::parse(&resource)?,
            section_title,
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 从页面文本里收集 “第N版：版名”。
fn edition_names(html: &str) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    let mut rest = html;
    while let Some(position) = rest.find('第') {
        let after = &rest[position + '第'.len_utf8()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(number) = digits.parse::<u32>() {
            if let Some(tail) = after[digits.len()..].strip_prefix('版') {
                let name = tail
                    .trim_start_matches(['：', ':', ' '])
                    .split(['<', '\n'])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !name.is_empty() {
                    names.entry(number).or_insert_with(|| name.to_owned());
                }
            }
        }
        rest = after;
    }
    names
}

const LUOYANG_BASE: &str = "https://lyrb.lyd.com.cn";

/// 洛阳日报：period.xml 确认日期；PDF 为 images2/1/{ym}/{dd}/{NNN}/{stamp}{NNN}_pdf.pdf。
async fn luoyang_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let ym = date.format("%Y-%m").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    let date_text = date.format("%Y-%m-%d").to_string();
    let Some(xml) = fetch_html(client, &format!("{LUOYANG_BASE}/html2/{ym}/period.xml")).await? else {
        return Ok(None);
    };
    let exists = xml
        .split("<period ")
        .skip(1)
        .any(|block| xml_tag_text(block, "period_name").as_deref() == Some(date_text.as_str()));
    if !exists {
        return Ok(None);
    }
    let mut names = HashMap::new();
    let node_url = format!("{LUOYANG_BASE}/html2/{ym}/{:02}/node_3.htm", date.day());
    if let Ok(Some(html)) = fetch_html(client, &node_url).await {
        names = edition_names(&html);
    }
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let pdf = format!(
            "{LUOYANG_BASE}/images2/1/{ym}/{:02}/{number:03}/{stamp}{number:03}_pdf.pdf",
            date.day()
        );
        let response = client
            .get(&pdf)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await
            .with_context(|| format!("requesting {pdf}"))?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let usable = (response.status().is_success()
            || response.status() == reqwest::StatusCode::PARTIAL_CONTENT)
            && content_type.starts_with("application/pdf");
        if !usable {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        }
        misses = 0;
        let mut section_title = format!("第{number:03}版");
        if let Some(name) = names.get(&number) {
            section_title.push(' ');
            section_title.push_str(name);
        }
        links.push(PdfLink {
            url: Url::parse(&pdf)?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 益阳日报：日期页列出各版，整版图为 page_A{NN}.jpg。
async fn yiyang_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("https://epaper.yyrb.cn/{}", date.format("%Y%m%d"));
    let Some(html) = fetch_html(client, &format!("{base}/")).await? else {
        return Ok(None);
    };
    let mut numbers: Vec<u32> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find('A') {
        let after = &rest[position + 1..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.len() == 2 && after[digits.len()..].starts_with(".html") {
            if let Ok(number) = digits.parse::<u32>() {
                if !numbers.contains(&number) {
                    numbers.push(number);
                }
            }
        }
        rest = after;
    }
    numbers.sort();
    let mut links = Vec::new();
    for number in numbers {
        links.push(PdfLink {
            url: Url::parse(&format!("{base}/page_A{number:02}.jpg"))?,
            section_title: format!("第A{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const QQHR_API: &str = "https://kanqi.qqhrnews.com/press/api";

/// 齐齐哈尔日报/鹤城晚报：getPageMobile 接口按日期给出各版整版图。
async fn qqhr_pages(
    client: &Client,
    date: NaiveDate,
    press_id: u32,
) -> Result<Option<Vec<PdfLink>>> {
    let date_text = date.format("%Y-%m-%d").to_string();
    let response = client
        .get(format!("{QQHR_API}/getPageMobile"))
        .query(&[
            ("press_id", press_id.to_string()),
            ("periods", date_text.clone()),
        ])
        .send()
        .await
        .context("requesting 齐齐哈尔日报 pages")?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let payload: Value = response.json().await.context("parsing 齐齐哈尔日报 pages")?;
    let data = &payload["data"];
    if data["periods"].as_str() != Some(date_text.as_str()) {
        return Ok(None);
    }
    let mut rows = data["page"].as_array().cloned().unwrap_or_default();
    rows.sort_by_key(|row| std::cmp::Reverse(row["sort"].as_u64().unwrap_or(0)));
    let mut links = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let Some(image) = row["all_path"].as_str().or_else(|| row["path"].as_str()) else {
            continue;
        };
        let name = row["name"].as_str().unwrap_or("").trim();
        let digits: String = name
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let number = digits.parse::<u32>().unwrap_or(index as u32 + 1);
        links.push(PdfLink {
            url: Url::parse(image)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 巴彦淖尔日报/晚报：日期索引列出各版，每版页给出 PDF（或整版图）。
async fn bayannaoer_pages(
    client: &Client,
    date: NaiveDate,
    access: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("https://{access}.bynesrmtzx.cn");
    let index = format!("{base}/column/{}/index.html", date.format("%Y%m/%d"));
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let anchor_selector = Selector::parse("a").map_err(|error| anyhow!("{error:?}"))?;
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let document = Html::parse_document(&html);
    let index_url = Url::parse(&index)?;
    let mut editions: Vec<(Url, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.starts_with("col") || !href.ends_with(".html") || !seen.insert(href.to_owned()) {
            continue;
        }
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some(rest) = text.strip_prefix('第') else {
            continue;
        };
        let Some((number, name)) = rest.split_once('版') else {
            continue;
        };
        let Ok(number) = number.parse::<u32>() else {
            continue;
        };
        let name = name.trim();
        let label = if name.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("第{number:02}版 {name}")
        };
        let Ok(url) = index_url.join(href) else {
            continue;
        };
        editions.push((url, label));
    }
    let mut links = Vec::new();
    for (url, label) in editions {
        let Some(page_html) = fetch_html(client, url.as_str()).await? else {
            continue;
        };
        let image = Html::parse_document(&page_html)
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("/pic/") && src.ends_with(".jpg"))
            .map(str::to_owned);
        let Some(resource) = first_pdf(&page_html, "").or(image) else {
            continue;
        };
        let Ok(resource_url) = url.join(&resource) else {
            continue;
        };
        links.push(PdfLink {
            url: resource_url,
            section_title: label,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 郴州日报：版面页按顺序列出各版 PDF。
async fn chenzhou_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://e.czxww.cn/html/{}/node_A01.html",
        date.format("%Y%m/%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let page_url = Url::parse(&url)?;
    let mut pdfs: Vec<Url> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("href=\"") {
        let after = &rest[position + 6..];
        let Some(end) = after.find('"') else {
            break;
        };
        let href = &after[..end];
        if href.to_ascii_lowercase().ends_with(".pdf") {
            if let Ok(found) = page_url.join(href) {
                if !pdfs.contains(&found) {
                    pdfs.push(found);
                }
            }
        }
        rest = &after[end..];
    }
    Ok(if pdfs.is_empty() {
        None
    } else {
        Some(
            pdfs.into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

/// 左江日报：逐版探测 node_N.html，附件 PDF 在 pc/att 下。
async fn zuojiang_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "http://szb.gxcznews.com.cn:8088/pc/column/{}{:02}/{:02}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let Some(href) = first_pdf(&html, "") else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        if let Ok(pdf) = page_url.join(&href) {
            links.push(PdfLink {
                url: pdf,
                section_title: format!("第{number:02}版"),
                news_titles: Vec::new(),
            });
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 泸州日报/川江都市报：逐版探测，每版一张整版图（jpg.1/.2 去掉后缀）。
async fn luzhou_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("https://lzby.lzep.cn/{paper}/{}", date.format("%Y%m/%d"));
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let marker = format!("/{paper}/");
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains(&marker))
        else {
            continue;
        };
        let trimmed = image
            .strip_suffix(".1")
            .or_else(|| image.strip_suffix(".2"))
            .unwrap_or(image);
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url.join(trimmed)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 梅州日报：头版是 node_2，逐版探测，每版一张 _brief 整版图。
async fn mzrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("https://mzrb.meizhou.cn/html/{}", date.format("%Y-%m/%d"));
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 2..=100u32 {
        let url = format!("{base}/node_{number}.htm");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("page/1/") && src.ends_with(".jpg"))
        else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url.join(image)?,
            section_title: format!("第{:02}版", number - 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 内江日报：逐版探测，每版一张整版图（jpg.1/.2 去掉后缀）。
async fn neijiang_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("http://epaper.scnjnews.com/pc/{}", date.format("%Y%m/%d"));
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.ends_with(".jpg.1") || src.ends_with(".jpg.2"))
        else {
            continue;
        };
        let image = image
            .strip_suffix(".1")
            .or_else(|| image.strip_suffix(".2"))
            .unwrap_or(image);
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url.join(image)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 临沧日报：逐版探测 colNN.html，每版一张整版图。
async fn lincang_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("http://www.lcdaily.cn/pc/html/{}", date.format("%Y%m/%d"));
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/col{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("lincangnews.cn/pc/pic/") && src.ends_with(".jpg"))
        else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url.join(image)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

fn xml_tag_text(text: &str, tag: &str) -> Option<String> {
    let start = text.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = text[start..].find(&format!("</{tag}>"))? + start;
    Some(text[start..end].trim().to_owned())
}

const VOC_BASE: &str = "https://epaper.voc.com.cn";

/// 湖南日报系子报：period.xml 给出日期→头版 node，版面页列出各版。
/// 每版优先取 images/{ym}/{dd}/{版}/{stamp}{版}_pdf.pdf，不存在时用 _brief.jpg。
async fn voc_pages(client: &Client, date: NaiveDate, paper: &str) -> Result<Option<Vec<PdfLink>>> {
    let ym = date.format("%Y-%m").to_string();
    let day = date.format("%d").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    let date_text = date.format("%Y-%m-%d").to_string();
    let period_url = format!("{VOC_BASE}/{paper}/html/{ym}/period.xml");
    let Some(xml) = fetch_html(client, &period_url).await? else {
        return Ok(None);
    };
    let mut front = None;
    for block in xml.split("<period ").skip(1) {
        if xml_tag_text(block, "period_name").as_deref() == Some(date_text.as_str()) {
            front = xml_tag_text(block, "front_page");
            break;
        }
    }
    let Some(front) = front else {
        return Ok(None);
    };
    let node_url = format!("{VOC_BASE}/{paper}/html/{ym}/{day}/{front}");
    let Some(html) = fetch_html(client, &node_url).await? else {
        return Ok(None);
    };
    let anchor_selector = Selector::parse("a").map_err(|error| anyhow!("{error:?}"))?;
    let document = Html::parse_document(&html);
    let mut editions: Vec<(String, String)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.contains("node_") {
            continue;
        }
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some(rest) = text.strip_prefix('第') else {
            continue;
        };
        let Some((number, name)) = rest.split_once('版') else {
            continue;
        };
        if editions.iter().any(|(existing, _)| existing == number) {
            continue;
        }
        let name = name.trim_start_matches(['：', ':', ' ']).trim();
        let label = if name.is_empty() {
            format!("第{number}版")
        } else {
            format!("第{number}版 {name}")
        };
        editions.push((number.to_owned(), label));
    }
    let mut links = Vec::new();
    for (number, label) in editions {
        let pdf = format!("{VOC_BASE}/{paper}/images/{ym}/{day}/{number}/{stamp}{number}_pdf.pdf");
        let response = client
            .get(&pdf)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await
            .with_context(|| format!("requesting {pdf}"))?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let usable = (response.status().is_success()
            || response.status() == reqwest::StatusCode::PARTIAL_CONTENT)
            && content_type.starts_with("application/pdf");
        let resource = if usable {
            pdf
        } else {
            format!("{VOC_BASE}/{paper}/images/{ym}/{day}/{number}/{stamp}{number}_brief.jpg")
        };
        links.push(PdfLink {
            url: Url::parse(&resource)?,
            section_title: label,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const VOC_PAPERS: &[(&str, &str, &str)] = &[
    ("fzrb_hn", "湖南法治报", "fzzb"),
    ("dxcb", "大湘菜报", "dxcb"),
    ("dzwsb", "大众卫生报", "dzwsb"),
    ("kjxb", "科教新报", "kjxb"),
    ("voc", "三湘都市报", "sxdsb"),
    ("wcb", "文萃报", "wcb"),
];

async fn download_and_merge_voc(
    client: &Client,
    date: NaiveDate,
    code: &str,
    name: &str,
    paper: &str,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links_days(name, date, |day| voc_pages(client, day, paper), 45).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, code, None).await
}

/// 永州日报：日期页 Qpaper.html 按版面顺序列出整版图（mappaper_image）。
async fn yongzhou_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "http://paper.0746news.com/Html/{}-{:02}-{:02}/Qpaper.html",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let document = Html::parse_document(&html);
    let base = Url::parse(&url)?;
    let mut links = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for img in document.select(&img_selector) {
        let Some(src) = img.value().attr("src") else {
            continue;
        };
        let Some(title) = img.value().attr("title") else {
            continue;
        };
        if !title.starts_with('第') || !title.contains('版') {
            continue;
        }
        let Ok(image) = base.join(src) else {
            continue;
        };
        if !seen.insert(image.to_string()) {
            continue;
        }
        let name = title
            .split_once('版')
            .map(|(_, rest)| rest.trim_start_matches(['：', ':']).trim())
            .unwrap_or("");
        let section_title = if name.is_empty() {
            format!("第{:02}版", links.len() + 1)
        } else {
            format!("第{:02}版 {name}", links.len() + 1)
        };
        links.push(PdfLink {
            url: image,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 黔东南日报：逐版探测 lNN.html，每版一个 PDF。
async fn qdnrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "http://dzb.qdnrbs.cn/szb/pc/{}{:02}/{:02}",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    probe_edition_pages(
        client,
        |number| format!("{base}/l{number:02}.html"),
        |html| first_pdf(html, ""),
    )
    .await
}

/// 果洛报：版面页按顺序列出全天整版图。
async fn guoluo_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "http://epaper.glzrmtzx.cn/app_epaper/{}-{:02}/{:02}/node_1.html",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let document = Html::parse_document(&html);
    let page_url = Url::parse(&url)?;
    let mut images: Vec<Url> = Vec::new();
    for img in document.select(&img_selector) {
        let Some(src) = img.value().attr("src") else {
            continue;
        };
        if !src.ends_with(".jpg") {
            continue;
        }
        if let Ok(url) = page_url.join(src) {
            if !images.contains(&url) {
                images.push(url);
            }
        }
    }
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

/// 亳州晚报：头版是 node_2，逐版探测，每版一张整版图。
async fn bzb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "http://szb.bozhou.cn/bzb/html/{}-{}/{}",
        date.format("%Y"),
        date.format("%m"),
        date.format("%d")
    );
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 2..=100u32 {
        let url = format!("{base}/node_{number}.htm");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("/page/1/") && src.ends_with(".jpg"))
        else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url.join(image)?,
            section_title: format!("第{:02}版", number - 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 德宏团结报：版面页按顺序列出全天整版图。
async fn dhtjb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!("http://www.dhtjb.com/content/{}/col01.html", date.format("%Y%m/%d"));
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let page_url = Url::parse(&url)?;
    let mut images: Vec<Url> = Vec::new();
    // 整版图地址出现在页面脚本里而不一定是 <img>，直接扫描文本。
    let mut rest = html.as_str();
    while let Some(position) = rest.find("https://www.dhtjb.cn/pic/") {
        let candidate = &rest[position..];
        let end = candidate
            .find(|c: char| matches!(c, '"' | '\'' | ' ' | '<' | '>'))
            .unwrap_or(candidate.len());
        let src = &candidate[..end];
        if !src.ends_with("_l.jpg") {
            if let Ok(image) = page_url.join(src) {
                if !images.contains(&image) {
                    images.push(image);
                }
            }
        }
        rest = &candidate[end..];
    }
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

const ZGM_BASE: &str = "http://pdf.zgm.cn";

/// 自贡日报：pdf.php 接口给出各版 PDF。
async fn zigong_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let response = client
        .get(format!("{ZGM_BASE}/pdf.php"))
        .query(&[("date", stamp.as_str())])
        .send()
        .await
        .context("requesting 自贡日报 pages")?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = response.json().await.context("parsing 自贡日报 pages")?;
    let Some(rows) = data.as_array() else {
        return Ok(None);
    };
    let mut links = Vec::new();
    for row in rows {
        let Some(file) = row.get("file").and_then(Value::as_str) else {
            continue;
        };
        let title = row.get("title").and_then(Value::as_str).unwrap_or("").trim();
        let section_title = if title.is_empty() {
            format!("第{:02}版", links.len() + 1)
        } else {
            title.to_owned()
        };
        links.push(PdfLink {
            url: Url::parse(&format!("{ZGM_BASE}/data/{}/{stamp}/{file}", date.format("%Y")))?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 咸阳日报：版面页按顺序列出全天整版图（page_NN.jpg）。
async fn xianyang_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://epaper.sxxynews.com.cn/xyrb/{}/html/index.htm",
        date.format("%Y%m%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let page_url = Url::parse(&url)?;
    let mut images: Vec<Url> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("page_") {
        let candidate = &rest[position..];
        let end = candidate.find('"').unwrap_or(candidate.len());
        let src = &candidate[..end];
        if src.ends_with(".jpg") {
            if let Ok(image) = page_url.join(src) {
                if !images.contains(&image) {
                    images.push(image);
                }
            }
        }
        rest = &candidate[end..];
    }
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

/// 中卫日报：版面页按顺序列出全天整版图（_s 为缩略图）。
async fn zhongwei_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://zwrb-szb.ytzwapp.cn/pad/column/{}/col1.html",
        date.format("%Y%m/%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let page_url = Url::parse(&url)?;
    let mut images: Vec<Url> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("https://zwrb-szb.ytzwapp.cn/pad/pic/") {
        let candidate = &rest[position..];
        let end = candidate
            .find(|c: char| matches!(c, '"' | '\'' | ' ' | '<' | '>'))
            .unwrap_or(candidate.len());
        let src = &candidate[..end];
        if !src.ends_with("_s.jpg") {
            if let Ok(image) = page_url.join(src) {
                if !images.contains(&image) {
                    images.push(image);
                }
            }
        }
        rest = &candidate[end..];
    }
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

/// 常德日报/晚报：逐版探测 node_A{NN}.html，每版优先 attachment PDF，回退整版图。
async fn changde_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("http://{paper}.cdyee.com/pc/column/{}", date.format("%Y%m/%d"));
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_A{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let page_url = Url::parse(&url)?;
        let pdf = first_pdf(&html, "");
        let image = Html::parse_document(&html)
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("/pic/"))
            .map(str::to_owned);
        let Some(resource) = pdf.or(image) else {
            continue;
        };
        let Ok(resource_url) = page_url.join(&resource) else {
            continue;
        };
        links.push(PdfLink {
            url: resource_url,
            section_title: format!("第A{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 梧州日报：版面页互不链接，逐版探测，每版一张整版图。
async fn wuzhou_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("http://wzrb.wzljl.cn/column/{}", date.format("%Y%m/%d"));
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| {
                src.contains("/pic/") && !src.ends_with("_m.jpg") && !src.ends_with("_s.jpg")
            })
        else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        links.push(PdfLink {
            url: page_url.join(image)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 鄂尔多斯日报：逐版探测；附件 PDF 实际在 rbpaper/pc/attachment 下。
async fn eeds_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "https://nxw.org.cn/paper/ordosnews/rbpaper/pc/layout/{}",
        date.format("%Y%m/%d")
    );
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("{base}/node_{number:02}.html");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let Some(href) = first_pdf(&html, "attachment/") else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        let Ok(pdf_url) = page_url.join(&href) else {
            continue;
        };
        let fixed = pdf_url
            .as_str()
            .replacen("/rbpaper/attachment/", "/rbpaper/pc/attachment/", 1);
        links.push(PdfLink {
            url: Url::parse(&fixed)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 乳业时报：逐版探测 colNN.html，每版一个 PDF。
async fn rysb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!(
        "https://rysb.0471tv.org.cn/column/{}",
        date.format("%Y%m/%d")
    );
    probe_edition_pages(
        client,
        |number| format!("{base}/col{number:02}.html"),
        |html| first_pdf(html, ""),
    )
    .await
}

/// 半岛晨报：整版图按 xml/{stamp}/page_{NN}.jpg 命名，逐版探测。
async fn bdcb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let url = format!("https://ep.bdcb.cn/xml/{stamp}/page_{number:02}.jpg");
        let response = client
            .get(&url)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let usable = (response.status().is_success()
            || response.status() == reqwest::StatusCode::PARTIAL_CONTENT)
            && (content_type.is_empty() || content_type.starts_with("image/"));
        if !usable {
            misses += 1;
            if misses >= 2 || number == 1 {
                break;
            }
            continue;
        }
        misses = 0;
        links.push(PdfLink {
            url: Url::parse(&url)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const CSWB_BASE: &str = "http://www.cswb.cn";

async fn cswb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let index = format!("{CSWB_BASE}/default.php?mod=newspaper&a=gen_one&channel_id=15&publish_date={day}");
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let selector = Selector::parse(r#"a[href*="newspaper_page_id="]"#).expect("valid page selector");
    let mut editions: Vec<(String, String)> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(page_id) = href
            .split("newspaper_page_id=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
        else {
            continue;
        };
        if page_id.is_empty() || page_id == "-1" || editions.iter().any(|(id, _)| id == page_id) {
            continue;
        }
        let label = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if label.is_empty() {
            continue;
        }
        let title = match label.rfind('(') {
            Some(start) => {
                let number = label[start + 1..].trim_end_matches(')').trim();
                match number.parse::<u32>() {
                    Ok(number) => format!("{number:02} {}", label[..start].trim()),
                    Err(_) => label.clone(),
                }
            }
            None => label.clone(),
        };
        editions.push((page_id.to_owned(), title));
    }
    let mut pages = Vec::new();
    for (page_id, title) in editions {
        let page_url = format!(
            "{CSWB_BASE}/default.php?mod=newspaper&a=gen_one&channel_id=15&publish_date={day}&newspaper_page_id={page_id}"
        );
        let mut news_titles = Vec::new();
        if let Some(page_html) = fetch_html(client, &page_url).await? {
            let page_document = Html::parse_document(&page_html);
            let article_selector =
                Selector::parse(r#"a[href*="newspaper_article-detail-"]"#).expect("valid article selector");
            for anchor in page_document.select(&article_selector) {
                let article = anchor
                    .text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !article.is_empty() && !news_titles.contains(&article) {
                    news_titles.push(article);
                }
            }
        }
        pages.push(PdfLink {
            url: Url::parse(&format!(
                "{CSWB_BASE}/default.php?mod=newspaper_page&a=download_newspaper_page_pdf&newspaper_page_id={page_id}"
            ))?,
            section_title: title,
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_changsha_evening(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "长沙晚报", |day| cswb_pages(client, day)).await
}

const WLMQ_BASE: &str = "http://szb.xinjiangnet.com.cn";

async fn fetch_gbk(client: &Client, url: &str) -> Result<Option<String>> {
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let bytes = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .bytes()
        .await?;
    let (text, _, _) = encoding_rs::GBK.decode(&bytes);
    Ok(Some(text.into_owned()))
}

async fn wlmq_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let index_url = format!("{WLMQ_BASE}/Html/szbz/{stamp}/Index.Html");
    let Some(html) = fetch_gbk(client, &index_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let edition_selector = Selector::parse("td.info3 a").expect("valid edition selector");
    let mut editions: Vec<(String, String)> = Vec::new();
    for anchor in document.select(&edition_selector) {
        let label = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some((title, version)) = parse_edition_text(&label) else {
            continue;
        };
        if editions.iter().any(|(existing, _)| *existing == version) {
            continue;
        }
        editions.push((version, title));
    }
    let area_selector = Selector::parse("map area").expect("valid area selector");
    let mut pages = Vec::new();
    for (version, title) in editions {
        let number = version
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .parse::<u32>()
            .unwrap_or(0);
        if number == 0 {
            continue;
        }
        let page_url = if number == 1 {
            index_url.clone()
        } else {
            format!("{WLMQ_BASE}/Html/szbz/{stamp}/szbzA{number:02}.Html")
        };
        let mut news_titles = Vec::new();
        if let Some(page_html) = fetch_gbk(client, &page_url).await? {
            let page_document = Html::parse_document(&page_html);
            for area in page_document.select(&area_selector) {
                let Some(tip) = area.value().attr("tips") else {
                    continue;
                };
                let article = tip.split_whitespace().collect::<Vec<_>>().join(" ");
                if !article.is_empty() && !news_titles.contains(&article) {
                    news_titles.push(article);
                }
            }
        }
        pages.push(PdfLink {
            url: Url::parse(&format!("{WLMQ_BASE}/szbz/{stamp}/page_{number:02}.jpg"))?,
            section_title: title,
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_wulumuqi(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "乌鲁木齐晚报", "wlmqwb", |day| wlmq_pages(client, day)).await
}

const XM_EPAPER_BASE: &str = "https://epaper.xmrb.com";

async fn xm_epaper_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let index = format!(
        "{XM_EPAPER_BASE}/{paper}/pc/col/{}/{:02}/index.html",
        date.format("%Y%m"),
        date.day()
    );
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let selector = Selector::parse("a").expect("valid anchor selector");
    let base = Url::parse(&index)?;
    let mut editions: Vec<(Url, String)> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.contains("node_") {
            continue;
        }
        let Ok(node) = base.join(href) else {
            continue;
        };
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let (version, name) = match text.split_once('版') {
            Some((head, tail)) => (
                head.trim_start_matches("第").trim().to_owned(),
                tail.trim().to_owned(),
            ),
            None => (String::new(), text),
        };
        let title = format!("{version} {name}").trim().to_owned();
        editions.push((node, title));
    }
    let pdf_selector = Selector::parse(r#"a[href$=".pdf"]"#).expect("valid pdf selector");
    let article_selector = Selector::parse(r#"a[href*="con/"]"#).expect("valid article selector");
    let mut pages = Vec::new();
    for (node, title) in editions {
        let Some(node_html) = fetch_html(client, node.as_str()).await? else {
            continue;
        };
        let node_document = Html::parse_document(&node_html);
        let Some(pdf) = node_document.select(&pdf_selector).next() else {
            continue;
        };
        let Some(pdf_href) = pdf.value().attr("href") else {
            continue;
        };
        let Ok(pdf_url) = node.join(pdf_href) else {
            continue;
        };
        let mut news_titles = Vec::new();
        for anchor in node_document.select(&article_selector) {
            let article = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !article.is_empty() && !news_titles.contains(&article) {
                news_titles.push(article);
            }
        }
        pages.push(PdfLink {
            url: pdf_url,
            section_title: if title.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                title
            },
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_xmrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "厦门日报", |day| xm_epaper_pages(client, day, "xmrb")).await
}

async fn download_and_merge_xmwb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "厦门晚报", |day| xm_epaper_pages(client, day, "xmwb")).await
}

async fn download_and_merge_commontalk(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "COMMONTALK WEEKLY", |day| xm_epaper_pages(client, day, "syzk"))
        .await
}

fn edition_title(html: &str, code: &str) -> Option<String> {
    let marker = format!("第{code}版");
    let position = html.find(&marker)?;
    let rest = &html[position + marker.len()..];
    let rest = rest.trim_start_matches(|c: char| c == '：' || c == ':' || c.is_whitespace());
    let label: String = rest
        .chars()
        .take_while(|c| *c != '<' && *c != '"' && *c != '>')
        .collect();
    let label = label.trim();
    if label.is_empty() {
        None
    } else {
        Some(format!("{code} {label}"))
    }
}

async fn xinmin_paper_pages(
    client: &Client,
    date: NaiveDate,
    paper: &str,
    two_digit: bool,
    max_misses: usize,
) -> Result<Option<Vec<PdfLink>>> {
    let ymd = date.format("%Y-%m-%d").to_string();
    let mut pages = Vec::new();
    let mut misses = 0;
    for number in 1..=100u32 {
        let code = if two_digit {
            format!("{number:02}")
        } else {
            number.to_string()
        };
        let url = format!("https://paper.xinmin.cn/html/{paper}/{ymd}/{code}/");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= max_misses {
                break;
            }
            continue;
        };
        let pdf_marker = format!("//img1.xinmin.cn/{paper}/{ymd}/{code}");
        let pdf = html
            .split("href=\"")
            .skip(1)
            .filter_map(|chunk| chunk.split('"').next())
            .find(|raw| raw.starts_with(&pdf_marker) && raw.ends_with(".pdf"))
            .map(str::to_owned);
        let Some(pdf) = pdf else {
            misses += 1;
            if misses >= max_misses {
                break;
            }
            continue;
        };
        misses = 0;
        pages.push(PdfLink {
            url: Url::parse(&format!("https:{pdf}"))?,
            section_title: edition_title(&html, &code).unwrap_or_else(|| format!("第{code}版")),
            news_titles: content_titles(&html)?,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_xmzk(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "新民周刊", |day| {
        xinmin_paper_pages(client, day, "xmzk", false, 3)
    })
    .await
}

async fn download_and_merge_jtzk(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "新民晚报-家庭周刊", |day| {
        xinmin_paper_pages(client, day, "home", true, 3)
    })
    .await
}

async fn zmd_pages(client: &Client, date: NaiveDate, paper: &str) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let index = format!("http://{paper}.zmdnews.cn/{paper}/{stamp}/html/index.htm");
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let base = Url::parse(&index)?;
    let mut pdfs: Vec<Url> = Vec::new();
    let mut editions: Vec<(u32, String)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        if let Some(href) = anchor.value().attr("href") {
            if let Ok(url) = base.join(href) {
                if url.path().to_ascii_lowercase().ends_with(".pdf") && !pdfs.contains(&url) {
                    pdfs.push(url);
                }
            }
        }
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if let Some((title, version)) = parse_edition_text(&text) {
            if let Ok(number) = version.parse::<u32>() {
                if !editions.iter().any(|(existing, _)| *existing == number) {
                    editions.push((number, title));
                }
            }
        }
    }
    let root = index.trim_end_matches("index.htm").to_owned();
    let mut pages = Vec::new();
    for (position, (number, title)) in editions.iter().enumerate() {
        let Some(pdf) = pdfs.get(position) else {
            break;
        };
        let page_url = if position == 0 {
            index.clone()
        } else {
            format!("{root}page_{:02}.htm", position - 1)
        };
        let news_titles = match fetch_html(client, &page_url).await? {
            Some(page_html) => content_titles(&page_html)?,
            None => Vec::new(),
        };
        pages.push(PdfLink {
            url: pdf.clone(),
            section_title: if title.is_empty() {
                format!("第{number:02}版")
            } else {
                title.clone()
            },
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_zmdrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "驻马店日报", |day| zmd_pages(client, day, "zmdrb")).await
}

async fn download_and_merge_tzwb_zmd(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "天中晚报", |day| zmd_pages(client, day, "tzwb")).await
}

async fn jnrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let root = format!(
        "http://epaper.jn001.com/layout/{}/{:02}",
        date.format("%Y%m"),
        date.day()
    );
    let Some(html) = fetch_html(client, &format!("{root}/node_01.html")).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let selector = Selector::parse(r#"a[href*="node_"]"#).expect("valid node selector");
    let mut numbers: Vec<u32> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(number) = href
            .split("node_")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .and_then(|number| number.parse::<u32>().ok())
        else {
            continue;
        };
        if !numbers.contains(&number) {
            numbers.push(number);
        }
    }
    numbers.sort_unstable();
    let mut pages = Vec::new();
    for number in numbers {
        let node = format!("{root}/node_{number:02}.html");
        let Some(node_html) = fetch_html(client, &node).await? else {
            continue;
        };
        let Some(pdf) = node_html
            .split("href=\"")
            .skip(1)
            .filter_map(|chunk| chunk.split('"').next())
            .find(|raw| raw.to_ascii_lowercase().ends_with(".pdf"))
        else {
            continue;
        };
        pages.push(PdfLink {
            url: Url::parse(&node)?.join(pdf)?,
            section_title: format!("第{number:02}版"),
            news_titles: content_titles(&node_html)?,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_jnrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "济宁日报", |day| jnrb_pages(client, day)).await
}

async fn hbqn_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let detail = client
        .get("https://www.hbynet.net/news_paper/newsPaperByDate.do")
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .context("requesting 河北青年报 电子报日期接口")?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let rows = detail
        .get("data")
        .and_then(|data| data.get("rows"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some(entry) = rows
        .iter()
        .find(|row| row.get("data").and_then(Value::as_str) == Some(day.as_str()))
    else {
        return Ok(None);
    };
    let kind = entry.get("type").and_then(Value::as_str).unwrap_or("1");
    let listing = client
        .get("https://www.hbynet.net/news_paper/newsPaperByList.do")
        .query(&[("date", day.as_str()), ("type", kind)])
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .context("requesting 河北青年报 电子报版面接口")?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let images = listing
        .get("data")
        .and_then(|data| data.get("rows"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let base = Url::parse("https://www.hbynet.net/")?;
    let mut pages = Vec::new();
    for (index, image) in images.iter().enumerate() {
        let Some(image) = image.as_str().filter(|image| !image.is_empty()) else {
            continue;
        };
        pages.push(PdfLink {
            url: base.join(image)?,
            section_title: format!("第{:02}版", index + 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_hbqn(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "河北青年报", "hbqn", |day| hbqn_pages(client, day)).await
}

async fn zgsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let fallback = format!(
        "https://paper.zgswcn.com/dataFile/batch/zgsb/bz/20240701/%E4%B8%AD%E5%9B%BD%E5%95%86%E6%8A%A5/{stamp}/{stamp}{{page02}}.pdf"
    );
    bz_platform_pages(client, date, "https://paper.zgswcn.com", Some(&fallback)).await
}

async fn zscqb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!(
            "https://sz.iprchn.com/dataFile/batch/zsb/bz/20240101/%E4%B8%AD%E5%9B%BD%E7%9F%A5%E8%AF%86%E4%BA%A7%E6%9D%83%E6%8A%A5/{stamp}/{stamp}{{page02}}.pdf"
        ),
    )
    .await
}

async fn zgtdjzb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "http://paper.crcc.cn/html/{}-{:02}/{:02}/nbs.D110000zgtdjzb_1.htm",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&url)?;
    let mut pdfs: Vec<Url> = Vec::new();
    for chunk in html.split("href=").skip(1) {
        let chunk = chunk.strip_prefix('"').unwrap_or(chunk);
        let end = chunk
            .find(|c: char| c == '"' || c == '>' || c.is_whitespace())
            .unwrap_or(chunk.len());
        let raw = &chunk[..end];
        if !raw.to_ascii_lowercase().ends_with("_pdf.pdf") {
            continue;
        }
        if let Ok(parsed) = base.join(raw) {
            if !pdfs.contains(&parsed) {
                pdfs.push(parsed);
            }
        }
    }
    Ok(if pdfs.is_empty() {
        None
    } else {
        Some(
            pdfs.into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

async fn zgxxb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    const INDEX: &str = "https://www.stats.gov.cn/zs/tjwh/tjkw/tjqk/zgxxb/";
    let stamp = date.format("%Y%m%d").to_string();
    let Some(html) = fetch_html(client, INDEX).await? else {
        return Ok(None);
    };
    let target = html
        .split("href=\"")
        .skip(1)
        .filter_map(|chunk| {
            let end = chunk.find('"')?;
            let href = &chunk[..end];
            let file = href.rsplit('/').next()?;
            let date_part = file.strip_prefix('t')?.split('_').next()?;
            (date_part == stamp).then(|| href.to_owned())
        })
        .next();
    let Some(target) = target else {
        return Ok(None);
    };
    let issue_url = Url::parse(INDEX)?.join(&target)?;
    let Some(page_html) = fetch_html(client, issue_url.as_str()).await? else {
        return Ok(None);
    };
    let mut images: Vec<Url> = Vec::new();
    for chunk in page_html.split("src=\"./").skip(1) {
        let Some(end) = chunk.find('"') else {
            continue;
        };
        let name = &chunk[..end];
        if !name.starts_with('W') || !name.ends_with("_ORIGIN.jpg") {
            continue;
        }
        if let Ok(url) = issue_url.join(name) {
            if !images.contains(&url) {
                images.push(url);
            }
        }
    }
    Ok(if images.is_empty() {
        None
    } else {
        Some(
            images
                .into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

/// 从 HTML 中截取 `marker ... = { ... }` 的 JSON 对象（按花括号配对，忽略字符串内的括号）。
fn embedded_json_object<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    let start = html.find(marker)?;
    let rest = &html[start + marker.len()..];
    let brace = rest.find('{')?;
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate().skip(brace) {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[brace..=index]);
                }
            }
            _ => {}
        }
    }
    None
}

/// 中国石油报：版面页内嵌 epaperObject，给出各版整版图、版名与文章标题。
async fn zgsyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://epaper.cnpc.com.cn/zgsyb/{}-{:02}/{:02}/",
        date.format("%Y"),
        date.month(),
        date.day()
    );
    let Some(html) = fetch_gbk(client, &url).await? else {
        return Ok(None);
    };
    let Some(json_text) = embedded_json_object(&html, "var epaperObject") else {
        return Ok(None);
    };
    let data: Value =
        serde_json::from_str(json_text).context("parsing 中国石油报 epaperObject")?;
    let base = Url::parse(&url)?;
    let Some(object) = data.as_object() else {
        return Ok(None);
    };
    let mut entries: Vec<(String, PdfLink)> = Vec::new();
    for (key, page) in object {
        if !key.starts_with("page_") {
            continue;
        }
        let Some(image) = page["img_url"].as_str() else {
            continue;
        };
        let number = page["board_num"].as_str().unwrap_or("").trim();
        let name = page["alias"].as_str().unwrap_or("").trim();
        let section_title = match (number.is_empty(), name.is_empty()) {
            (true, true) => "版面".to_owned(),
            (true, false) => name.to_owned(),
            (false, true) => number.to_owned(),
            (false, false) => format!("{number} {name}"),
        };
        let mut news_titles: Vec<String> = Vec::new();
        if let Some(articles) = page["data"].as_array() {
            for article in articles {
                if let Some(title) = article["title"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !news_titles.contains(&title) {
                        news_titles.push(title);
                    }
                }
            }
        }
        entries.push((
            number.to_owned(),
            PdfLink {
                url: base
                    .join(&format!("res/{image}"))
                    .with_context(|| format!("invalid image URL: {image}"))?,
                section_title,
                news_titles,
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

const JYB_SITE: &str = "https://paper.jyb.cn";
const JYB_BASE: &str = "https://paper.jyb.cn/zgjyb";

/// 中国教育报的 ASP.NET 会话 cookie（top.aspx 下发）；整版图请求需要它。
async fn jyb_session_cookie(client: &Client) -> Result<Option<String>> {
    let response = client
        .get(format!("{JYB_SITE}/common/top.aspx"))
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .context("requesting 中国教育报 session")?;
    let mut cookie = String::new();
    for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        let Some(pair) = value.split(';').next() else {
            continue;
        };
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(pair.trim());
    }
    Ok(if cookie.is_empty() { None } else { Some(cookie) })
}

/// 中国教育报：版面页列出全部版面，整版图为 resfile/{ym}/{day}/{版}/zgjyb-{stamp}-{版}.jpg。
/// 站点只提供旧式 TLS 套件，且对连续请求限速，因此逐版请求。
async fn zgjyb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index = format!("{JYB_BASE}/html/{}/node_1.htm?v=1", date.format("%Y-%m/%d"));
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let Some(cookie) = jyb_session_cookie(client).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&html);
    let index_url = Url::parse(&index)?;
    let mut editions: Vec<(u32, Url)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.starts_with("node_") || !href.ends_with(".htm") {
            continue;
        }
        let text = anchor.text().collect::<String>();
        let text = text.trim();
        let Some(rest) = text.strip_prefix('第') else {
            continue;
        };
        let Some((number, _)) = rest.split_once('版') else {
            continue;
        };
        let Ok(number) = number.trim().parse::<u32>() else {
            continue;
        };
        if editions.iter().any(|(existing, _)| *existing == number) {
            continue;
        }
        let Ok(node_url) = index_url.join(href) else {
            continue;
        };
        editions.push((number, node_url));
    }
    editions.sort();
    let stamp = date.format("%Y%m%d").to_string();
    let mut links = Vec::new();
    for (number, node_url) in editions {
        let url = format!(
            "{JYB_BASE}/resfile/{}/{}/{number:02}/zgjyb-{stamp}-{number:03}.jpg",
            date.format("%Y-%m"),
            date.format("%d"),
        );
        let response = client
            .get(&url)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .header(reqwest::header::COOKIE, &cookie)
            .header(reqwest::header::REFERER, node_url.as_str())
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let usable = (response.status().is_success()
            || response.status() == reqwest::StatusCode::PARTIAL_CONTENT)
            && (content_type.is_empty() || content_type.starts_with("image/"));
        if !usable {
            continue;
        }
        links.push(PdfLink {
            url: Url::parse(&url)?,
            section_title: format!("第{number:02}版"),
            news_titles: Vec::new(),
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

/// 从 `window.location.href='...'` 取出跳转目标。
fn js_redirect(html: &str) -> Option<&str> {
    let position = html.find("location.href")?;
    let rest = &html[position..];
    let start = rest.find(['\'', '"'])?;
    let rest = &rest[start + 1..];
    let end = rest.find(['\'', '"'])?;
    Some(&rest[..end])
}

const CPD_BASE: &str = "https://epaper.cpd.com.cn/szb/wwwcpd_9/dzb_16465";

/// 人民公安报/交通安全周刊：日期目录跳到期次目录，期次页列出各版，每版一张整版图。
async fn cpd_pages(client: &Client, date: NaiveDate, paper: &str) -> Result<Option<Vec<PdfLink>>> {
    let date_url = format!(
        "{CPD_BASE}/{paper}/{}/{}/",
        date.format("%Y"),
        date.format("%Y_%m_%d")
    );
    let Some(html) = fetch_html(client, &date_url).await? else {
        return Ok(None);
    };
    let Some(target) = js_redirect(&html) else {
        return Ok(None);
    };
    let date_base = Url::parse(&date_url)?;
    let issue_url = date_base.join(target)?;
    let Some(issue_html) = fetch_html(client, issue_url.as_str()).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let img_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&issue_html);
    let edition_marker = format!("_{}/", date.format("%Y_%m_%d"));
    let paper_marker = format!("/{paper}/");
    let mut editions: Vec<(u32, String, Url)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.ends_with('/') || !href.contains(&edition_marker) || !href.contains(&paper_marker) {
            continue;
        }
        let Ok(edition_url) = issue_url.join(href) else {
            continue;
        };
        if !seen.insert(edition_url.to_string()) {
            continue;
        }
        let text = anchor.text().collect::<String>();
        let text = text.trim();
        let Some(rest) = text.strip_prefix('第') else {
            continue;
        };
        let Some((number, name)) = rest.split_once('版') else {
            continue;
        };
        let Ok(number) = number.trim().parse::<u32>() else {
            continue;
        };
        let name = name.trim_matches(['\'', '+', ' ']).trim().to_owned();
        editions.push((number, name, edition_url));
    }
    editions.sort_by_key(|(number, _, _)| *number);
    let mut links = Vec::new();
    for (number, name, edition_url) in editions {
        let Some(edition_html) = fetch_html(client, edition_url.as_str()).await? else {
            continue;
        };
        let edition_document = Html::parse_document(&edition_html);
        let Some(image) = edition_document
            .select(&img_selector)
            .find(|img| img.value().attr("usemap") == Some("#PagePicMap"))
            .and_then(|img| img.value().attr("src"))
        else {
            continue;
        };
        let Ok(image_url) = edition_url.join(image) else {
            continue;
        };
        let section_title = if name.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("第{number:02}版 {name}")
        };
        links.push(PdfLink {
            url: image_url,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const XXSB_BASE: &str = "https://epaper.xxsb.com";

/// 信息时报：头版列出全天版面，每版一张 bmtp 整版图。
async fn xxsb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let date_path = date.format("%Y-%m/%d").to_string();
    let index = format!("{XXSB_BASE}/html/{date_path}/A1.html");
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let anchor_selector =
        Selector::parse("a").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&html);
    let prefix = format!("/html/node/{date_path}/");
    let stamp = date.format("%Y%m%d").to_string();
    let mut editions: Vec<(String, String)> = Vec::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(code) = href.strip_prefix(&prefix).and_then(|rest| rest.strip_suffix(".html"))
        else {
            continue;
        };
        let mut chars = code.chars();
        let looks_like_code = matches!(chars.next(), Some(c) if c.is_ascii_uppercase())
            && chars.clone().next().is_some()
            && chars.all(|c| c.is_ascii_digit());
        if !looks_like_code || editions.iter().any(|(existing, _)| existing == code) {
            continue;
        }
        let text = anchor.text().collect::<String>();
        let text = text.trim();
        let label = text
            .strip_prefix(code)
            .unwrap_or(text)
            .trim_start_matches(['：', ':'])
            .trim()
            .to_owned();
        editions.push((code.to_owned(), label));
    }
    let mut links = Vec::new();
    for (code, label) in editions {
        let url = format!("{XXSB_BASE}/dzbimg/bmtp/{date_path}/{code}/{stamp}{code}.jpg");
        let section_title = if label.is_empty() {
            format!("{code}版")
        } else {
            format!("{code}版 {label}")
        };
        links.push(PdfLink {
            url: Url::parse(&url)?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const THAI_BASE: &str = "https://www.jcnews.com.cn";

fn thai_date(text: &str) -> Option<NaiveDate> {
    let prefix = text.split('《').next()?.trim();
    let mut parts = prefix.split('-');
    let year = parts.next()?.parse().ok()?;
    let month = parts.next()?.parse().ok()?;
    let day = parts.next()?.parse().ok()?;
    NaiveDate::from_ymd_opt(year, month, day)
}

/// 太行日报：主页 → 数字报列表（按日期）→ 期次页（各版整版图）。
async fn thai_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let Some(home) = fetch_html(client, &format!("{THAI_BASE}/")).await? else {
        return Ok(None);
    };
    let home_document = Html::parse_document(&home);
    let anchor_selector = Selector::parse("a").map_err(|error| anyhow!("{error:?}"))?;
    let mut list_url = None;
    for anchor in home_document.select(&anchor_selector) {
        let text = anchor.text().collect::<String>();
        if !text.contains("太行日报数字报") {
            continue;
        }
        if let Some(href) = anchor.value().attr("href").and_then(|href| Url::parse(href).ok()) {
            list_url = Some(href);
            break;
        }
    }
    let Some(list_url) = list_url else {
        return Ok(None);
    };
    let Some(listing) = fetch_html(client, list_url.as_str()).await? else {
        return Ok(None);
    };
    let listing_document = Html::parse_document(&listing);
    let entry_selector =
        Selector::parse("div.column-list1-ll").map_err(|error| anyhow!("{error:?}"))?;
    let span_selector = Selector::parse("span.title_ll").map_err(|error| anyhow!("{error:?}"))?;
    let mut story = None;
    for entry in listing_document.select(&entry_selector) {
        let Some(id) = entry.value().attr("data-id") else {
            continue;
        };
        let Some(title) = entry
            .select(&span_selector)
            .next()
            .and_then(|span| span.value().attr("title"))
        else {
            continue;
        };
        if thai_date(title) == Some(date) {
            story = Some(id.to_owned());
            break;
        }
    }
    let Some(story) = story else {
        return Ok(None);
    };
    let story_url = format!("{THAI_BASE}/jinchengMini/site/content/{story}.html");
    let Some(html) = fetch_html(client, &story_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&html);
    let img_selector = Selector::parse("img").map_err(|error| anyhow!("{error:?}"))?;
    let mut links = Vec::new();
    for img in document.select(&img_selector) {
        let Some(src) = img.value().attr("src") else {
            continue;
        };
        if img.value().attr("assetid").is_none() {
            continue;
        }
        let Some(media) = img.value().attr("medianame") else {
            continue;
        };
        let number = media
            .trim_end_matches(".jpg")
            .rsplit('-')
            .next()
            .and_then(|part| part.parse::<u32>().ok());
        let section_title = number
            .map(|number| format!("第{number:02}版"))
            .unwrap_or_else(|| format!("第{:02}版", links.len() + 1));
        links.push(PdfLink {
            url: Url::parse(src)?,
            section_title,
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_thai(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_image(client, date, "太行日报", "thai", |day| thai_pages(client, day)).await
}

const SHEHUI_BASE: &str = "https://epaper.shehuiwang.cn";

/// 中国社会报：pub_index 跳到头版，版面页 stage4 列出全天版面，每版一张整版图。
async fn shehui_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let index = format!(
        "{SHEHUI_BASE}/epaper/zgshb/{}/pub_index.html",
        date.format("%Y/%m/%d")
    );
    let Some(html) = fetch_html(client, &index).await? else {
        return Ok(None);
    };
    let Some(refresh) = meta_refresh_url(&html) else {
        return Ok(None);
    };
    let first_url = Url::parse(&index)?.join(refresh)?;
    let Some(first_html) = fetch_html(client, first_url.as_str()).await? else {
        return Ok(None);
    };
    let option_selector = Selector::parse("select#stage4 option")
        .map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let document = Html::parse_document(&first_html);
    let mut links = Vec::new();
    for option in document.select(&option_selector) {
        let Some(value) = option.value().attr("value") else {
            continue;
        };
        let Ok(url) = first_url.join(value) else {
            continue;
        };
        let path = url.path();
        let Some((page_dir, page_file)) = path.rsplit_once('/') else {
            continue;
        };
        let page_id = page_file.strip_suffix(".shtml").unwrap_or(page_file);
        let code = page_dir.rsplit('/').next().unwrap_or("");
        let mut image_url = url.clone();
        image_url.set_path(&format!("{page_dir}/s_{page_id}_B.jpg"));
        links.push(PdfLink {
            url: image_url,
            section_title: format!("第{code}版"),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

const SINOPEC_BASE: &str = "http://enews.sinopecnews.com.cn";

/// 中国石化报：头版是 node_2，逐版探测，每版一张整版图。
async fn sinopec_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = format!("{SINOPEC_BASE}/zgshb/html/{}", date.format("%Y-%m/%d"));
    let img_selector =
        Selector::parse("img").map_err(|error| anyhow!("invalid selector: {error:?}"))?;
    let mut links = Vec::new();
    let mut misses = 0;
    for number in 2..=100u32 {
        let url = format!("{base}/node_{number}.htm");
        let Some(html) = fetch_html(client, &url).await? else {
            misses += 1;
            if misses >= 2 {
                break;
            }
            continue;
        };
        misses = 0;
        let document = Html::parse_document(&html);
        let Some(image) = document
            .select(&img_selector)
            .filter_map(|img| img.value().attr("src"))
            .find(|src| src.contains("images/") && src.ends_with(".jpg"))
        else {
            continue;
        };
        let page_url = Url::parse(&url)?;
        let Ok(image_url) = page_url.join(image) else {
            continue;
        };
        links.push(PdfLink {
            url: image_url,
            section_title: format!("第{:02}版", number - 1),
            news_titles: Vec::new(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn cmrnn_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages_with(
        client,
        &format!("http://pc.cmrnn.com.cn/paperdata/zggsb/{stamp}/edition_{{page02}}.jpg"),
        6,
    )
    .await
}

const RMZXB_API: &str = "https://rmzxbapi.rmzxw.net.cn/zxh_api/v1/";
const RMZXB_APP_KEY: &str = "337439fef71af08fe85942ebd690e43f";

async fn rmzxb_call(client: &Client, act: &str, param: Value) -> Result<Option<Value>> {
    let mut full = param.as_object().cloned().unwrap_or_default();
    full.insert("platform".into(), Value::from(3));
    full.insert("use_https".into(), Value::from("1"));
    full.insert("version_num".into(), Value::from("1.0.0"));
    full.insert("token".into(), Value::Null);
    full.insert("version".into(), Value::from(1));
    let response = client
        .get(RMZXB_API)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .query(&[
            ("act", act.to_owned()),
            ("app_key", RMZXB_APP_KEY.to_owned()),
            ("param", Value::Object(full).to_string()),
        ])
        .send()
        .await
        .with_context(|| format!("requesting {RMZXB_API} {act}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&response.text().await?)?))
}

async fn rmzxb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let release = rmzxb_call(
        client,
        "newspaper.get.release.by.time",
        serde_json::json!({
            "cover_format": "s",
            "item_year": date.format("%Y").to_string(),
            "item_month": date.format("%m").to_string(),
            "imei": "nestpaper",
        }),
    )
    .await?;
    let items = release
        .as_ref()
        .and_then(|value| value.get("result"))
        .and_then(|result| result.get("pub_list"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some(item) = items
        .iter()
        .find(|entry| entry.get("pub_date").and_then(Value::as_str) == Some(day.as_str()))
    else {
        return Ok(None);
    };
    let item_id = item.get("item_id").and_then(Value::as_u64).unwrap_or(0).to_string();
    let page_data = rmzxb_call(
        client,
        "newspaper.all.page.img",
        serde_json::json!({
            "cover_format": "s",
            "resource_id": "34231",
            "item_id": item_id,
        }),
    )
    .await?;
    let mut entries = page_data
        .as_ref()
        .and_then(|value| value.get("result"))
        .and_then(|result| result.get("page_list_info"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    entries.sort_by_key(|entry| {
        entry
            .get("page_num")
            .and_then(Value::as_str)
            .and_then(|num| num.parse::<u32>().ok())
            .unwrap_or(0)
    });
    let mut pages = Vec::new();
    for entry in entries {
        let Some(image) = entry.get("cover_img").and_then(Value::as_str) else {
            continue;
        };
        let title = ["page_number", "page_name"]
            .iter()
            .filter_map(|key| entry.get(*key).and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        let page_id = entry.get("page_id").map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        });
        let mut news_titles = Vec::new();
        if let Some(page_id) = &page_id {
            let detail = rmzxb_call(
                client,
                "newspaper.get.pc.data",
                serde_json::json!({
                    "resource_id": "34231",
                    "item_id": &item_id,
                    "page_id": page_id,
                    "imei": "nestpaper",
                }),
            )
            .await?;
            for article in detail
                .as_ref()
                .and_then(|value| value.get("result"))
                .and_then(|result| result.get("page_info"))
                .and_then(|info| info.get("article_list"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                let article_title = article
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !article_title.is_empty() && !news_titles.contains(&article_title) {
                    news_titles.push(article_title);
                }
            }
        }
        let mut resource = image.to_owned();
        // 访客可看的版面另有原版 PDF；其余版面只提供整版高清图。
        let authorized = match entry.get("user_auth") {
            Some(Value::Number(number)) => number.as_u64() == Some(1),
            Some(Value::String(text)) => text == "1",
            _ => false,
        };
        if authorized {
            if let Some(page_id) = &page_id {
                let pdf = rmzxb_call(
                    client,
                    "member.user.view.pdf",
                    serde_json::json!({"page_id": page_id}),
                )
                .await?;
                if let Some(path) = pdf
                    .as_ref()
                    .and_then(|value| value.get("result"))
                    .and_then(|result| result.get("pdf_path"))
                    .and_then(Value::as_str)
                {
                    resource = path.to_owned();
                }
            }
        }
        pages.push(PdfLink {
            url: Url::parse(&resource)?,
            section_title: if title.is_empty() { format!("第{:02}版", pages.len() + 1) } else { title },
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn qbrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 侨报日报：按日期目录逐版探测整版图。
    let mmdd = date.format("%m%d").to_string();
    let year = date.format("%Y").to_string();
    let month = date.format("%m").to_string();
    probe_pages(
        client,
        &format!(
            "https://epaper.qiaobaous.com/images/phocagallery/Daily/{year}/{month}.{year}/{mmdd}{year}/{mmdd}_a{{page02}}.jpg"
        ),
    )
    .await
}

async fn fetch_json_value(client: &Client, url: &str) -> Result<Option<Value>> {
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    Ok(Some(response.json().await?))
}

const USCHINAPRESS_JID: &str = "1551837783760474112";
const OFFSHOREMEDIA_API: &str = "https://api.offshoremedia.net/epms/epms/web";

async fn uschinapress_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 美西电子报：按月列出期次，再从期次详情取每版高清图和版面标题。
    let month = date.format("%Y%m").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    let list_url = format!("{OFFSHOREMEDIA_API}/issue/list/{USCHINAPRESS_JID}/{month}");
    let Some(list) = fetch_json_value(client, &list_url).await? else {
        return Ok(None);
    };
    let issue_id = list["info"]
        .as_array()
        .and_then(|items| {
            items.iter().find(|entry| {
                entry["issueNumber"]
                    .as_str()
                    .map(|number| number.chars().filter(char::is_ascii_digit).collect::<String>() == stamp)
                    .unwrap_or(false)
            })
        })
        .and_then(|entry| entry["issueId"].as_str())
        .map(str::to_owned);
    let Some(issue_id) = issue_id else {
        return Ok(None);
    };
    let detail_url = format!("{OFFSHOREMEDIA_API}/issue/{issue_id}");
    let Some(detail) = fetch_json_value(client, &detail_url).await? else {
        return Ok(None);
    };
    let mut pages = Vec::new();
    for page in detail["info"]["pageList"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(path) = page["pagePath"].as_str() else {
            continue;
        };
        let title = page["pageTitle"].as_str().unwrap_or("").trim();
        let title = title.rsplit('/').next().unwrap_or(title);
        pages.push(PdfLink {
            url: Url::parse(path).with_context(|| format!("invalid image URL: {path}"))?,
            section_title: if title.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                title.to_owned()
            },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const ZGXW_API: &str = "http://epaperapi.chinanews.com/epms/epms/web";
const ZGXW_JOURNAL: &str = "1451243218939183104";

async fn zgxw_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 中国新闻：按月列出期次，再从期次详情取每版高清图和文章标题。
    let month = date.format("%Y%m").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    let list_url = format!("{ZGXW_API}/issue/list/{ZGXW_JOURNAL}/{month}");
    let Some(list) = fetch_json_value(client, &list_url).await? else {
        return Ok(None);
    };
    let issue_id = list["info"]
        .as_array()
        .and_then(|items| {
            items.iter().find(|entry| {
                entry["issueNumber"]
                    .as_str()
                    .map(|number| number.chars().filter(char::is_ascii_digit).collect::<String>() == stamp)
                    .unwrap_or(false)
            })
        })
        .and_then(|entry| entry["issueId"].as_str())
        .map(str::to_owned);
    let Some(issue_id) = issue_id else {
        return Ok(None);
    };
    let detail_url = format!("{ZGXW_API}/issue/{issue_id}");
    let Some(detail) = fetch_json_value(client, &detail_url).await? else {
        return Ok(None);
    };
    let mut pages = Vec::new();
    for page in detail["info"]["pageList"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(path) = page["pagePath"].as_str() else {
            continue;
        };
        let title = page["pageTitle"].as_str().unwrap_or("").trim();
        let mut titles = Vec::new();
        for area in page["hotareaList"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let title = area["hotareaArticleTitle"]
                .as_str()
                .unwrap_or("")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !titles.contains(&title) {
                titles.push(title);
            }
        }
        pages.push(PdfLink {
            url: Url::parse(path).with_context(|| format!("invalid image URL: {path}"))?,
            section_title: if title.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                title.to_owned()
            },
            news_titles: titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const JSWMB_BASE: &str = "https://www.jswmb.cn";

fn chinese_date_parts(text: &str) -> Option<NaiveDate> {
    let year_end = text.find('年')?;
    let year: i32 = text[year_end.checked_sub(4)?..year_end].parse().ok()?;
    let after_year = &text[year_end + '年'.len_utf8()..];
    let month_end = after_year.find('月')?;
    let month: u32 = after_year[..month_end].trim().parse().ok()?;
    let after_month = &after_year[month_end + '月'.len_utf8()..];
    let day_end = after_month.find('日')?;
    let day: u32 = after_month[..day_end].trim().parse().ok()?;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn find_chinese_date(text: &str) -> Option<NaiveDate> {
    let mut search = 0;
    while let Some(offset) = text[search..].find('年') {
        let position = search + offset;
        let start = position.saturating_sub(4);
        if text.is_char_boundary(start) {
            if let Some(date) = chinese_date_parts(&text[start..]) {
                return Some(date);
            }
        }
        search = position + '年'.len_utf8();
    }
    None
}

async fn jswmb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 精神文明报：当期版面概览列出各版，每版有 PDF 和文章列表（仅当期可访问）。
    let home = Url::parse(&format!("{JSWMB_BASE}/"))?;
    let Some(html) = fetch_browser_html(client, &home).await? else {
        return Ok(None);
    };
    let Some(issue) = html
        .find("href=\"/allbm/")
        .and_then(|start| {
            let rest = &html[start + "href=\"".len()..];
            rest.find('"').map(|end| rest[..end].to_owned())
        })
    else {
        return Ok(None);
    };
    let issue_url = home.join(&issue)?;
    let Some(issue_html) = fetch_browser_html(client, &issue_url).await? else {
        return Ok(None);
    };
    let document = Html::parse_document(&issue_html);
    let selector = Selector::parse("a[href^=\"/default/id/\"]").map_err(|error| anyhow!("{error:?}"))?;
    let mut editions: Vec<(String, Url)> = Vec::new();
    for anchor in document.select(&selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let label = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if label.is_empty() || editions.iter().any(|(_, url)| url.path() == href) {
            continue;
        }
        editions.push((label, issue_url.join(href)?));
    }

    let results: Vec<Result<Option<(String, Vec<String>, Url, String)>>> =
        join_all(editions.into_iter().map(|(label, url)| {
            let client = client.clone();
            async move {
                let Some(html) = fetch_browser_html(&client, &url).await? else {
                    return Ok(None);
                };
                let document = Html::parse_document(&html);
                let pdf_selector =
                    Selector::parse("a[href^=\"/uploadfiles/\"]").map_err(|error| anyhow!("{error:?}"))?;
                let Some(pdf) = document
                    .select(&pdf_selector)
                    .next()
                    .and_then(|anchor| anchor.value().attr("href"))
                else {
                    return Ok(None);
                };
                let article_selector =
                    Selector::parse("a[href^=\"/article/\"]").map_err(|error| anyhow!("{error:?}"))?;
                let mut titles = Vec::new();
                for anchor in document.select(&article_selector) {
                    let title = anchor
                        .text()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
                Ok(Some((label, titles, url.join(pdf)?, html)))
            }
        }))
        .await;
    let mut collected = Vec::new();
    for result in results {
        if let Some(entry) = result? {
            collected.push(entry);
        }
    }
    let Some((_, _, _, first_html)) = collected.first() else {
        return Ok(None);
    };
    let issue_date = find_chinese_date(first_html);
    if issue_date != Some(date) {
        return Ok(None);
    }
    Ok(Some(
        collected
            .into_iter()
            .map(|(label, news_titles, url, _)| PdfLink {
                url,
                section_title: label,
                news_titles,
            })
            .collect(),
    ))
}

async fn zgyz_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!(
        "http://www.chinapostnews.com.cn/html/{}/{stamp}/data.json",
        date.format("%Y")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&response.text().await?)?;
    let mut pages = Vec::new();
    for entry in data.as_array().cloned().unwrap_or_default() {
        let Some(pdf) = entry.get("pagePdfPath").and_then(Value::as_str) else {
            continue;
        };
        let number = entry.get("pageNo").and_then(Value::as_u64);
        let name = entry.get("pageName").and_then(Value::as_str).unwrap_or("").trim();
        let title = match (number, name.is_empty()) {
            (Some(number), false) => format!("第{number:02}版 {name}"),
            (Some(number), true) => format!("第{number:02}版"),
            (None, false) => name.to_owned(),
            (None, true) => format!("第{:02}版", pages.len() + 1),
        };
        let titles: Vec<String> = entry
            .get("onePageArticleList")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|article| article.get("mainTitle").and_then(Value::as_str))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        pages.push(PdfLink {
            url: Url::parse(pdf)?,
            section_title: title,
            news_titles: titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn chnfund_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!(
            "https://www.chnfund.com/upload/epaper/{}-{:02}-{:02}/A{{page02}}{stamp}C.pdf",
            date.format("%Y"),
            date.month(),
            date.day()
        ),
    )
    .await
}

async fn sciencenet_pages(
    client: &Client,
    date: NaiveDate,
    origin: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = fetch_html(client, &format!("{origin}/dz/dzzz_1.aspx")).await? else {
        return Ok(None);
    };
    let expected = date.format("%Y-%m-%d").to_string();
    let shown = html.find("日期：").and_then(|position| {
        let rest = html[position + "日期：".len()..].trim_start();
        rest.get(..10).map(str::to_owned)
    });
    if shown.as_deref() != Some(expected.as_str()) {
        return Ok(None);
    }
    let base = Url::parse(&format!("{origin}/"))?;
    let article_selector =
        Selector::parse("a[href*=\"sbhtmlnews\"], a[href*=\"content\"]").map_err(|error| anyhow!("{error:?}"))?;

    let marker = "onclick=\"showmenu_item(";
    let positions: Vec<usize> = html.match_indices(marker).map(|(index, _)| index).collect();
    let mut links = Vec::new();
    for (index, position) in positions.iter().enumerate() {
        let end = positions.get(index + 1).copied().unwrap_or(html.len());
        let chunk = &html[position + marker.len()..end];
        let Some(header_end) = chunk.find("</td>") else {
            continue;
        };
        let header = &chunk[..header_end];
        let Some(quote) = header.find("\">") else {
            continue;
        };
        let label = header[quote + 2..]
            .replace("&nbsp;", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let Some((number, name)) = label
            .strip_prefix('第')
            .and_then(|rest| rest.split_once('版'))
        else {
            continue;
        };
        let Some(pdf_start) = chunk.find("href=\"/dz/upload/") else {
            continue;
        };
        let rest = &chunk[pdf_start + "href=\"".len()..];
        let Some(pdf_end) = rest.find('"') else {
            continue;
        };
        let Ok(pdf) = base.join(&rest[..pdf_end]) else {
            continue;
        };
        let mut news_titles = Vec::new();
        if let Some(menu) = chunk.find("class=\"sec_menu\"") {
            let document = Html::parse_fragment(&chunk[menu..]);
            for anchor in document.select(&article_selector) {
                let title = anchor
                    .text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
            }
        }
        let padded = number
            .trim()
            .parse::<u32>()
            .map(|value| format!("{value:02}"))
            .unwrap_or_else(|_| number.trim().to_owned());
        links.push(PdfLink {
            url: pdf,
            section_title: format!("{padded} {}", name.trim()).trim().to_owned(),
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}


async fn qnb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!(
            "http://www.why.com.cn/epublish/qnb/resfile/{}-{:02}-{:02}/A{{page02}}/qnb-{stamp}-A{{page02}}.pdf",
            date.format("%Y"),
            date.month(),
            date.day()
        ),
    )
    .await
}

async fn shxwcb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let year_month = date.format("%Y/%m").to_string();
    let Some(xml) = fetch_html(client, &format!("https://ep.shxwcb.com/{year_month}/period.xml")).await?
    else {
        return Ok(None);
    };
    let stamp = date.format("%Y-%m-%d").to_string();
    let mut front = None;
    let mut entries = xml.split("<period_name>").skip(1);
    while let Some(entry) = entries.next() {
        let Some(end) = entry.find("</period_name>") else {
            continue;
        };
        if entry[..end].trim() != stamp {
            continue;
        }
        if let Some(position) = entry.find("<front_page>") {
            let rest = &entry[position + "<front_page>".len()..];
            if let Some(stop) = rest.find("</front_page>") {
                front = Some(rest[..stop].trim().to_owned());
            }
        }
        break;
    }
    let Some(front) = front else {
        return Ok(None);
    };
    let issue_url = format!("https://ep.shxwcb.com/{year_month}/{:02}/{front}", date.day());
    let Some(html) = fetch_html(client, &issue_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&issue_url)?;
    let mut pdfs: Vec<Url> = Vec::new();
    for chunk in html.split("href=").skip(1) {
        let chunk = chunk.trim_start_matches(['"', '\'']);
        let end = chunk
            .find(|c: char| c == '"' || c == '\'' || c == '>' || c.is_whitespace())
            .unwrap_or(chunk.len());
        let raw = &chunk[..end];
        if !raw.starts_with("img/") || !raw.to_ascii_lowercase().ends_with(".pdf") {
            continue;
        }
        if let Ok(url) = base.join(raw) {
            if !pdfs.contains(&url) {
                pdfs.push(url);
            }
        }
    }
    Ok(if pdfs.is_empty() {
        None
    } else {
        Some(
            pdfs.into_iter()
                .enumerate()
                .map(|(index, url)| PdfLink {
                    url,
                    section_title: format!("第{:02}版", index + 1),
                    news_titles: Vec::new(),
                })
                .collect(),
        )
    })
}

async fn dfsports_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%m%d").to_string();
    probe_pages(
        client,
        &format!("https://img1.xinmin.cn/dfsports/{}-{:02}-{:02}/A{{page02}}{stamp}.pdf",
            date.format("%Y"), date.month(), date.day()),
    )
    .await
}

async fn yunpaper_pages(
    client: &Client,
    date: NaiveDate,
    template: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let entry = template.replace("{date}", &day);
    let response = client
        .get(&entry)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {entry}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    // 使用重定向后的最终地址作为基准
    let entry_url = response.url().clone();
    let html = response.text().await?;
    // 结构一：banmian 列出各版（版名、版面页、PDF），biaoti 是各版文章标题
    if let Some(banmian_start) = html.find("class=\"banmian\"") {
        let section = &html[banmian_start..];
        let section = match section.find("</ul>") {
            Some(end) => &section[..end],
            None => section,
        };
        let mut entries: Vec<(String, Url, Url)> = Vec::new();
        for chunk in section.split("<li").skip(1) {
            let block = chunk.split("</li>").next().unwrap_or("");
            let pdf = block
                .split("href=\"")
                .skip(1)
                .filter_map(|piece| piece.find('"').map(|end| &piece[..end]))
                .find(|href| href.to_ascii_lowercase().ends_with(".pdf"));
            let link = block.split("<a class=\"bma\"").nth(1).and_then(|tail| {
                let href = tail.split("href=\"").nth(1)?.split('"').next()?;
                let open = tail.find('>')?;
                let close = tail.find("</a>")?;
                (close > open).then(|| (href, tail[open + 1..close].trim()))
            });
            if let (Some(pdf), Some((href, title))) = (pdf, link) {
                if let (Ok(page_url), Ok(pdf_url)) = (entry_url.join(href), entry_url.join(pdf)) {
                    entries.push((title.to_owned(), page_url, pdf_url));
                }
            }
        }
        let mut pages = Vec::new();
        for (title, page_url, pdf) in entries {
            let mut news: Vec<String> = Vec::new();
            if let Some(page_html) = fetch_html(client, page_url.as_str()).await? {
                for chunk in page_html.split("<a class=\"bta\"").skip(1) {
                    let Some(open) = chunk.find('>') else {
                        continue;
                    };
                    let tail = &chunk[open + 1..];
                    let Some(close) = tail.find("</a>") else {
                        continue;
                    };
                    let text = tail[..close].trim();
                    if !text.is_empty() {
                        news.push(text.to_owned());
                    }
                }
            }
            pages.push(PdfLink {
                url: pdf,
                section_title: if title.is_empty() {
                    format!("第{:02}版", pages.len() + 1)
                } else {
                    title
                },
                news_titles: news,
            });
        }
        return Ok(if pages.is_empty() { None } else { Some(pages) });
    }

    let scope = match html.find("tab_content") {
        Some(position) => &html[position..],
        None => html.as_str(),
    };
    let mut items: Vec<(Url, String)> = Vec::new();
    for chunk in scope.split("<li class=\"item\">").skip(1) {
        let block = chunk.split("</li>").next().unwrap_or("");
        let Some(href) = block
            .split("href=\"")
            .nth(1)
            .and_then(|tail| tail.find('"').map(|end| &tail[..end]))
        else {
            continue;
        };
        let Ok(url) = entry_url.join(href) else {
            continue;
        };
        let title = block
            .find("titlebox")
            .and_then(|position| {
                let tail = &block[position..];
                let open = tail.find("<span>")? + "<span>".len();
                let close = tail.find("</span>")?;
                (close > open).then(|| tail[open..close].trim().to_owned())
            })
            .unwrap_or_default();
        items.push((url, title));
    }
    let mut pages = Vec::new();
    for (url, title) in items {
        let Some(page_html) = fetch_html(client, url.as_str()).await? else {
            continue;
        };
        let page_scope = match page_html.find("id=\"pdf_toolbar\"") {
            Some(position) => &page_html[position..],
            None => page_html.as_str(),
        };
        let pdf = page_scope
            .split("href=\"")
            .skip(1)
            .filter_map(|chunk| chunk.find('"').map(|end| &chunk[..end]))
            .find(|href| href.to_ascii_lowercase().ends_with(".pdf"));
        let Some(pdf) = pdf else {
            continue;
        };
        let mut news: Vec<String> = Vec::new();
        let normalized = page_html.replace("<li class=\"item2\">", "<li class=\"item2 \">");
        for group in normalized.split("<li class=\"item2 ").skip(1) {
            let group_title = group
                .split("class=\"tit\">")
                .nth(1)
                .and_then(|tail| tail.find("</a>").map(|end| tail[..end].trim()));
            if !title.is_empty() && group_title != Some(title.as_str()) {
                continue;
            }
            for chunk in group.split("<li class=\"item2-menu-item\">").skip(1) {
                let block = chunk.split("</li>").next().unwrap_or("");
                let Some(open) = block.find("<a") else {
                    continue;
                };
                let tail = &block[open..];
                let Some(open) = tail.find('>') else {
                    continue;
                };
                let text = &tail[open + 1..];
                let Some(close) = text.find("</a>") else {
                    continue;
                };
                let text = text[..close].trim();
                if !text.is_empty() {
                    news.push(text.to_owned());
                }
            }
            if !news.is_empty() {
                break;
            }
        }
        pages.push(PdfLink {
            url: url.join(pdf)?,
            section_title: if title.is_empty() {
                format!("第{:02}版", pages.len() + 1)
            } else {
                title
            },
            news_titles: news,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn ybrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "http://ipaper.ybrbnews.cn/gis/s1/ipaper_show.aspx?qkrq={}",
        date.format("%Y-%m-%d")
    );
    let Some(html) = fetch_html(client, &url).await? else {
        return Ok(None);
    };
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("szb2/") {
        rest = &rest[position + "szb2/".len()..];
        let Some(end) = rest.find(".jpg") else {
            break;
        };
        let candidate = &rest[..end];
        let mut parts = candidate.split('/');
        let (Some(year), Some(month), Some(day), Some(id)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if id.len() > 5 {
            let folder = format!("{year}/{month}/{day}");
            let key = (folder, id[1..].to_owned());
            if !entries.contains(&key) {
                entries.push(key);
            }
        }
    }
    let mut titles: Vec<String> = Vec::new();
    for chunk in html.split("<p") {
        let Some(end) = chunk.find('>') else {
            continue;
        };
        let tail = &chunk[end + 1..];
        let Some(close) = tail.find("</p>") else {
            continue;
        };
        let text = tail[..close].trim();
        if text.contains("版：") {
            titles.push(text.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    let pages: Vec<PdfLink> = entries
        .into_iter()
        .enumerate()
        .map(|(index, (folder, number))| PdfLink {
            url: Url::parse(&format!("http://media.ybrbnews.cn/szb2/{folder}/3{number}.jpg"))
                .expect("valid image url"),
            section_title: titles
                .get(index)
                .cloned()
                .unwrap_or_else(|| format!("第{:02}版", index + 1)),
            news_titles: Vec::new(),
        })
        .collect();
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn hkcd_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    // 香港商报：ebook.hkcd.com.hk 方正 PC 版面，PDF 优先、整版图兜底，
    // 版面标题取 .newslisttit，文章取 .newslist 里的 h3 链接。
    let first_url = Url::parse(&format!(
        "https://ebook.hkcd.com.hk/PC/layout/{}/node_A01.html",
        date.format("%Y%m/%d")
    ))?;
    let Some(first_html) = fetch_browser_html(client, &first_url).await? else {
        return Ok(None);
    };
    let mut nodes = Vec::new();
    let mut rest = first_html.as_str();
    while let Some(position) = rest.find("href=\"") {
        rest = &rest[position + "href=\"".len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let raw = &rest[..end];
        rest = &rest[end..];
        if raw.contains("node_") && raw.ends_with(".html") {
            if let Ok(url) = first_url.join(raw) {
                if !nodes.contains(&url) {
                    nodes.push(url);
                }
            }
        }
    }
    if !nodes.contains(&first_url) {
        nodes.push(first_url.clone());
    }
    nodes.sort_by_key(|url| node_number(url));

    let results: Vec<Result<Option<PdfLink>>> =
        join_all(nodes.into_iter().enumerate().map(|(ordinal, node)| {
            let client = client.clone();
            let first_url = first_url.clone();
            let first_html = first_html.clone();
            async move {
                let html = if node == first_url {
                    first_html
                } else {
                    match fetch_browser_html(&client, &node).await {
                        Ok(Some(html)) => html,
                        _ => return Ok(None),
                    }
                };
                let mut pdfs: Vec<Url> = Vec::new();
                let mut rest = html.as_str();
                while let Some(position) = rest.find("href=\"") {
                    rest = &rest[position + "href=\"".len()..];
                    let Some(end) = rest.find('"') else {
                        break;
                    };
                    let raw = &rest[..end];
                    rest = &rest[end..];
                    if raw.contains("/attachment/pdf/") && raw.ends_with(".pdf") {
                        if let Ok(url) = node.join(raw) {
                            if !pdfs.contains(&url) {
                                pdfs.push(url);
                            }
                        }
                    }
                }
                let mut images: Vec<Url> = Vec::new();
                let mut rest = html.as_str();
                while let Some(position) = rest.find("src=\"") {
                    rest = &rest[position + "src=\"".len()..];
                    let Some(end) = rest.find('"') else {
                        break;
                    };
                    let raw = &rest[..end];
                    rest = &rest[end..];
                    let Some(cut) = raw.find(".jpg") else {
                        continue;
                    };
                    if !raw[..cut].contains("/attachment/images/") {
                        continue;
                    }
                    if let Ok(url) = node.join(&raw[..cut + 4]) {
                        if !images.contains(&url) {
                            images.push(url);
                        }
                    }
                }
                let mut pdf = pdfs.get(ordinal).or(pdfs.first()).cloned();
                let image = images.get(ordinal).or(images.first()).cloned();
                if let Some(candidate) = pdf.clone() {
                    let ok = client
                        .head(candidate)
                        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                        .send()
                        .await
                        .map(|response| response.status().is_success())
                        .unwrap_or(false);
                    if !ok {
                        pdf = None;
                    }
                }
                let Some(resource) = pdf.or(image) else {
                    return Ok(None);
                };
                let document = Html::parse_document(&html);
                let title_selector =
                    Selector::parse(".newslisttit em").map_err(|error| anyhow!("{error:?}"))?;
                let fallback_selector =
                    Selector::parse(".newslisttit").map_err(|error| anyhow!("{error:?}"))?;
                let raw_title = document
                    .select(&title_selector)
                    .next()
                    .map(|element| element.text().collect::<String>())
                    .or_else(|| {
                        document
                            .select(&fallback_selector)
                            .next()
                            .map(|element| element.text().collect::<String>())
                    })
                    .unwrap_or_default();
                let raw_title = raw_title.split_whitespace().collect::<Vec<_>>().join(" ");
                let section_title = parse_edition_text(&raw_title)
                    .map(|(title, _)| title)
                    .unwrap_or(raw_title);
                let article_selector =
                    Selector::parse(".newslist h3 a").map_err(|error| anyhow!("{error:?}"))?;
                let mut news_titles = Vec::new();
                for anchor in document.select(&article_selector) {
                    let text = anchor
                        .text()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !text.is_empty() && !news_titles.contains(&text) {
                        news_titles.push(text);
                    }
                }
                Ok(Some(PdfLink {
                    url: resource,
                    section_title: if section_title.is_empty() {
                        format!("第{:02}版", ordinal + 1)
                    } else {
                        section_title
                    },
                    news_titles,
                }))
            }
        }))
        .await;
    let mut links = Vec::new();
    for result in results {
        if let Some(link) = result? {
            links.push(link);
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn wenweipo_pages(client: &Client, date: NaiveDate, book: &str) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!(
        "https://www.wenweipo.com/epaper/api/v1/book/sections?bookId={book}&publishDate={stamp}&page=0&size=1000&categoryName="
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&response.text().await?)?;
    let mut rows = data.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    rows.sort_by_key(|row| row.get("orderNum").and_then(Value::as_u64).unwrap_or(0));
    // 按 categoryName 分组（保持首次出现顺序），组内按 orderNum。
    let mut category_order: BTreeMap<String, usize> = BTreeMap::new();
    for row in &rows {
        let category = row
            .get("categoryName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let next = category_order.len();
        category_order.entry(category).or_insert(next);
    }
    rows.sort_by_key(|row| {
        let category = row
            .get("categoryName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        (
            category_order.get(category).copied().unwrap_or(usize::MAX),
            row.get("orderNum").and_then(Value::as_u64).unwrap_or(0),
        )
    });

    let article_results = join_all(rows.iter().map(|row| {
        let client = client.clone();
        let book = book.to_owned();
        let stamp = stamp.clone();
        let section_id = row.get("uuid").and_then(Value::as_str).unwrap_or("").to_owned();
        async move {
            if section_id.is_empty() {
                return Vec::new();
            }
            let api = format!(
                "https://www.wenweipo.com/epaper/api/v1/book/listSectionNewsWithoutFile?bookId={book}&publishDate={stamp}&sectionId={section_id}&page=0&size=100"
            );
            let Ok(response) = client
                .get(&api)
                .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
                .send()
                .await
            else {
                return Vec::new();
            };
            if !response.status().is_success() {
                return Vec::new();
            }
            let Ok(data) = response.json::<Value>().await else {
                return Vec::new();
            };
            let mut articles: Vec<&Value> = data["data"]
                .as_array()
                .map(|rows| rows.iter().collect())
                .unwrap_or_default();
            articles.sort_by_key(|row| row["orderNum"].as_u64().unwrap_or(0));
            let mut titles = Vec::new();
            for row in articles {
                if let Some(title) = row["title"].as_str() {
                    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !title.is_empty() && !titles.contains(&title) {
                        titles.push(title);
                    }
                }
            }
            titles
        }
    }))
    .await;

    let mut pages = Vec::new();
    for (row, news_titles) in rows.into_iter().zip(article_results) {
        let Some(pdf) = row.get("path").and_then(Value::as_str) else {
            continue;
        };
        let category = row.get("categoryName").and_then(Value::as_str).unwrap_or("").trim();
        let raw = row.get("sectionName").and_then(Value::as_str).unwrap_or("").trim();
        let (head, tail) = ["：", ":", " - "]
            .iter()
            .find_map(|separator| raw.split_once(separator))
            .unwrap_or((raw, ""));
        let mut section = raw.to_owned();
        if !category.is_empty() && tail.trim() == category {
            section = head.trim().to_owned();
        } else if !category.is_empty() && raw.contains(category) {
            section = raw.replace(category, " ").trim().to_owned();
        }
        let section = section.replace(['：', ':'], " ");
        let section = section.split_whitespace().collect::<Vec<_>>().join(" ");
        // 板块作为一级书签、版面作为二级书签（\u{1f} 分隔）。
        let title = if !category.is_empty() && !section.is_empty() && section != category {
            format!("{category}\u{1f}{section}")
        } else if section.is_empty() {
            category.to_owned()
        } else {
            section
        };
        pages.push(PdfLink {
            url: Url::parse(pdf)?,
            section_title: if title.is_empty() { format!("第{:02}版", pages.len() + 1) } else { title },
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

/// Qpaper 结构（消费日报、中国电影报）：目录页列出各版，每版一个 PDF。
async fn qpaper_pages(client: &Client, date: NaiveDate, origin: &str) -> Result<Option<Vec<PdfLink>>> {
    let day = date.format("%Y-%m-%d").to_string();
    let index_url = format!("{origin}/Html/{day}/Qpaper.html");
    let Some(html) = fetch_html(client, &index_url).await? else {
        return Ok(None);
    };
    let base = Url::parse(&index_url)?;
    let mut entries: Vec<(Url, String)> = Vec::new();
    let mut rest = html.as_str();
    while let Some(position) = rest.find("href=\"Qpaper") {
        rest = &rest[position + "href=\"".len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let href = &rest[..end];
        rest = &rest[end..];
        if !href.ends_with(".html") {
            continue;
        }
        let Ok(url) = base.join(href) else {
            continue;
        };
        if entries.iter().any(|(existing, _)| *existing == url) {
            continue;
        }
        let title = rest
            .find('>')
            .and_then(|start| {
                let tail = &rest[start + 1..];
                tail.find('<').map(|end| tail[..end].trim().to_owned())
            })
            .unwrap_or_default();
        entries.push((url, title));
    }
    let mut pages = Vec::new();
    for (url, title) in entries {
        let Some(page_html) = fetch_html(client, url.as_str()).await? else {
            continue;
        };
        let pdf = page_html
            .split("href=\"")
            .skip(1)
            .map(|chunk| &chunk[..chunk.find('"').unwrap_or(0)])
            .find(|href| href.to_ascii_lowercase().ends_with(".pdf"));
        let Some(pdf) = pdf else {
            continue;
        };
        pages.push(PdfLink {
            url: url.join(pdf)?,
            section_title: if title.is_empty() { format!("第{:02}版", pages.len() + 1) } else { title },
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn mrdx_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    probe_pages_with(
        client,
        &format!("http://mrdx.cn/IMAGE/{stamp}/{{page02}}/Page{{page02}}-1500.jpg"),
        4,
    )
    .await
}

async fn lhrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let url = format!("https://www.lhwww.cn/api/h5/epaper/ePaperDetail?targetDate={stamp}");
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&response.text().await?)?;
    let layouts = data
        .get("result")
        .and_then(|result| result.get("layoutList"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut sorted = layouts;
    sorted.sort_by_key(|layout| layout.get("layoutNo").and_then(Value::as_u64).unwrap_or(0));
    let mut pages = Vec::new();
    for layout in sorted {
        let Some(pdf) = layout.get("fileUrl").and_then(Value::as_str) else {
            continue;
        };
        let number = layout.get("layoutNo").and_then(Value::as_u64).unwrap_or((pages.len() + 1) as u64);
        let title = layout.get("layoutTitle").and_then(Value::as_str).unwrap_or("").trim();
        let articles: Vec<String> = layout
            .get("articleDataList")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("title").and_then(Value::as_str))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let section_title = if title.is_empty() {
            format!("第{number:02}版")
        } else {
            format!("{number:02} {title}")
        };
        pages.push(PdfLink {
            url: Url::parse(pdf)?,
            section_title,
            news_titles: articles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

const WENDUNEWS_API: &str =
    "https://baozhi.wendu.cn/digitalNewspaper/web/layoutCatalog/listByDigitalNewspaperMarkAndPublishTime";

async fn wendu_pages(client: &Client, date: NaiveDate, mark: &str) -> Result<Option<Vec<PdfLink>>> {
    let payload = [
        ("digitalNewspaperMark", mark.to_owned()),
        ("publishTime", date.format("%Y-%m-%d").to_string()),
    ];
    let response = client
        .post(WENDUNEWS_API)
        .form(&payload)
        .send()
        .await
        .with_context(|| format!("requesting {WENDUNEWS_API}"))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&response.text().await?)?;
    let entries = data.get("msg").and_then(Value::as_array).cloned().unwrap_or_default();
    let prefix = data.get("addressPrefix").and_then(Value::as_str).unwrap_or("");
    if entries.is_empty() {
        return Ok(None);
    }
    let base = Url::parse("https://baozhi.wendu.cn/")?;
    let mut sorted = entries;
    sorted.sort_by_key(|entry| entry.get("editionNum").and_then(Value::as_u64).unwrap_or(0));
    let mut pages = Vec::new();
    for entry in sorted {
        let Some(pdf) = entry.get("pdfPath").and_then(Value::as_str) else {
            continue;
        };
        let edition = entry
            .get("edition")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{:02}", pages.len() + 1));
        let label = entry.get("editionName").and_then(Value::as_str).unwrap_or("").trim();
        let title = if label.is_empty() { edition } else { format!("{edition} {label}") };
        pages.push(PdfLink {
            url: base.join(&format!("{prefix}{pdf}"))?,
            section_title: title,
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn cnstock_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let ym = date.format("%Y-%m").to_string();
    let ymd = date.format("%Y%m%d").to_string();
    probe_pages(
        client,
        &format!("https://paper.cnstock.com/images_new/3/{ym}/{:02}/{{page}}/{ymd}{{page}}_pdf.pdf", date.day()),
    )
    .await
}

async fn hunan_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let ym = date.format("%Y-%m").to_string();
    let stamp = date.format("%Y%m%d").to_string();
    let day = date.day();
    let index_url = format!("https://epaper.voc.com.cn/hnrb/html/{ym}/{day:02}/node_201.htm");
    let response = client
        .get(&index_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {index_url}"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Ok(None);
    }
    let html = response.text().await?;
    let document = Html::parse_document(&html);
    let page_link_selector = Selector::parse("a#pageLink").expect("valid page-link selector");
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let mut entries: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for anchor in document.select(&page_link_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        let Some(node) = href
            .split(|character: char| !character.is_ascii_digit())
            .find(|part| !part.is_empty())
            .and_then(|part| part.parse::<u32>().ok())
        else {
            continue;
        };
        let text = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if let Some(rest) = text.strip_prefix('第') {
            if let Some((page_no, section)) =
                rest.split_once("版：").or_else(|| rest.split_once("版:"))
            {
                entries.insert(node, (page_no.trim().to_owned(), section.trim().to_owned()));
            }
        }
    }
    let mut links = Vec::new();
    for (node, (page_no, section)) in entries {
        let node_url = format!("https://epaper.voc.com.cn/hnrb/html/{ym}/{day:02}/node_{node}.htm");
        let response = client
            .get(&node_url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("requesting {node_url}"))?;
        if response.status() != reqwest::StatusCode::OK {
            continue;
        }
        let page_html = response.text().await?;
        let page_document = Html::parse_document(&page_html);
        let mut news_titles = Vec::new();
        for anchor in page_document.select(&anchor_selector) {
            if !anchor
                .value()
                .attr("href")
                .is_some_and(|href| href.contains("content_"))
            {
                continue;
            }
            let title = anchor
                .text()
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !title.is_empty() && !news_titles.contains(&title) {
                news_titles.push(title);
            }
        }
        let pdf = format!(
            "https://epaper.voc.com.cn/hnrb/images/{ym}/{day:02}/{page_no}/{stamp}{page_no}_pdf.pdf"
        );
        links.push(PdfLink {
            url: Url::parse(&pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title: format!("{page_no} {section}"),
            news_titles,
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn tibet_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let ym = date.format("%Y%m").to_string();
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let mut pages = Vec::new();
    for number in 1..=100u32 {
        let url = format!(
            "https://e.xzxw.com/xzrb/{ym}/{:02}/node_{number:02}.html",
            date.day()
        );
        let response = client
            .get(&url)
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .send()
            .await
            .with_context(|| format!("requesting {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            break;
        }
        if response.status() != reqwest::StatusCode::OK {
            return Ok(None);
        }
        let html = response.text().await?;
        let document = Html::parse_document(&html);
        let mut pdf = None;
        let mut news_titles = Vec::new();
        for anchor in document.select(&anchor_selector) {
            let Some(href) = anchor.value().attr("href") else {
                continue;
            };
            if href.ends_with(".pdf") && pdf.is_none() {
                pdf = Some(href.to_owned());
            } else if href.contains("content_") {
                let title = anchor
                    .text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !title.is_empty() && !news_titles.contains(&title) {
                    news_titles.push(title);
                }
            }
        }
        let Some(pdf) = pdf else {
            break;
        };
        let page_text = document.root_element().text().collect::<String>();
        let section = page_text
            .split_once("版：")
            .map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""))
            .unwrap_or("");
        pages.push(PdfLink {
            url: Url::parse(&pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
            section_title: format!("{number:02} {section}").trim().to_owned(),
            news_titles,
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn jfjb_pages(client: &Client, date: NaiveDate, code: &str) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "http://www.81.cn/_szb/{code}/{}/{}/{:02}/index.json",
        date.format("%Y"),
        date.format("%m"),
        date.day()
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let mut entries = Vec::new();
    for page in json["paperInfo"].as_array().into_iter().flatten() {
        let number = page["paperNumber"].as_str().unwrap_or("").trim().to_owned();
        let section_title = page_section_title(Some(&number), page["paperBk"].as_str());
        let news_titles = page["xyList"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item["title"].as_str())
                    .map(|title| title.split_whitespace().collect::<Vec<_>>().join(" "))
                    .filter(|title| !title.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let pdf = page["paperPDF"]
            .as_str()
            .context("解放军报 page without paperPDF")?;
        entries.push((
            number,
            PdfLink {
                url: Url::parse(pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
                section_title,
                news_titles,
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_jfjb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "解放军报", |day| jfjb_pages(client, day, "jfjb")).await
}

async fn download_and_merge_zggfb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "中国国防报", |day| jfjb_pages(client, day, "zggfb")).await
}

async fn bjnews_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let url = format!(
        "https://epaper.bjnews.com.cn/html/{}/{}/data.json",
        date.format("%Y"),
        date.format("%Y%m%d")
    );
    let response = client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    // 当日未出报时 data.json 会 301 到首页（HTML），交给 recent_links 回退。
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("json"));
    if response.status() == reqwest::StatusCode::NOT_FOUND || !is_json {
        return Ok(None);
    }
    let text = response
        .error_for_status()
        .with_context(|| format!("{url} returned an error"))?
        .text()
        .await?;
    let json: Value =
        serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))?;
    let base = Url::parse(&url)?;
    let mut entries: Vec<(String, PdfLink)> = Vec::new();
    for page in json.as_array().into_iter().flatten() {
        let page_no = page["pageNo"].as_str().unwrap_or("").trim();
        let section_title = page_section_title(Some(page_no), page["pageName"].as_str());
        let news_titles = page["onePageArticleList"]
            .as_array()
            .map(|articles| {
                articles
                    .iter()
                    .filter_map(|article| article["mainTitle"].as_str())
                    .map(|title| title.split_whitespace().collect::<Vec<_>>().join(" "))
                    .filter(|title| !title.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let Some(image) = page["pageImg"].as_str() else {
            continue;
        };
        entries.push((
            page_no.to_owned(),
            PdfLink {
                url: base
                    .join(image)
                    .with_context(|| format!("invalid image URL: {image}"))?,
                section_title,
                news_titles,
            },
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let links: Vec<_> = entries.into_iter().map(|(_, link)| link).collect();
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_bjnews(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 新京报 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("新京报", date, |day| bjnews_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("新京报-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, "bjn", None).await
}

async fn scjjrb_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let base = "http://epaper.scjjrb.com";
    let response = client
        .get(format!("{base}/"))
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let final_url = response.url().clone();
    let Some(mdid) = final_url.path().split("/mdid/").nth(1).map(|part| part.trim_end_matches(".html").to_owned()) else {
        return Ok(None);
    };
    let mut mdid = mdid;
    let mut index_html = String::new();
    let mut matched = false;
    for _ in 0..15 {
        let Some(html) = fetch_html(client, &format!("{base}/Home/Page/index/mdid/{mdid}.html")).await? else {
            return Ok(None);
        };
        index_html = html;
        let Some(postdate) = index_html.split("\"postdate\":\"").nth(1) else {
            return Ok(None);
        };
        let timestamp = postdate.split('"').next().unwrap_or("").parse::<i64>().unwrap_or(0);
        let Some(datetime) = chrono::DateTime::from_timestamp(timestamp, 0) else {
            return Ok(None);
        };
        let issue_day = datetime.with_timezone(&Local).date_naive();
        if issue_day == date {
            matched = true;
            break;
        }
        if issue_day < date {
            return Ok(None);
        }
        let response = client
            .post(format!("{base}/Home/Page/getnext"))
            .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
            .form(&[
                ("mediadateid", mdid.as_str()),
                ("mediaid", "192"),
                ("type", "1"),
            ])
            .send()
            .await?;
        let body = response.text().await?;
        let data: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if data.get("state").and_then(Value::as_i64) != Some(1) {
            return Ok(None);
        }
        let Some(next) = data["id"][0]["mediadateid"].as_str() else {
            return Ok(None);
        };
        mdid = next.to_owned();
    }
    if !matched {
        return Ok(None);
    }
    let mut page_ids: Vec<String> = Vec::new();
    for chunk in index_html.split("href=\"/Page/index/pageid/").skip(1) {
        let id: String = chunk.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !id.is_empty() && !page_ids.contains(&id) {
            page_ids.push(id);
        }
    }
    let mut pages = Vec::new();
    for page_id in page_ids {
        let Some(page_html) = fetch_html(client, &format!("{base}/Page/index/pageid/{page_id}.html")).await? else {
            continue;
        };
        let Some(pdf) = page_html
            .split("href=\"")
            .skip(1)
            .map(|chunk| chunk.split('"').next().unwrap_or(""))
            .find(|url| url.starts_with("https://epaper.oss-cn-hangzhou.aliyuncs.com/scjjrb/") && url.ends_with(".pdf"))
        else {
            continue;
        };
        let mut title = clean_title(&page_html, pages.len());
        if title.is_empty() {
            title = format!("第{:02}版", pages.len() + 1);
        }
        pages.push(PdfLink {
            url: Url::parse(pdf)?,
            section_title: title,
            news_titles: Vec::new(),
        });
    }
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn download_and_merge_scjjrb(client: &Client, date: NaiveDate) -> Result<()> {
    download_and_merge_pdf(client, date, "四川经济日报", |day| scjjrb_pages(client, day)).await
}

fn parse_epaper_object(html: &str, url: &str) -> Result<Option<Vec<PdfLink>>> {
    let Some(marker) = html.find("epaperObject") else {
        return Ok(None);
    };
    let start = html[marker..]
        .find('=')
        .map(|offset| marker + offset + 1)
        .unwrap_or(marker);
    let mut stream = serde_json::Deserializer::from_str(&html[start..]).into_iter::<Value>();
    let Some(Ok(value)) = stream.next() else {
        return Ok(None);
    };
    let prefix = value
        .get("imgPrefix")
        .and_then(Value::as_str)
        .unwrap_or(url)
        .to_owned();
    let mut entries: Vec<(u32, String, Vec<String>, String)> = Vec::new();
    if let Some(pages) = value.as_object() {
        for (key, page) in pages {
            let Some(number) = key.strip_prefix("page_").and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let alias = page.get("alias").and_then(Value::as_str).unwrap_or("").trim();
            let title = format!("{number:02} {alias}").trim().to_owned();
            let mut news = Vec::new();
            if let Some(articles) = page.get("data").and_then(Value::as_array) {
                for article in articles {
                    let title = article
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !title.is_empty() && !news.contains(&title) {
                        news.push(title);
                    }
                }
            }
            let pdf = page
                .get("pdf_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|pdf| !pdf.is_empty() && !pdf.eq_ignore_ascii_case("null"));
            let image = page
                .get("img_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|image| !image.is_empty());
            let resource = match (pdf, image) {
                (Some(pdf), _) => pdf.to_owned(),
                (None, Some(image)) => Url::parse(url)?.join(&format!("{prefix}{image}"))?.to_string(),
                (None, None) => continue,
            };
            entries.push((number, title, news, resource));
        }
    }
    entries.sort_by_key(|entry| entry.0);
    let pages: Vec<PdfLink> = entries
        .into_iter()
        .filter_map(|(_, title, news, image)| {
            Url::parse(&image).ok().map(|url| PdfLink {
                url,
                section_title: title,
                news_titles: news,
            })
        })
        .collect();
    Ok(if pages.is_empty() { None } else { Some(pages) })
}

async fn epaper_pages(client: &Client, url: &str) -> Result<Option<Vec<PdfLink>>> {
    let Some(html) = fetch_html(client, url).await? else {
        return Ok(None);
    };
    parse_epaper_object(&html, url)
}

async fn download_and_merge_epaper(
    client: &Client,
    date: NaiveDate,
    name: &str,
    prefix: &str,
    template: &str,
) -> Result<()> {
    println!("Fetching {name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(name, date, |day| {
        let url = expand_date_template(template, day);
        async move { epaper_pages(client, &url).await }
    })
    .await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let ordered_titles: Vec<String> = links.iter().map(|link| link.section_title.clone()).collect();
    let (pdf_links, image_links): (Vec<_>, Vec<_>) = links
        .into_iter()
        .partition(|link| link.url.path().to_ascii_lowercase().ends_with(".pdf"));
    let mut buckets: BTreeMap<String, std::collections::VecDeque<(Vec<String>, PathBuf)>> =
        BTreeMap::new();
    if !pdf_links.is_empty() {
        for (title, news, path) in download_all_files(client, pdf_links, &output_dir).await? {
            buckets.entry(title).or_default().push_back((news, path));
        }
    }
    if !image_links.is_empty() {
        for (title, news, path) in
            download_image_pages(client, image_links, &output_dir, prefix, None).await?
        {
            buckets.entry(title).or_default().push_back((news, path));
        }
    }
    let files: Vec<(String, Vec<String>, PathBuf)> = ordered_titles
        .into_iter()
        .filter_map(|title| {
            buckets
                .get_mut(&title)
                .and_then(|queue| queue.pop_front())
                .map(|(news, path)| (title, news, path))
        })
        .collect();
    if files.is_empty() {
        bail!("{name}: 没有成功下载任何版面");
    }
    let output_path = output_dir.join(format!("{name}-{}.pdf", day.format("%Y%m%d")));
    merge_pdfs(&files, &output_path)?;
    println!("Merged PDF written to {}", output_path.display());
    Ok(())
}

const BJD_PAPERS: &[(&str, &str, &str)] = &[
    ("bjrb", "北京日报", "www.bjd.com.cn"),
    ("bjwb", "北京晚报", "bjrbdzb.bjd.com.cn"),
    ("fzxb", "北京城市副中心报", "bjrbdzb.bjd.com.cn"),
    ("bjqn", "北京青年报", "bqbdzb.bjd.com.cn"),
];

async fn bjd_pages(
    client: &Client,
    date: NaiveDate,
    paper_code: &str,
    host: &str,
) -> Result<Option<Vec<PdfLink>>> {
    let stamp = date.format("%Y%m%d").to_string();
    let page_url = format!(
        "https://{host}/{paper_code}/mobile/{}/{stamp}/{stamp}_m.html",
        date.format("%Y")
    );
    let response = client
        .get(&page_url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .send()
        .await
        .with_context(|| format!("requesting {page_url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let html = response
        .error_for_status()
        .with_context(|| format!("{page_url} returned an error"))?
        .text()
        .await?;
    let document = Html::parse_document(&html);
    let base = Url::parse(&page_url)?;
    let anchor_selector = Selector::parse("a").expect("valid anchor selector");
    let name_selector = Selector::parse("span.img-title").expect("valid title selector");
    let image_selector = Selector::parse("img").expect("valid image selector");

    let mut titles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for anchor in document.select(&anchor_selector) {
        let Some(href) = anchor.value().attr("href") else {
            continue;
        };
        if !href.starts_with("./") || !href.contains("content_") {
            continue;
        }
        let Some(page_id) = href.split('/').next().map(|part| part.trim_start_matches("./")) else {
            continue;
        };
        let title = anchor
            .text()
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !title.is_empty() {
            let bucket = titles.entry(page_id.to_owned()).or_default();
            if !bucket.contains(&title) {
                bucket.push(title);
            }
        }
    }

    let names: Vec<String> = document
        .select(&name_selector)
        .map(|element| element.text().collect::<String>().trim().to_owned())
        .collect();
    let images: Vec<&str> = document
        .select(&image_selector)
        .filter_map(|element| element.value().attr("src"))
        .filter(|src| src.contains("/news-") && src.ends_with(".jpg"))
        .collect();

    let mut links = Vec::new();
    for (name, image) in names.iter().zip(images) {
        let url = base
            .join(image)
            .with_context(|| format!("invalid image URL: {image}"))?;
        let page_id = url
            .path()
            .trim_end_matches('/')
            .split('/')
            .rev()
            .nth(1)
            .unwrap_or("")
            .to_owned();
        let number = page_id.rsplit('_').next().unwrap_or("").to_owned();
        let section_title = format!("{} {name}", number.trim_start_matches('0'));
        links.push(PdfLink {
            url,
            section_title: section_title.trim().to_owned(),
            news_titles: titles.get(&page_id).cloned().unwrap_or_default(),
        });
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_bjd(
    client: &Client,
    date: NaiveDate,
    paper_code: &str,
    paper_name: &str,
    host: &str,
) -> Result<()> {
    println!("Fetching {paper_name} pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links(paper_name, date, |day| {
        bjd_pages(client, day, paper_code, host)
    })
    .await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    fs::create_dir_all(&output_dir).await?;
    let output_name = format!("{paper_name}-{}.pdf", day.format("%Y%m%d"));
    download_and_merge_images(client, links, &output_dir, output_name, paper_code, None).await
}

const STDAILY_API: &str = "https://epaper.stdaily.com/stdailynewspaperapi";
const STDAILY_SITE_ID: &str = "811c18b08cf04e79be3b67d6902ee1a7";

fn strip_html_tags(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for character in text.chars() {
        match character {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(character),
            _ => {}
        }
    }
    out
}

async fn stdaily_request(client: &Client, path: &str, body: Value) -> Result<Value> {
    let request = client
        .post(format!("{STDAILY_API}/uv/{path}"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("x-requested-with", "XMLHttpRequest")
        .header(reqwest::header::ORIGIN, "https://epaper.stdaily.com")
        .header(
            reqwest::header::REFERER,
            "https://epaper.stdaily.com/statics/technology-site/index.html",
        )
        .body(body.to_string());
    let response = request
        .send()
        .await
        .with_context(|| format!("requesting {STDAILY_API}/{path}"))?
        .error_for_status()?;
    let json: Value = serde_json::from_str(&response.text().await?)?;
    if json["status"].as_i64() != Some(200) {
        bail!(
            "科技日报 API 错误: {}",
            json["msg"].as_str().unwrap_or("unknown")
        );
    }
    Ok(json)
}

async fn stdaily_pages(client: &Client, date: NaiveDate) -> Result<Option<Vec<PdfLink>>> {
    let json = stdaily_request(
        client,
        "article/period/periodTime",
        serde_json::json!({
            "code": "KJRB",
            "periodTime": date.format("%Y-%m-%d").to_string(),
            "siteId": STDAILY_SITE_ID,
        }),
    )
    .await?;
    let mut editions: Vec<&Value> = json["obj"]["editionList"]
        .as_array()
        .map(|list| list.iter().collect())
        .unwrap_or_default();
    editions.sort_by_key(|edition| edition["weight"].as_i64().unwrap_or(0));

    let mut links = Vec::new();
    for edition in editions {
        let mut news_titles = Vec::new();
        match stdaily_request(
            client,
            "article/article/editionId",
            serde_json::json!({"siteId": STDAILY_SITE_ID, "id": edition["id"]}),
        )
        .await
        {
            Ok(articles) => {
                for article in articles["list"].as_array().into_iter().flatten() {
                    let title = strip_html_tags(article["title"].as_str().unwrap_or(""))
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !title.is_empty() && !news_titles.contains(&title) {
                        news_titles.push(title);
                    }
                }
            }
            Err(error) => eprintln!(
                "Failed to fetch titles for {}: {error:#}",
                edition["editionName"].as_str().unwrap_or("")
            ),
        }
        let image = edition["editionImg"].as_str().unwrap_or("");
        if image.starts_with("http") && image.len() > 3 {
            let pdf = format!("{}pdf", &image[..image.len() - 3]);
            links.push(PdfLink {
                url: Url::parse(&pdf).with_context(|| format!("invalid PDF URL: {pdf}"))?,
                section_title: edition["editionName"].as_str().unwrap_or("").to_owned(),
                news_titles,
            });
        }
    }
    Ok(if links.is_empty() { None } else { Some(links) })
}

async fn download_and_merge_stdaily(client: &Client, date: NaiveDate) -> Result<()> {
    println!("Fetching 科技日报 pages for {}", date.format("%Y-%m-%d"));
    let (day, links) = recent_links("科技日报", date, |day| stdaily_pages(client, day)).await?;
    let output_dir = PathBuf::from(day.format("%Y%m%d").to_string());
    let files = download_all_files(client, links, &output_dir).await?;
    let output_path = output_dir.join(format!("科技日报-{}.pdf", day.format("%Y%m%d")));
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

const USAGE: &str = "Usage: nestpaper [--proxy URL] [--threads N] [--source NAME[,NAME...]] [YYYYMMDD|YYYY-MM-DD]";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Run {
        date: NaiveDate,
        proxy: Option<String>,
        threads: Option<usize>,
        sources: Vec<String>,
    },
}

fn parse_args<I, S>(args: I, default_date: NaiveDate) -> Result<CliAction>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut date = None;
    let mut proxy = None;
    let mut threads = None;
    let mut sources = Vec::new();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        let value = arg.as_ref();
        match value {
            "--help" | "-h" => return Ok(CliAction::Help),
            "--proxy" => {
                let value = args.next().context("--proxy requires a URL")?;
                proxy = Some(value.as_ref().to_owned());
            }
            "--threads" | "-t" => {
                let value = args.next().context("--threads requires a number")?;
                let parsed: usize = value
                    .as_ref()
                    .parse()
                    .context("--threads must be a positive integer")?;
                if parsed == 0 {
                    bail!("--threads must be at least 1");
                }
                threads = Some(parsed);
            }
            "--source" | "-s" => {
                let value = args.next().context("--source requires a name")?;
                for code in parse_source_list(value.as_ref())? {
                    if !sources.contains(&code) {
                        sources.push(code);
                    }
                }
            }
            _ if value.starts_with('-') || date.is_some() => bail!("{USAGE}"),
            _ => date = Some(parse_date(value)?),
        }
    }

    Ok(CliAction::Run {
        date: date.unwrap_or(default_date),
        proxy,
        threads,
        sources,
    })
}

// 菜单在同一省份内按报名首字的拼音首字母排序
const PINYIN_INITIALS: &[(char, char)] = &[
    ('H', 'h'),
    ('T', 't'),
    ('万', 'w'),
    ('三', 's'),
    ('上', 's'),
    ('世', 's'),
    ('东', 'd'),
    ('中', 'z'),
    ('丹', 'd'),
    ('乡', 'x'),
    ('云', 'y'),
    ('京', 'j'),
    ('人', 'r'),
    ('今', 'j'),
    ('仙', 'x'),
    ('余', 'y'),
    ('佛', 'f'),
    ('保', 'b'),
    ('信', 'x'),
    ('光', 'g'),
    ('公', 'g'),
    ('兰', 'l'),
    ('兵', 'b'),
    ('内', 'n'),
    ('农', 'n'),
    ('劳', 'l'),
    ('北', 'b'),
    ('医', 'y'),
    ('华', 'h'),
    ('南', 'n'),
    ('台', 't'),
    ('各', 'g'),
    ('吉', 'j'),
    ('吴', 'w'),
    ('和', 'h'),
    ('咸', 'x'),
    ('嘉', 'j'),
    ('四', 's'),
    ('团', 't'),
    ('固', 'g'),
    ('国', 'g'),
    ('大', 'd'),
    ('天', 't'),
    ('太', 't'),
    ('奉', 'f'),
    ('学', 'x'),
    ('宁', 'n'),
    ('安', 'a'),
    ('宜', 'y'),
    ('家', 'j'),
    ('宿', 's'),
    ('富', 'f'),
    ('山', 's'),
    ('岳', 'y'),
    ('工', 'g'),
    ('巴', 'b'),
    ('市', 's'),
    ('常', 'c'),
    ('平', 'p'),
    ('广', 'g'),
    ('延', 'y'),
    ('彭', 'p'),
    ('徐', 'x'),
    ('忠', 'z'),
    ('忻', 'x'),
    ('慈', 'c'),
    ('扬', 'y'),
    ('拉', 'l'),
    ('教', 'j'),
    ('文', 'w'),
    ('新', 'x'),
    ('无', 'w'),
    ('昆', 'k'),
    ('春', 'c'),
    ('晋', 'j'),
    ('晶', 'j'),
    ('格', 'g'),
    ('检', 'j'),
    ('武', 'w'),
    ('毕', 'b'),
    ('民', 'm'),
    ('江', 'j'),
    ('沈', 's'),
    ('河', 'h'),
    ('法', 'f'),
    ('泰', 't'),
    ('洞', 'd'),
    ('济', 'j'),
    ('浙', 'z'),
    ('浦', 'p'),
    ('海', 'h'),
    ('消', 'x'),
    ('深', 's'),
    ('渝', 'y'),
    ('温', 'w'),
    ('湄', 'm'),
    ('湖', 'h'),
    ('湛', 'z'),
    ('滕', 't'),
    ('滨', 'b'),
    ('漯', 'l'),
    ('牡', 'm'),
    ('现', 'x'),
    ('珠', 'z'),
    ('瑞', 'r'),
    ('璧', 'b'),
    ('甘', 'g'),
    ('盐', 'y'),
    ('石', 's'),
    ('福', 'f'),
    ('科', 'k'),
    ('红', 'h'),
    ('经', 'j'),
    ('绵', 'm'),
    ('羊', 'y'),
    ('美', 'm'),
    ('联', 'l'),
    ('舟', 'z'),
    ('茂', 'm'),
    ('荆', 'j'),
    ('菏', 'g'),
    ('萍', 'p'),
    ('萧', 'x'),
    ('虹', 'h'),
    ('衡', 'h'),
    ('衢', 'q'),
    ('西', 'x'),
    ('解', 'j'),
    ('许', 'x'),
    ('讽', 'f'),
    ('证', 'z'),
    ('贵', 'g'),
    ('资', 'z'),
    ('赣', 'g'),
    ('辽', 'l'),
    ('遂', 's'),
    ('遵', 'z'),
    ('邵', 's'),
    ('郑', 'z'),
    ('鄞', 'y'),
    ('酉', 'y'),
    ('重', 'z'),
    ('金', 'j'),
    ('钱', 'q'),
    ('铜', 't'),
    ('长', 'c'),
    ('阳', 'y'),
    ('阿', 'a'),
    ('陕', 's'),
    ('青', 'q'),
    ('靖', 'j'),
    ('香', 'x'),
    ('高', 'g'),
    ('鹰', 'y'),
    ('黄', 'h'),
    ('黑', 'h'),
    ('黔', 'q'),
];

const PROVINCES: &[&str] = &["全国", "北京", "天津", "河北", "山西", "内蒙古", "辽宁", "吉林", "黑龙江", "上海", "江苏", "浙江", "安徽", "福建", "江西", "山东", "河南", "湖北", "湖南", "广东", "广西", "海南", "重庆", "四川", "贵州", "云南", "西藏", "陕西", "甘肃", "青海", "宁夏", "新疆", "香港", "澳门", "台湾", "海外"];

// 菜单按省别分组排序：全国 → 各省 → 港澳台/海外
const SOURCE_PROVINCES: &[(&str, &str)] = &[
    ("rmrb", "全国"),
    ("lb", "全国"),
    ("gjdwb", "全国"),
    ("jjjcb", "全国"),
    ("jswmb", "全国"),
    ("zqbao", "全国"),
    ("zgzyyb", "全国"),
    ("zzrsb", "全国"),
    ("zhhz", "全国"),
    ("zgnz", "全国"),
    ("zgkyb", "全国"),
    ("yyb_cn", "全国"),
    ("zgzqb", "全国"),
    ("zgzlb", "全国"),
    ("nshw", "全国"),
    ("qiushi", "全国"),
    ("cgp_ip", "全国"),
    ("cjb_ip", "全国"),
    ("zrzyb", "全国"),
    ("cannews", "全国"),
    ("kpsb", "全国"),
    ("cgpnews", "全国"),
    ("cdm", "全国"),
    ("xptb", "全国"),
    ("hongkouweekly", "全国"),
    ("fxdzb", "全国"),
    ("yongchuanwang", "全国"),
    ("zzxw", "全国"),
    ("wlrb", "全国"),
    ("wsb_2", "全国"),
    ("xdjtb", "全国"),
    ("voc", "全国"),
    ("hyqss", "全国"),
    ("szb_7", "全国"),
    ("chinateacher", "全国"),
    ("yqb", "全国"),
    ("smnews", "全国"),
    ("ahscb_2", "全国"),
    ("zzwb", "全国"),
    ("cnepaper", "全国"),
    ("chinatradenews", "全国"),
    ("zqrb", "全国"),
    ("dianzibao", "全国"),
    ("szb_2", "全国"),
    ("01ny_3", "全国"),
    ("zgsyb_2", "全国"),
    ("jyb", "全国"),
    ("gongyishibao", "全国"),
    ("fzrb", "全国"),
    ("gjsb", "全国"),
    ("zgggb", "全国"),
    ("qnzj", "全国"),
    ("ctax", "全国"),
    ("zgcbb", "全国"),
    ("zggyb", "全国"),
    ("zgtdjzb", "全国"),
    ("zgsyb", "全国"),
    ("zgshb", "全国"),
    ("zgjyb", "全国"),
    ("zgshb_sh", "全国"),
    ("rmga", "全国"),
    ("jtaqzk", "全国"),
    ("xxsb_gz", "广东"),
    ("zgxxb", "全国"),
    ("cmrnn", "全国"),
    ("rmzxb", "全国"),
    ("zgyz", "全国"),
    ("zscqb", "全国"),
    ("tjb", "全国"),
    ("zgsb", "全国"),
    ("qxb", "全国"),
    ("wyb", "全国"),
    ("cnpharm", "全国"),
    ("cfsn", "全国"),
    ("rmfyb", "全国"),
    ("jjckb", "全国"),
    ("zgxfz", "全国"),
    ("zggfb", "全国"),
    ("zhgnj", "全国"),
    ("xyshjj", "全国"),
    ("zgdyb", "全国"),
    ("zgnyb", "全国"),
    ("zgcsb", "全国"),
    ("fcyym", "全国"),
    ("xfrb", "全国"),
    ("xcgbb", "全国"),
    ("xwcb_gd", "全国"),
    ("zgjjsb", "全国"),
    ("lssb", "全国"),
    ("rmrbhwb", "全国"),
    ("cdglobal", "全国"),
    ("jjrb", "全国"),
    ("jfjb", "全国"),
    ("kjrb", "全国"),
    ("gmrb", "全国"),
    ("zhdsb", "全国"),
    ("wzb", "全国"),
    ("zqb", "全国"),
    ("jcrb", "全国"),
    ("zgtyb", "全国"),
    ("dftobacco", "全国"),
    ("zglyb", "全国"),
    ("cena", "全国"),
    ("zgwhb", "全国"),
    ("mrdx", "全国"),
    ("grrb", "全国"),
    ("rmrbzw", "全国"),

    ("bjnews", "北京"),
    ("bjrb", "北京"),
    ("bjmtgnews", "北京"),
    ("bjwb", "北京"),
    ("fzxb", "北京"),
    ("bjsb", "北京"),
    ("bjqn", "北京"),

    ("tjrb", "天津"),
    ("jwb", "天津"),
    ("zlnsb", "天津"),

    ("hbrb", "河北"),
    ("hbqn", "河北"),
    ("sjzrb", "河北"),

    ("sxrb", "山西"),
    ("sxwb", "山西"),
    ("xzrb_sx", "山西"),
    ("dtrb", "山西"),
    ("dtwb", "山西"),
    ("btrb_bt", "内蒙古"),
    ("btwb_bt", "内蒙古"),
    ("czrb", "山西"),
    ("sdwb", "山西"),
    ("tyrb", "山西"),
    ("tywb", "山西"),
    ("yqrb", "山西"),
    ("yqwb", "山西"),
    ("jzrb", "山西"),
    ("sxqnb", "山西"),

    ("nmgrb", "内蒙古"),
    ("bfxb", "内蒙古"),
    ("hhhtrb", "内蒙古"),
    
    ("nmgfzb", "内蒙古"),

    ("lnrb", "辽宁"),
    ("dlrb_dl", "辽宁"),
    ("lswb", "辽宁"),
    ("cwb", "辽宁"),
    ("lnfzb", "辽宁"),
    ("lnb", "辽宁"),
    ("syrb", "辽宁"),
    ("sywb", "辽宁"),

    ("jlrb", "吉林"),
    ("ccrb", "吉林"),
    ("ybrb", "吉林"),

    ("hljrb", "黑龙江"),
    ("hrb", "黑龙江"),
    ("shb", "黑龙江"),
    ("xwb", "黑龙江"),
    ("lnrb_hlj", "黑龙江"),
    ("hebxbqb", "黑龙江"),

    ("jiefang", "上海"),
    ("whb", "上海"),
    ("whxdx", "上海"),
    ("xmzk", "上海"),
    ("jtzk", "上海"),
    ("lhsb", "上海"),
    ("shxwcb", "上海"),
    ("shfzb", "上海"),
    ("dfsports", "上海"),
    ("pudong", "上海"),
    ("xsdb", "上海"),
    ("ldbs", "上海"),
    ("qnb", "上海"),
    ("cnstock", "上海"),
    ("xmwb", "上海"),
    ("dfcxb", "上海"),
    ("xhb", "上海"),

    ("xhrb", "江苏"),
    ("njrb", "江苏"),
    ("ksrb", "江苏"),
    ("njcb", "江苏"),
    ("tzrb_tz", "江苏"),
    ("tzwb", "江苏"),
    ("gxqb", "江苏"),
    ("xdkb", "江苏"),
    ("czrb_cz", "江苏"),
    ("wxrb", "江苏"),
    ("jnwb_wx", "江苏"),
    ("tcrb", "江苏"),
    ("ycrb", "江苏"),
    ("czwb", "江苏"),
    ("yzrb", "江苏"),
    ("jsgrb", "江苏"),
    ("jsjyb", "江苏"),
    ("sqrb", "江苏"),
    ("jyrb", "江苏"),
    ("hmrb", "江苏"),
    ("dtdaily", "江苏"),
    ("dyrb_dy", "江苏"),
    ("csrb", "江苏"),
    ("wujin", "江苏"),
    ("wjrb", "江苏"),
    ("jlwb", "江苏"),
    ("jssb", "江苏"),
    ("yfdzb", "江苏"),
    ("gaoyou", "江苏"),
    ("yzwb", "江苏"),
    ("jjrb_jj", "江苏"),

    ("dyrb", "浙江"),
    ("zjfzb", "浙江"),
    ("msb", "浙江"),
    ("zjlnb", "浙江"),
    ("daily", "浙江"),
    ("qjwb", "浙江"),
    ("jnyb", "浙江"),
    ("zjjyb", "浙江"),
    ("zjfzb_2", "浙江"),
    ("rarb", "浙江"),
    ("shangyu", "浙江"),
    ("wzrb", "浙江"),
    ("wzwb", "浙江"),
    ("wzdsb", "浙江"),
    ("dtxw", "浙江"),
    ("jryh", "浙江"),
    ("zswb", "浙江"),
    ("jxrb_zj", "浙江"),
    ("zjrb", "浙江"),
    ("fydaily", "浙江"),
    ("cxrb", "浙江"),
    ("sznews_sz", "浙江"),
    ("qdh", "浙江"),
    ("qzrb", "浙江"),
    ("qzwb", "浙江"),
    ("lyb", "浙江"),
    ("jhrb", "浙江"),
    ("jrwb", "浙江"),

    ("ahrb", "安徽"),
    ("ahsb", "安徽"),
    ("jhsb", "安徽"),
    ("fzb_ah", "安徽"),
    ("ncb", "安徽"),
    ("hsrb", "安徽"),

    ("fjrb", "福建"),
    ("xmrb", "福建"),
    ("xmwb_xm", "福建"),
    ("syzk", "福建"),
    ("hxdsb_fj", "福建"),
    ("fjwsb", "福建"),
    ("jjjjb", "福建"),
    ("hssb", "福建"),
    ("fzrb_fz", "福建"),
    ("fzwb", "福建"),
    ("hzdaily", "浙江"),
    ("dskb", "浙江"),
    ("mrsb", "浙江"),
    ("yinchuanrb", "宁夏"),
    ("yinchuanwb", "宁夏"),
    ("hkrb", "海南"),
    ("hgrb", "湖北"),
    ("jzrb_hb", "湖北"),
    ("hsrb_hs", "湖北"),
    ("dcwb", "湖北"),
    ("cenews", "全国"),
    ("xyjb", "福建"),
    ("dzb", "福建"),
    ("smrb", "福建"),
    ("ssrb", "福建"),
    ("mzrb", "福建"),
    ("hxdb", "福建"),

    ("ncrb", "江西"),
    ("jxrb", "江西"),
    ("jndsb", "江西"),
    ("jxfzb", "江西"),

    ("qdrb", "山东"),
    ("qlwb", "山东"),
    ("wfrb_wf", "山东"),
    ("wfwb_wf", "山东"),
    ("tsrb_ts", "甘肃"),
    ("ylrb_yl", "新疆"),
    ("ncrb_sc", "四川"),
    ("ncwb_sc", "四川"),
    ("ybrb_yb", "四川"),
    ("dyrb_sc", "四川"),
    ("jinanrb", "山东"),
    ("jinansb", "山东"),
    ("ddjkb", "山东"),
    ("rkjkb", "山东"),
    ("222", "山东"),
    ("lhrb", "山东"),
    ("jnwb", "山东"),
    ("tarb", "山东"),
    ("jjdb_sd", "山东"),
    ("qdwb", "山东"),
    ("qdzb", "山东"),
    ("dzrb", "山东"),
    ("dzrb_dz", "山东"),
    ("lcrb", "山东"),
    ("lcwb", "山东"),
    ("dnzb", "福建"),
    ("qzwb_qz", "福建"),
    ("qzsb", "福建"),
    ("nbrb", "浙江"),
    ("nbwb", "浙江"),
    ("xdjb", "浙江"),
    ("jnrb_jn", "山东"),
    ("tzrb", "山东"),
    ("bzrb", "山东"),

    ("hnrb", "河南"),
    ("zmdrb", "河南"),
    ("tzwb_zmd", "河南"),
    ("ribao", "河南"),
    ("wanbao", "河南"),
    ("szb_3", "河南"),
    ("rb", "河南"),
    ("01ny", "河南"),
    ("01ny_2", "河南"),
    ("pdsxww", "河南"),
    ("pdsxww_2", "河南"),
    ("xcrb", "河南"),
    ("hnsb", "河南"),
    ("dhb", "河南"),
    ("hnrbncb", "河南"),
    ("jrab", "河南"),
    ("dhjkb", "河南"),
    ("dhmsb", "河南"),
    ("zzrb", "河南"),
    ("xxrb", "河南"),
    ("hngrrb", "河南"),

    ("cjrb", "湖北"),
    ("szb_4", "湖北"),
    ("szb_5", "湖北"),
    ("whwb", "湖北"),
    ("hbrb_hb", "湖北"),
    ("ctdsb", "湖北"),
    ("ncxb", "湖北"),
    ("xyrb", "湖北"),
    ("yicai", "上海"),
    ("sxrb_3", "湖北"),
    ("sxsb", "湖北"),
    ("esrb", "湖北"),
    ("jmrb", "湖北"),
    ("jmwb", "湖北"),

    ("hywb", "湖南"),
    ("cswb_cs", "湖南"),
    ("szb_6", "湖南"),
    ("yyrb", "湖南"),
    ("yiyang", "湖南"),
    ("cdrb_cd", "湖南"),
    ("bhwb", "广西"),
    ("klmyrb", "新疆"),
    ("btl", "新疆"),
    ("dhtjb", "云南"),
    ("zgrb", "四川"),
    ("zwrb", "宁夏"),
    ("xyrb_xy", "陕西"),
    ("cdwb_cd", "湖南"),
    ("cjxxb", "湖南"),
    ("hunanrb", "湖南"),

    ("fsrb", "广东"),
    ("zjwb_2", "广东"),
    ("zgkxb", "全国"),
    ("yxkxb", "全国"),
    ("zhdaily", "广东"),
    ("zjwb", "广东"),
    ("jb", "广东"),
    ("szwb", "广东"),
    ("szsb", "广东"),
    ("sztqb", "广东"),
    ("nfrb", "广东"),
    ("nd", "广东"),
    ("gzdaily", "广东"),
    ("ycwb", "广东"),
    ("mm111", "广东"),
    ("gdkjb", "广东"),

    ("ggrb", "广西"),
    ("news", "广西"),
    ("222_2", "广西"),
    ("nnwb", "广西"),
    ("gxrb", "广西"),

    ("harb", "海南"),
    ("harb_ha", "江苏"),
    ("sanyarb", "海南"),
    ("hntqb", "海南"),
    ("ngdsb", "海南"),
    ("jrdz", "海南"),

    ("psrb", "重庆"),
    ("szb", "重庆"),
    ("tlrb", "重庆"),
    ("bsb", "重庆"),
    ("zzb", "重庆"),
    ("wlb", "重庆"),
    ("wsb", "重庆"),
    ("yzb", "重庆"),
    ("yyb", "重庆"),

    ("scrb", "四川"),
    ("abrb", "四川"),
    ("cdrb", "四川"),
    ("scjjrb", "四川"),
    ("jydb", "四川"),
    ("myrb", "四川"),
    ("zyrb", "四川"),
    ("snrb", "四川"),
    ("hxdsb", "四川"),
    ("scgrrb", "四川"),
    ("scfzb", "四川"),

    ("gzrb", "贵州"),
    ("gyrb_gy", "贵州"),
    ("gywb", "贵州"),
    ("zyrb_2", "贵州"),
    ("qntv", "贵州"),
    ("bjrb_bj", "贵州"),
    ("zywb", "贵州"),
    ("fzshb", "贵州"),

    ("ynrb", "云南"),
    ("bsrb", "云南"),
    ("hhrb", "云南"),
    ("ccwb", "云南"),
    ("mzsb", "云南"),
    ("dzxqb", "云南"),
    ("ynlnb", "云南"),

    ("xzrb", "西藏"),
    ("xzrbzw", "西藏"),
    ("xzsb", "西藏"),
    ("xzfzb", "西藏"),
    ("lsrb", "西藏"),

    ("sxrb_sn", "陕西"),
    ("xarb", "陕西"),
    ("xawb", "陕西"),
    ("csjjdb", "陕西"),
    ("xdbjb", "陕西"),
    ("sanqin", "陕西"),
    ("sxworker", "陕西"),
    ("akrb", "陕西"),
    ("gjdb", "陕西"),

    ("gsrb", "甘肃"),
    ("lzxqb", "甘肃"),
    ("gzjyb", "贵州"),
    ("fxb", "安徽"),
    ("whrb", "山东"),
    ("szb_cq", "重庆"),
    ("kmb", "重庆"),
    ("lpb", "重庆"),
    ("djb", "重庆"),
    ("spbb", "重庆"),
    ("byrb", "重庆"),
    ("ljxq", "重庆"),
    ("wushan", "重庆"),
    ("bnrb", "重庆"),
    ("ddk", "重庆"),
    ("csrb_cq", "重庆"),
    ("wldsb", "重庆"),
    ("hcb", "重庆"),
    ("fdrb", "重庆"),
    ("bbb", "重庆"),
    ("jlb", "重庆"),
    ("rcb", "重庆"),
    ("yzdsb", "河北"),
    ("ntrb", "江苏"),
    ("jhwb", "江苏"),
    ("gsjjrb", "甘肃"),
    ("lzrb", "甘肃"),

    ("qhrb", "青海"),
    ("geermurb", "青海"),
    ("qhfzb", "青海"),
    ("qhzwb", "青海"),
    ("xhdsb", "青海"),

    ("nxrb", "宁夏"),
    ("xxxb", "宁夏"),
    ("nxfzb", "宁夏"),
    ("gyrb", "宁夏"),

    ("btrb", "新疆"),
    ("zgshkx", "全国"),
    ("zjgrrb", "浙江"),
    ("nfgb", "广东"),
    ("bzrb_sly", "新疆"),
    ("xjrb", "新疆"),
    ("wlmqwb", "新疆"),

    ("chinadailyhk", "香港"),
    ("tkp", "香港"),
    ("hkcd", "香港"),
    ("amrb", "澳门"),
    ("exmoo", "澳门"),
    ("mdt", "澳门"),
    ("chengpou", "澳门"),
    ("ydn", "台湾"),
    ("xxcb", "湖南"),
    ("hscb", "湖南"),
    ("strb", "广东"),
    ("swrb", "广东"),
    ("tqqnb", "广东"),
    ("szjy", "广东"),
    ("barb", "广东"),
    ("eswb", "湖北"),
    ("xywb_xy", "湖北"),
    ("szdaily", "广东"),
    ("lfrb", "山西"),
    ("thai", "山西"),
    ("llrb", "山西"),
    ("llwb", "山西"),
    ("xzwb", "山西"),
    ("eeds", "内蒙古"),
    ("rysb", "内蒙古"),
    ("bdcb", "辽宁"),
    ("lnlnb", "辽宁"),
    ("tzrb_zj", "浙江"),
    ("tzwb_tz", "浙江"),
    ("lyrb", "山东"),
    ("zjjrb", "湖南"),
    ("ztrb", "云南"),
    ("wzrb_gx", "广西"),
    ("hdrb_qh", "青海"),
    ("hbrb_huaibei", "安徽"),
    ("bzb", "安徽"),
    ("jjrb_jiu", "江西"),
    ("xyrb_jx", "江西"),
    ("fzrb_jx", "江西"),
    ("jgsb", "江西"),
    ("fyrb", "安徽"),
    ("yzwb_fy", "安徽"),
    ("hsb", "陕西"),
    ("ytrb_yt", "山东"),
    ("hxjb", "山东"),
    ("zzrb_hun", "湖南"),
    ("lzrb_sc", "四川"),
    ("cjdsb", "四川"),
    ("mzrb_mz", "广东"),
    ("njrb_sc", "四川"),
    ("lcrb_lc", "云南"),
    ("qdnrb", "贵州"),
    ("glb_qh", "青海"),
    ("yzrb_yong", "湖南"),
    ("fzrb_hn", "湖南"),
    ("dxcb", "湖南"),
    ("dzwsb", "湖南"),
    ("kjxb", "湖南"),
    ("wcb", "湖南"),
    ("czrb_hun", "湖南"),
    ("zjb_zuo", "广西"),
    ("hsrb_heng", "河北"),
    ("tlrb_nm", "内蒙古"),
    ("bynerb", "内蒙古"),
    ("bynewb", "内蒙古"),
    ("qqhrrb", "黑龙江"),
    ("qqhrwb", "黑龙江"),
    ("lyrb_ly", "河南"),

    ("hswb_heng", "河北"),
    ("slrb", "陕西"),
    ("ycrb_yun", "山西"),
    ("ycwb_yun", "山西"),
    ("gmxw", "广东"),
    ("lhxw", "广东"),
    ("mmwb", "广东"),
    ("zkrb", "河南"),
    ("zkwb", "河南"),
    ("zzwb_sd", "山东"),
    ("zjrb_zj", "江苏"),
    ("jjwb_zj", "江苏"),
    ("djwb", "安徽"),
    ("whrb_wuhu", "安徽"),
    ("hdrb", "河北"),
    ("hdwb", "河北"),
    ("yzwb_yz", "江苏"),
    ("ymwb", "江苏"),
    ("xss", "江苏"),
    ("yinchao", "江苏"),
    ("hrsk", "江苏"),
    ("dqrb", "黑龙江"),
    ("dqwb", "黑龙江"),
    ("ccwb_cc", "吉林"),
    ("szrb_sui", "湖北"),
    ("jjwb", "河南"),
    ("yzwb_zy", "河北"),
    ("czwb_hb", "河北"),
    ("yzlnb", "河北"),
    ("xzb_xt", "河北"),
    ("xtrb", "河北"),
    ("cdrb_hb", "河北"),
    ("bdrb_bd", "河北"),
    ("bdwb_bd", "河北"),
    ("xnwb", "青海"),
    ("jqrb", "甘肃"),
    ("zgysb", "全国"),
    ("zgmhb", "全国"),
    ("cnfood", "全国"),
    ("rmydb", "全国"),
    ("zmdxw", "全国"),
    ("zgmdb", "全国"),
    ("tsgb", "全国"),
    ("ngzb", "广西"),
    ("ddshb", "广西"),
    ("ngjb", "广西"),
    ("ngcb", "广西"),
    ("bhrb", "广西"),
    ("hzrb_gx", "广西"),
    ("glrb", "广西"),
    ("hcwb", "广西"),
    ("cdsb", "四川"),
    ("wwp", "香港"),

    ("cla", "台湾"),
    ("journalist", "台湾"),

    ("zg", "海外"),
    ("tkp_os", "海外"),
    ("wwp_os", "海外"),
    ("wj-sf", "海外"),
    ("qbrb", "海外"),
    ("mxtzb", "海外"),
    ("zgxw", "海外"),
    ("ht", "海外"),
    ("ttindia", "海外"),
    ("wj-la", "海外"),
    ("wj-ny", "海外"),
    ("wj-nj", "海外"),
    ("wj-dc", "海外"),
    ("wj-bo", "海外"),
    ("wj-at", "海外"),
    ("wj-ch", "海外"),
    ("wj-tx", "海外"),
    ("wj-se", "海外"),
    ("wj-nw", "海外"),
    ("wj-lw", "海外"),
    ("wj-sw", "海外"),
    ("zghjb", "全国"),
    ("hzrb", "山东"),
    ("mdwb", "山东"),
    ("hyrb", "广东"),
    ("htrb", "新疆"),
    ("altrb", "新疆"),
    ("yxrb", "江苏"),
    ("gnrb", "江西"),
    ("pxrb", "江西"),
    ("ncwb", "江西"),
    ("ytrb", "江西"),
    ("yhcb", "浙江"),
    ("hainingrb", "浙江"),
    ("xsrb", "浙江"),
    ("gjlydsb", "海南"),
    ("fzsb", "海南"),
    ("xbfzb", "陕西"),
    ("qjrb_cq", "重庆"),
    ("hnrb_hn", "安徽"),
    ("hhzb", "安徽"),
    ("mnrb", "福建"),
    ("zzrb_zz", "山东"),
    ("qjrb", "云南"),
    ("szqb", "广东"),
    ("cqcb", "重庆"),
    ("cqrb", "重庆"),
    ("cqsb", "重庆"),
    ("sxrb_2", "浙江"),
    ("sxwb_2", "浙江"),
    ("ycrb_yc", "江西"),
    ("lzwb", "甘肃"),
    ("mbrb", "福建"),
    ("lzrb_gx", "广西"),
    ("lzwb_gx", "广西"),
    ("gzzrb", "四川"),
    ("trrb", "贵州"),
    ("zyrb_gs", "甘肃"),
    ("nhwb", "浙江"),
    ("hfrb", "安徽"),
    ("hfwb", "安徽"),
    ("jhcb", "安徽"),
    ("chck", "安徽"),
    ("nqnews", "安徽"),
    ("czdaily", "广东"),
    ("dlrb", "云南"),
    ("ayrbs", "河南"),
    ("sqrb_hn", "河南"),
    ("lbnews", "广西"),
    ("nmgdlb", "内蒙古"),
    ("jsjjb", "江苏"),
    ("jsfzb", "江苏"),
    ("jnsb", "江苏"),
    ("xzrb_xz", "江苏"),
    ("dscb", "江苏"),
    ("czrb_hb", "河北"),
    ("hebirb", "河南"),
    ("zbrb", "山东"),
    ("zbwb", "山东"),
    ("ykrb", "辽宁"),
    ("cswb", "吉林"),
    ("ytwb", "山东"),
    ("zzxb", "浙江"),
    ("kmrb", "云南"),
    ("dssb", "云南"),
    ("zgtssb", "全国"),
    ("zgfnb", "全国"),
    ("nyrb", "全国"),
    ("zgyjglb", "全国"),
    ("jkb", "全国"),
    ("lnjkb", "全国"),
    ("xsjkb", "全国"),
    ("zhgssb", "全国"),
    ("xxsb", "全国"),
    ("ceic", "全国"),
    ("mzyfz", "全国"),
    ("zgladb", "全国"),
    ("rkb", "全国"),
    ("rmtd", "全国"),
    ("csgyb", "全国"),
    ("gyrb_sc", "四川"),
    ("bzrb_sc", "四川"),
    ("masrb", "安徽"),
    ("jjwb_jx", "江西"),
    ("syrb_sy", "湖北"),
    ("sywb_sy", "湖北"),
    ("srb", "江西"),
    ("xywb", "江西"),
    ("kfrb", "河南"),
    ("blwb", "河南"),
    ("wjwb", "安徽"),
    ("zgxmsyb", "全国"),
    ("zyhyb", "全国"),
    ("mzb", "全国"),
];

fn pinyin_initial(name: &str) -> char {
    let Some(first) = name.chars().next() else {
        return 'z';
    };
    if !('\u{4e00}'..='\u{9fff}').contains(&first) {
        return first.to_ascii_lowercase();
    }
    PINYIN_INITIALS
        .iter()
        .find(|(ch, _)| *ch == first)
        .map(|(_, letter)| *letter)
        .unwrap_or('z')
}

fn province_index(code: &str) -> usize {
    let province = SOURCE_PROVINCES
        .iter()
        .find(|(source, _)| *source == code)
        .map(|(_, province)| *province)
        .unwrap_or("海外");
    PROVINCES
        .iter()
        .position(|candidate| *candidate == province)
        .unwrap_or(PROVINCES.len() - 1)
}

fn source_menu() -> Vec<(String, String)> {
    let mut sources = vec![
        ("rmrb".to_owned(), "人民日报".to_owned()),
        ("rmrbhwb".to_owned(), "人民日报海外版".to_owned()),
    ];
    for (source_id, _, name, _) in CHINA_DAILY_PUBLICATIONS {
        sources.push(((*source_id).to_owned(), (*name).to_owned()));
    }
    sources.push(("jiefang".to_owned(), "解放日报".to_owned()));
    sources.push(("whb".to_owned(), "文汇报".to_owned()));
    sources.push(("whxdx".to_owned(), "文汇新读写".to_owned()));
    sources.push(("zgfnb".to_owned(), "中国妇女报".to_owned()));
    sources.push(("cqrb".to_owned(), "重庆日报".to_owned()));
    sources.push(("nyrb".to_owned(), "农民日报".to_owned()));
    sources.push(("zgyjglb".to_owned(), "中国应急管理报".to_owned()));
    sources.push(("bdrb_bd".to_owned(), "保定日报".to_owned()));
    sources.push(("bdwb_bd".to_owned(), "保定晚报".to_owned()));
    sources.push(("jkb".to_owned(), "健康报".to_owned()));
    sources.push(("lnjkb".to_owned(), "老年健康报".to_owned()));
    sources.push(("xsjkb".to_owned(), "学生健康报".to_owned()));
    sources.push(("zhgssb".to_owned(), "中华工商时报".to_owned()));
    sources.push(("xxsb".to_owned(), "学习时报".to_owned()));
    sources.push(("mzyfz".to_owned(), "民主与法制时报".to_owned()));
    sources.push(("abrb".to_owned(), "阿坝日报".to_owned()));
    sources.push(("xnwb".to_owned(), "西宁晚报".to_owned()));
    sources.push(("jqrb".to_owned(), "酒泉日报".to_owned()));
    sources.push(("zgysb".to_owned(), "中国艺术报".to_owned()));
    sources.push(("zgmhb".to_owned(), "中国民航报".to_owned()));
    sources.push(("cnfood".to_owned(), "中国食品报".to_owned()));
    sources.push(("rmydb".to_owned(), "人民邮电".to_owned()));
    sources.push(("zmdxw".to_owned(), "中煤地质报".to_owned()));
    sources.push(("wfrb_wf".to_owned(), "潍坊日报".to_owned()));
    sources.push(("wfwb_wf".to_owned(), "潍坊晚报".to_owned()));
    sources.push(("ncrb_sc".to_owned(), "南充日报".to_owned()));
    sources.push(("ncwb_sc".to_owned(), "南充晚报".to_owned()));
    sources.push(("ybrb_yb".to_owned(), "宜宾日报".to_owned()));
    sources.push(("dyrb_sc".to_owned(), "德阳日报".to_owned()));
    sources.push(("sxrb".to_owned(), "山西日报".to_owned()));
    sources.push(("sxwb".to_owned(), "山西晚报".to_owned()));
    sources.push(("whrb".to_owned(), "威海日报".to_owned()));
    sources.push(("wushan".to_owned(), "巫山报".to_owned()));
    sources.push(("bnrb".to_owned(), "巴南日报".to_owned()));
    sources.push(("ddk".to_owned(), "大渡口".to_owned()));
    sources.push(("csrb_cq".to_owned(), "长寿日报".to_owned()));
    sources.push(("wldsb".to_owned(), "武陵都市报".to_owned()));
    sources.push(("fdrb".to_owned(), "丰都日报".to_owned()));
    sources.push(("bbb".to_owned(), "北碚报".to_owned()));
    sources.push(("jlb".to_owned(), "九龙报".to_owned()));
    sources.push(("rcb".to_owned(), "荣昌报".to_owned()));
    sources.push(("csgyb".to_owned(), "慈善公益报".to_owned()));
    sources.push(("gyrb_sc".to_owned(), "广元日报".to_owned()));
    sources.push(("bzrb_sc".to_owned(), "巴中日报".to_owned()));
    sources.push(("masrb".to_owned(), "马鞍山日报".to_owned()));
    sources.push(("jjwb_jx".to_owned(), "经济晚报".to_owned()));
    sources.push(("syrb_sy".to_owned(), "十堰日报".to_owned()));
    sources.push(("sywb_sy".to_owned(), "十堰晚报".to_owned()));
    sources.push(("swrb".to_owned(), "汕尾日报".to_owned()));
    sources.push(("zgzqb".to_owned(), "中国证券报".to_owned()));
    sources.push(("zgzlb".to_owned(), "中国质量报".to_owned()));
    sources.push(("nshw".to_owned(), "中国农村信用合作报".to_owned()));
    sources.push(("qiushi".to_owned(), "求是".to_owned()));
    sources.push(("cgp_ip".to_owned(), "中国政府采购报".to_owned()));
    sources.push(("cjb_ip".to_owned(), "中国财经报".to_owned()));
    sources.push(("srb".to_owned(), "上饶日报".to_owned()));
    sources.push(("xywb".to_owned(), "浔阳晚报".to_owned()));
    sources.push(("kfrb".to_owned(), "开封日报".to_owned()));
    sources.push(("blwb".to_owned(), "汴梁晚报".to_owned()));
    sources.push(("wjwb".to_owned(), "皖江晚报".to_owned()));
    sources.push(("zgxmsyb".to_owned(), "中国畜牧兽医报".to_owned()));
    sources.push(("yyb_cn".to_owned(), "中国渔业报".to_owned()));
    sources.push(("ntrb".to_owned(), "南通日报".to_owned()));
    sources.push(("jhwb".to_owned(), "江海晚报".to_owned()));
    sources.push(("hscb".to_owned(), "华声晨报".to_owned()));
    sources.push(("ngzb".to_owned(), "南国早报".to_owned()));
    sources.push(("ddshb".to_owned(), "当代生活报".to_owned()));
    sources.push(("ngjb".to_owned(), "南国今报".to_owned()));
    sources.push(("ngcb".to_owned(), "南国城报".to_owned()));
    sources.push(("zgladb".to_owned(), "中国劳动保障报".to_owned()));
    sources.push(("jinanrb".to_owned(), "济南日报".to_owned()));
    sources.push(("jinansb".to_owned(), "济南时报".to_owned()));
    sources.push(("ddjkb".to_owned(), "当代健康报".to_owned()));
    sources.push(("rkjkb".to_owned(), "人口健康报".to_owned()));
    sources.push(("zyhyb".to_owned(), "中国远洋海运报".to_owned()));
    sources.push(("mzb".to_owned(), "中国民族报".to_owned()));
    sources.push(("jjrb".to_owned(), "经济日报".to_owned()));
    sources.push(("qdrb".to_owned(), "青岛日报".to_owned()));
    sources.push(("hljrb".to_owned(), "黑龙江日报".to_owned()));
    sources.push(("jfjb".to_owned(), "解放军报".to_owned()));
    sources.push(("bjnews".to_owned(), "新京报".to_owned()));
    for (code, name, _) in BJD_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name, _) in VOC_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    sources.push(("kjrb".to_owned(), "科技日报".to_owned()));
    for (code, name, _) in IMAGE_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name) in WEIBOO_PUBLICATIONS {
        sources.push((code.to_ascii_lowercase(), (*name).to_owned()));
    }
    for (code, name) in WORLD_JOURNAL_EDITIONS {
        sources.push((
            format!("wj-{}", code.to_ascii_lowercase()),
            format!("世界日报（{name}）"),
        ));
    }
    for (code, name) in WORLD_JOURNAL_WEEKLIES {
        sources.push((
            format!("wj-{}", code.to_ascii_lowercase()),
            format!("世界周刊（{name}）"),
        ));
    }
    for (code, name, _) in LISTED_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for paper in NODE_PAPERS {
        sources.push((paper.code.to_owned(), paper.name.to_owned()));
    }
    for (code, name, _) in XIANCN_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name, _) in FZNEWS_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name, _, _) in HZDAILY_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name, _) in YINCHUAN_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name, _, _) in HUBEI_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name, _, _, _) in ISSUE_PAPERS {
        sources.push(((*code).to_owned(), (*name).to_owned()));
    }
    for (code, name) in [
        ("scrb", "四川日报"),
        ("scjjrb", "四川经济日报"),
        ("cdrb", "成都日报"),
        ("jndsb", "江南都市报"),
        ("jxfzb", "新法治报"),
        ("hrb", "哈尔滨日报"),
        ("cswb_cs", "长沙晚报"),
        ("wlmqwb", "乌鲁木齐晚报"),
        ("xmrb", "厦门日报"),
        ("xmwb_xm", "厦门晚报"),
        ("syzk", "COMMONTALK WEEKLY"),
        ("xmzk", "新民周刊"),
        ("jtzk", "新民晚报-家庭周刊"),
        ("zmdrb", "驻马店日报"),
        ("tzwb_zmd", "天中晚报"),
        ("jnrb_jn", "济宁日报"),
        ("hbqn", "河北青年报"),
        ("ccrb", "长春日报"),
        ("ccwb_cc", "长春晚报"),
        ("szrb_sui", "随州日报"),
        ("lb", "国家电网-亮报"),
        ("gjdwb", "国家电网-国家电网报"),
        ("jjjcb", "中国纪检监察报"),
        ("ynrb", "云南日报"),
        ("zgwhb", "中国文化报"),
        ("hxdsb", "华西都市报"),
        ("cnstock", "上海证券报"),
        ("hunanrb", "湖南日报"),
        ("xzrb", "西藏日报"),
        ("xmwb", "新民晚报"),
        ("grrb", "工人日报"),
        ("gxrb", "广西日报"),
        ("ccwb", "春城晚报"),
        ("nmgfzb", "内蒙古法制报"),
        ("sxqnb", "山西青年报"),
        ("scfzb", "四川法治报"),
        ("gjdb", "各界导报"),
        ("fzshb", "贵州法治报"),
        ("mzsb", "民族时报"),
        ("dzxqb", "滇中新区报"),
        ("ynlnb", "云南老年报"),
        ("scgrrb", "四川工人日报"),
        ("sxworker", "陕西工人报"),
        ("bzrb", "滨州日报"),
        ("gdkjb", "广东科技报"),
        ("nd", "南方都市报"),
        ("hhhtrb", "呼和浩特日报"),
        ("hkrb", "海口日报"),
        ("hgrb", "黄冈日报"),
        ("jzrb_hb", "荆州日报"),
        ("hsrb_hs", "黄石日报"),
        ("dcwb", "东楚晚报"),
        ("cenews", "中国环境报"),
        ("xjrb", "新疆日报"),
        ("ht", "Hindustan Times"),
        ("ttindia", "Telegraph India"),
        ("zgjjsb", "中国经济时报"),
        ("zjrb", "浙江日报"),
        ("tarb", "泰安日报"),
        ("bjmtgnews", "京西时报"),
        ("wzrb", "温州日报"),
        ("wzwb", "温州晚报"),
        ("wzdsb", "温州都市报"),
        ("dtxw", "洞头新闻"),
        ("lhrb", "联合日报"),
        ("mrdx", "新华每日电讯"),
        ("zgtdjzb", "中国铁道建筑报"),
        ("zggfb", "中国国防报"),
        ("xfrb", "消费日报"),
        ("tkp", "大公报"),
        ("wwp", "香港文汇报"),
        ("tkp_os", "大公报海外版"),
        ("wwp_os", "文汇报海外版"),
        ("hkcd", "香港商报"),
        ("amrb", "澳门日报"),
        ("exmoo", "澳门力报"),
        ("mdt", "澳門每日時報"),
        ("chengpou", "正報"),
        ("ydn", "台湾青年日报"),
        ("xxcb", "潇湘晨报"),
        ("cdsb", "成都商报"),
        ("sxrb_sn", "陕西日报"),
        ("szdaily", "shenzhenDaily"),
        ("xwb", "新晚报"),
        ("bjsb", "北京商报"),
        ("thai", "太行日报"),
        ("llrb", "吕梁日报"),
        ("llwb", "吕梁晚报"),
        ("eeds", "鄂尔多斯日报"),
        ("rysb", "乳业时报"),
        ("bdcb", "半岛晨报"),
        ("wzrb_gx", "梧州日报"),
        ("bzb", "亳州晚报"),
        ("jjrb_jiu", "九江日报"),
        ("xyrb_jx", "新余日报"),
        ("fzrb_jx", "抚州日报"),
        ("jgsb", "井冈山报"),
        ("fyrb", "阜阳日报"),
        ("yzwb_fy", "颍州晚报"),
        ("hsb", "华商报"),
        ("lzrb_sc", "泸州日报"),
        ("cjdsb", "川江都市报"),
        ("mzrb_mz", "梅州日报"),
        ("njrb_sc", "内江日报"),
        ("lcrb_lc", "临沧日报"),
        ("qdnrb", "黔东南日报"),
        ("glb_qh", "果洛报"),
        ("yzrb_yong", "永州日报"),
        ("czrb_hun", "郴州日报"),
        ("zjb_zuo", "左江日报"),
        ("hsrb_heng", "衡水日报"),
        ("hswb_heng", "衡水晚报"),
        ("bynerb", "巴彦淖尔日报"),
        ("bynewb", "巴彦淖尔晚报"),
        ("qqhrrb", "齐齐哈尔日报"),
        ("qqhrwb", "鹤城晚报"),
        ("lyrb_ly", "洛阳日报"),
        ("yiyang", "益阳日报"),
        ("cdrb_cd", "常德日报"),
        ("dhtjb", "德宏团结报"),
        ("zgrb", "自贡日报"),
        ("zwrb", "中卫日报"),
        ("xyrb_xy", "咸阳日报"),
        ("byrb_by", "白银日报"),
        ("cdwb_cd", "常德晚报"),
        ("dzrb_dz", "德州日报"),
        ("harb_ha", "淮安日报"),
        ("jswmb", "精神文明报"),
        ("zgzyyb", "中国中医药报"),
        ("zzrsb", "中国组织人事报"),
        ("zhhz", "中华合作时报"),
        ("zgnz", "中国农资"),
        ("hcwb", "河池日报"),
        ("zgkyb", "中国矿业报"),
        ("zrzyb", "中国自然资源报"),
        ("cannews", "中国航空报"),
        ("kpsb", "科普时报"),
        ("cgpnews", "中国政府采购报"),
        ("gyrb_gy", "贵阳日报"),
        ("gywb", "贵阳晚报"),
        ("zgdyb", "中国电影报"),
        ("jydb", "教育导报"),
        ("zgxfz", "中国消费者报"),
        ("jjckb", "经济参考报"),
        ("rmfyb", "人民法院报"),
        ("cnpharm", "中国医药报"),
        ("qxb", "中国气象报"),
        ("zgsb", "中国商报"),
        ("zscqb", "中国知识产权报"),
        ("zgxxb", "中国信息报"),
        ("cmrnn", "中国市场监管报"),
        ("rmzxb", "人民政协报"),
        ("cnfund", "中国基金报"),
        ("qnb", "青年报"),
        ("shxwcb", "新闻晨报"),
        ("dfsports", "东方体育日报"),
        ("pudong", "浦东时报"),
        ("ybrb", "延边日报"),
        ("jsgrb", "江苏工人报"),
        ("jsjyb", "江苏教育报"),
        ("wjrb", "吴江日报"),
        ("sqrb", "宿迁日报"),
        ("jyrb", "江阴日报"),
        ("hmrb", "海门日报"),
        ("dtdaily", "东台日报"),
        ("dyrb_dy", "丹阳日报"),
        ("csrb", "常熟日报"),
        ("wujin", "武进日报"),
        ("zgkxb", "中国科学报"),
        ("yxkxb", "医学科学报"),
        ("qbrb", "侨报日报"),
        ("mxtzb", "美西电子报"),
        ("zgxw", "中国新闻"),
        ("zgyz", "中国邮政报"),
        ("zgsyb", "中国石油报"),
        ("zgshb", "中国石化报"),
        ("zgjyb", "中国教育报"),
        ("zgshb_sh", "中国社会报"),
        ("rmga", "人民公安报"),
        ("jtaqzk", "交通安全周刊"),
        ("xxsb_gz", "信息时报"),
    ] {
        sources.push((code.to_owned(), name.to_owned()));
    }
    sources.sort_by_key(|(code, name)| (province_index(code), pinyin_initial(name)));
    sources
}

fn all_source_codes() -> Vec<String> {
    source_menu().into_iter().map(|(code, _)| code).collect()
}

fn parse_source_list(value: &str) -> Result<Vec<String>> {
    let menu = source_menu();
    let mut result = Vec::new();
    for item in value.split([',', '，']) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if item == "all" {
            result.extend(menu.iter().map(|(code, _)| code.clone()));
            continue;
        }
        let code = menu
            .iter()
            .find(|(code, _)| code == item)
            .map(|(code, _)| code.clone())
            .with_context(|| {
                format!(
                    "unknown source {item:?} (available: {})",
                    menu.iter().map(|(code, _)| code.as_str()).collect::<Vec<_>>().join(", ")
                )
            })?;
        if !result.contains(&code) {
            result.push(code);
        }
    }
    Ok(result)
}

fn parse_source_selection(input: &str) -> Result<Vec<String>> {
    let menu = source_menu();
    let input = input.trim();
    if input.is_empty() || input == "0" {
        return Ok(menu.into_iter().map(|(code, _)| code).collect());
    }
    let mut selected = Vec::new();
    for token in input.split([',', '，', ' ', '\t']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if token == "0" {
            return Ok(menu.into_iter().map(|(code, _)| code).collect());
        }
        if let Some((start, end)) = token.split_once('-') {
            let is_number =
                |part: &str| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit());
            if is_number(start) && is_number(end) {
                let start: usize = start.parse().with_context(|| format!("无效区间: {token}"))?;
                let end: usize = end.parse().with_context(|| format!("无效区间: {token}"))?;
                let (low, high) = (start.min(end), start.max(end));
                if low == 0 || high > menu.len() {
                    bail!("无效区间: {token}");
                }
                for number in low..=high {
                    let code = menu[number - 1].0.clone();
                    if !selected.contains(&code) {
                        selected.push(code);
                    }
                }
                continue;
            }
        }
        let code = if let Ok(number) = token.parse::<usize>() {
            menu.get(number.wrapping_sub(1)).map(|(code, _)| code.clone())
        } else {
            menu.iter()
                .find(|(code, _)| code == token)
                .map(|(code, _)| code.clone())
        };
        let code = code.with_context(|| format!("无效选择: {token}"))?;
        if !selected.contains(&code) {
            selected.push(code);
        }
    }
    if selected.is_empty() {
        selected = menu.into_iter().map(|(code, _)| code).collect();
    }
    Ok(selected)
}

#[repr(C)]
struct WinSize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

fn terminal_width() -> usize {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        unsafe extern "C" {
            fn ioctl(fd: i32, request: u64, ...) -> i32;
        }
        const TIOCGWINSZ: u64 = 0x5413;
        let mut size = WinSize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let fd = std::io::stdout().as_raw_fd();
        // SAFETY: TIOCGWINSZ 只写入一个有效的 winsize 结构。
        let result = unsafe { ioctl(fd, TIOCGWINSZ, &mut size) };
        if result == 0 && size.ws_col > 0 {
            return size.ws_col as usize;
        }
    }
    std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(80)
}

fn display_width(text: &str) -> usize {
    text.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

fn menu_lines(entries: &[String], terminal_width: usize) -> Vec<String> {
    if entries.is_empty() {
        return Vec::new();
    }
    let narrowest = entries.iter().map(|entry| display_width(entry)).min().unwrap_or(0) + 2;
    let max_columns = entries.len().min((terminal_width / narrowest).max(1));
    for columns in (1..=max_columns).rev() {
        let rows = entries.len().div_ceil(columns);
        let widths: Vec<usize> = (0..columns)
            .map(|column| {
                let start = (column * rows).min(entries.len());
                let end = ((column + 1) * rows).min(entries.len());
                entries[start..end]
                    .iter()
                    .map(|entry| display_width(entry))
                    .max()
                    .unwrap_or(0)
                    + 2
            })
            .collect();
        if columns > 1 && widths.iter().sum::<usize>() > terminal_width {
            continue;
        }
        return (0..rows)
            .map(|row| {
                let mut line = String::new();
                for column in 0..columns {
                    let index = column * rows + row;
                    if index >= entries.len() {
                        continue;
                    }
                    let entry = &entries[index];
                    line.push_str(entry);
                    line.push_str(&" ".repeat(widths[column] - display_width(entry)));
                }
                line.trim_end().to_owned()
            })
            .collect();
    }
    Vec::new()
}

fn print_source_menu(menu: &[(String, String)]) {
    // 按省份/直辖市分区打印菜单。
    let width = terminal_width();
    let mut grouped: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (index, (code, label)) in menu.iter().enumerate() {
        let province = SOURCE_PROVINCES
            .iter()
            .find(|(source, _)| source == code)
            .map(|(_, province)| *province)
            .unwrap_or("海外");
        grouped
            .entry(province)
            .or_default()
            .push(format!("{}) {label}（{code}）", index + 1));
    }
    for province in PROVINCES {
        let Some(entries) = grouped.get(province) else {
            continue;
        };
        let header = format!("【{province}】");
        let width_used = display_width(&header);
        println!("{header}{}", "─".repeat(width.saturating_sub(width_used).max(10)));
        for line in menu_lines(entries, width) {
            println!("  {line}");
        }
    }
    println!("【全部】");
    println!("  0) 全部");
}

fn choose_sources() -> Result<Vec<String>> {
    use std::io::{IsTerminal as _, Write as _};

    if !std::io::stdin().is_terminal() {
        return Ok(all_source_codes());
    }
    let menu = source_menu();
    println!("请选择要下载的报纸：");
    print_source_menu(&menu);
    print!("输入编号（逗号分隔可多选，支持 n-m 区间，直接回车或 0 表示全部）：");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    parse_source_selection(&line)
}

async fn run() -> Result<()> {
    let CliAction::Run {
        date,
        proxy,
        threads,
        sources,
    } = parse_args(std::env::args().skip(1), Local::now().date_naive())?
    else {
        println!("{USAGE}");
        return Ok(());
    };
    if let Some(threads) = threads {
        MAX_CONCURRENT_DOWNLOADS.store(threads, Ordering::Relaxed);
    }

    let mut client_builder = Client::builder().user_agent(BROWSER_USER_AGENT);
    if let Some(proxy) = &proxy {
        client_builder = client_builder.proxy(reqwest::Proxy::all(proxy)?);
    } else {
        // 未指定 --proxy 时忽略环境变量中的代理。
        client_builder = client_builder.no_proxy();
    }
    let proxied_client = client_builder.build()?;
    // 国内站点直连，不使用代理。
    let direct_client = Client::builder()
        .user_agent(BROWSER_USER_AGENT)
        .no_proxy()
        .build()?;
    // 少数站点 HTTPS 证书无效，仅对这些来源关闭证书校验。
    let insecure_client = Client::builder()
        .user_agent(BROWSER_USER_AGENT)
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .build()?;
    // 中国纪检监察报需要显式检查重定向；验证码/挑战页直接报告，不自动跟随。
    let jjjcb_client = Client::builder()
        .user_agent(BROWSER_USER_AGENT)
        .no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .pool_idle_timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let selected = if sources.is_empty() {
        choose_sources()?
    } else {
        sources
    };
    let rmrb_url = edition_url(date, false)?;
    let overseas_url = edition_url(date, true)?;
    let date_str = date.format("%Y%m%d");
    let output_dir = PathBuf::from(date_str.to_string());

    let menu = source_menu();
    let mut results: Vec<(&str, Result<()>)> = Vec::new();
    for (code, name) in &menu {
        if !selected.contains(code) {
            continue;
        }
        let client = if INSECURE_SOURCES.contains(&code.as_str()) {
            insecure_client.clone()
        } else if DOMESTIC_SOURCES.contains(&code.as_str()) {
            direct_client.clone()
        } else {
            proxied_client.clone()
        };
        let result = match code.as_str() {
            "rmrb" => {
                download_and_merge(
                    &client,
                    rmrb_url.clone(),
                    &output_dir,
                    format!("人民日报-{date_str}.pdf"),
                )
                .await
            }
            "zgtdjzb" => {
                download_and_merge_pdf(&client, date, "中国铁道建筑报", |day| {
                    zgtdjzb_pages(&client, day)
                })
                .await
            }
            "rmrbhwb" => {
                download_and_merge(
                    &client,
                    overseas_url.clone(),
                    &output_dir,
                    format!("人民日报-海外版-{date_str}.pdf"),
                )
                .await
            }
            "jiefang" => download_and_merge_jiefang(&client, date).await,
            "whb" => download_and_merge_wenhui(&client, date).await,
            "whxdx" => {
                download_and_merge_jfdaily(&client, date, "文汇新读写", "whxdx", "whxdx").await
            }
            "zgfnb" => {
                download_and_merge_image(&client, date, "中国妇女报", "zgfnb", |day| {
                    cnwomen_pages(&client, day)
                })
                .await
            }
            "cqrb" => {
                download_and_merge_image(&client, date, "重庆日报", "cqrb", |day| {
                    cqrb_pages(&client, day)
                })
                .await
            }
            "nyrb" => {
                download_and_merge_pdf(&client, date, "农民日报", |day| nyrb_pages(&client, day))
                    .await
            }
            "zgyjglb" => {
                download_and_merge_pdf(&client, date, "中国应急管理报", |day| {
                    aqsc_pages(&client, day)
                })
                .await
            }
            "bdrb_bd" => {
                download_and_merge_pdf(&client, date, "保定日报", |day| bd_pages(&client, day, 1))
                    .await
            }
            "bdwb_bd" => {
                download_and_merge_pdf(&client, date, "保定晚报", |day| bd_pages(&client, day, 2))
                    .await
            }
            "jkb" => {
                download_and_merge_image(&client, date, "健康报", "jkb", |day| {
                    jkb_pages(&client, day, "jkb")
                })
                .await
            }
            "lnjkb" => {
                download_and_merge_image_days(&client, date, "老年健康报", "lnjkb", |day| {
                    jkb_pages(&client, day, "jkwz")
                }, 45)
                .await
            }
            "xsjkb" => {
                download_and_merge_image_days(&client, date, "学生健康报", "xsjkb", |day| {
                    jkb_pages(&client, day, "xsjkb")
                }, 45)
                .await
            }
            "zhgssb" => {
                download_and_merge_image(&client, date, "中华工商时报", "zhgssb", |day| {
                    cbt_pages(&client, day)
                })
                .await
            }
            "xxsb" => {
                download_and_merge_pdf(&client, date, "学习时报", |day| {
                    studytimes_pages(&client, day)
                })
                .await
            }
            "mzyfz" => {
                download_and_merge_image(&client, date, "民主与法制时报", "mzyfz", |day| {
                    mzyfz_pages(&client, day)
                })
                .await
            }
            "zgladb" => {
                download_and_merge_pdf(&client, date, "中国劳动保障报", |day| {
                    clssn_pages(&client, day)
                })
                .await
            }
            "jinanrb" => {
                download_and_merge_image(&client, date, "济南日报", "jinanrb", |day| {
                    jnsb_family_pages(&client, day, "jnrb")
                })
                .await
            }
            "jinansb" => {
                download_and_merge_image(&client, date, "济南时报", "jinansb", |day| {
                    jnsb_family_pages(&client, day, "jnsb")
                })
                .await
            }
            "ddjkb" => {
                download_and_merge_image(&client, date, "当代健康报", "ddjkb", |day| {
                    jnsb_family_pages(&client, day, "ddjkb")
                })
                .await
            }
            "rkjkb" => {
                download_and_merge_image(&client, date, "人口健康报", "rkjkb", |day| {
                    jnsb_family_pages(&client, day, "rkjkb")
                })
                .await
            }
            "zyhyb" => {
                download_and_merge_image(&client, date, "中国远洋海运报", "zyhyb", |day| {
                    cosco_pages(&client, day)
                })
                .await
            }
            "mzb" => {
                download_and_merge_image(&client, date, "中国民族报", "mzb", |day| {
                    reader_ip_pages(&client, day, "https://www.mzb.com.cn", "epaper")
                })
                .await
            }
            "abrb" => {
                download_and_merge_pdf(&client, date, "阿坝日报", |day| abrb_pages(&client, day))
                    .await
            }
            "xnwb" => {
                download_and_merge_image(&client, date, "西宁晚报", "xnwb", |day| {
                    xinair_pages(&client, day, "xiningwb", "10322", XINAIR_BASE)
                })
                .await
            }
            "jqrb" => {
                download_and_merge_image(&client, date, "酒泉日报", "jqrb", |day| {
                    xinair_pages(&client, day, "jqrmt", "10341", XINAIR_BASE)
                })
                .await
            }
            "zgysb" => {
                download_and_merge_image(&client, date, "中国艺术报", "zgysb", |day| {
                    xinair_pages(&client, day, "zgysb", "10228", "https://app.art1995.cn/api")
                })
                .await
            }
            "zgmhb" => {
                download_and_merge_pdf(&client, date, "中国民航报", |day| caac_pages(&client, day))
                    .await
            }
            "cnfood" => {
                download_and_merge_image(&client, date, "中国食品报", "cnfood", |day| {
                    cnfood_pages(&client, day)
                })
                .await
            }
            "rmydb" => {
                download_and_merge_image(&client, date, "人民邮电", "rmydb", |day| {
                    rmydb_pages(&client, day)
                })
                .await
            }
            "zmdxw" => {
                download_and_merge_pdf(&client, date, "中煤地质报", |day| zmdxw_pages(&client, day))
                    .await
            }
            "sxrb" => {
                download_and_merge_image(&client, date, "山西日报", "sxrb", |day| {
                    sxrb_pages(&client, day, "sxrb")
                })
                .await
            }
            "sxwb" => {
                download_and_merge_image(&client, date, "山西晚报", "sxwb", |day| {
                    sxrb_pages(&client, day, "sxwb")
                })
                .await
            }
            "wfrb_wf" => {
                download_and_merge_pdf(&client, date, "潍坊日报", |day| {
                    weifang_pages(&client, day, "wfrb")
                })
                .await
            }
            "wfwb_wf" => {
                download_and_merge_pdf(&client, date, "潍坊晚报", |day| {
                    weifang_pages(&client, day, "wfwb")
                })
                .await
            }
            "ncrb_sc" => {
                download_and_merge_image(&client, date, "南充日报", "ncrb_sc", |day| {
                    nanchong_pages(&client, day, "xncrb.cnncw.cn", "ncrb")
                })
                .await
            }
            "ncwb_sc" => {
                download_and_merge_image(&client, date, "南充晚报", "ncwb_sc", |day| {
                    nanchong_pages(&client, day, "xncwb.cnncw.cn", "ncwb")
                })
                .await
            }
            "ybrb_yb" => {
                download_and_merge_image(&client, date, "宜宾日报", "ybrb_yb", |day| {
                    ybyb_pages(&client, day, 110)
                })
                .await
            }
            "dyrb_sc" => {
                download_and_merge_image(&client, date, "德阳日报", "dyrb_sc", |day| {
                    ybyb_pages(&client, day, 428)
                })
                .await
            }
            "whrb" => {
                download_and_merge_image(&client, date, "威海日报", "whrb", |day| {
                    whnews_pages(&client, day)
                })
                .await
            }
            "wushan" => {
                download_and_merge_image(&client, date, "巫山报", "wushan", |day| {
                    cqliving_pages(&client, day, "2")
                })
                .await
            }
            "bnrb" => {
                download_and_merge_image(&client, date, "巴南日报", "bnrb", |day| {
                    cqliving_pages(&client, day, "34")
                })
                .await
            }
            "ddk" => {
                download_and_merge_image(&client, date, "大渡口", "ddk", |day| {
                    cqliving_pages(&client, day, "39")
                })
                .await
            }
            "csrb_cq" => {
                download_and_merge_image(&client, date, "长寿日报", "csrb_cq", |day| {
                    cqliving_pages(&client, day, "6")
                })
                .await
            }
            "wldsb" => {
                download_and_merge_image(&client, date, "武陵都市报", "wldsb", |day| {
                    cqliving_pages(&client, day, "26")
                })
                .await
            }
            "fdrb" => {
                download_and_merge_image(&client, date, "丰都日报", "fdrb", |day| {
                    cqliving_pages(&client, day, "31")
                })
                .await
            }
            "bbb" => {
                download_and_merge_image(&client, date, "北碚报", "bbb", |day| {
                    cqliving_pages_with(&client, day, "15", CQLIVING_EX_API, ".html")
                })
                .await
            }
            "jlb" => {
                download_and_merge_image(&client, date, "九龙报", "jlb", |day| {
                    cqliving_pages(&client, day, "33")
                })
                .await
            }
            "rcb" => {
                download_and_merge_image(&client, date, "荣昌报", "rcb", |day| {
                    rc_pages(&client, day)
                })
                .await
            }
            "csgyb" => {
                download_and_merge_image(&client, date, "慈善公益报", "csgyb", |day| {
                    csgyb_pages(&client, day)
                })
                .await
            }
            "gyrb_sc" => {
                download_and_merge_pdf(&client, date, "广元日报", |day| gyrm_pages(&client, day))
                    .await
            }
            "bzrb_sc" => {
                download_and_merge_image(&client, date, "巴中日报", "bzrb_sc", |day| {
                    bazhong_pages(&client, day)
                })
                .await
            }
            "masrb" => {
                download_and_merge_image(&client, date, "马鞍山日报", "masrb", |day| {
                    mass_jzt_pages(&client, day, "masrb")
                })
                .await
            }
            "jjwb_jx" => {
                download_and_merge_pdf(&client, date, "经济晚报", |day| cnjjwb_pages(&client, day))
                    .await
            }
            "syrb_sy" => {
                download_and_merge_image(&client, date, "十堰日报", "syrb_sy", |day| {
                    shiyan_pages(&client, day, "syrb")
                })
                .await
            }
            "sywb_sy" => {
                download_and_merge_image(&client, date, "十堰晚报", "sywb_sy", |day| {
                    shiyan_pages(&client, day, "sywb")
                })
                .await
            }
            "swrb" => {
                download_and_merge_image(&client, date, "汕尾日报", "swrb", |day| {
                    shanwei_pages(&client, day)
                })
                .await
            }
            "zgzqb" => {
                download_and_merge_pdf(&client, date, "中国证券报", |day| zqsb_pages(&client, day))
                    .await
            }
            "zgzlb" => download_and_merge_zgzlb(&client, date).await,
            "nshw" => {
                download_and_merge_image(&client, date, "中国农村信用合作报", "nshw", |day| {
                    nshw_pages(&client, day)
                })
                .await
            }
            "qiushi" => download_and_merge_qiushi(&client, date).await,
            "cgp_ip" => {
                download_and_merge_image(&client, date, "中国政府采购报", "cgp_ip", |day| {
                    reader_ip_pages(&client, day, "http://114.118.9.73:81", "zcb/epaper")
                })
                .await
            }
            "cjb_ip" => {
                download_and_merge_image(&client, date, "中国财经报", "cjb_ip", |day| {
                    reader_ip_pages(&client, day, "http://114.118.9.73", "epaper")
                })
                .await
            }
            "srb" => {
                download_and_merge_pdf(&client, date, "上饶日报", |day| srb_pages(&client, day)).await
            }
            "xywb" => {
                download_and_merge_image(&client, date, "浔阳晚报", "xywb", |day| {
                    xywb_pages(&client, day)
                })
                .await
            }
            "kfrb" => {
                download_and_merge_image(&client, date, "开封日报", "kfrb", |day| {
                    kf_pages(&client, day, "kfrb")
                })
                .await
            }
            "blwb" => {
                download_and_merge_image(&client, date, "汴梁晚报", "blwb", |day| {
                    kf_pages(&client, day, "blwb")
                })
                .await
            }
            "wjwb" => {
                download_and_merge_image(&client, date, "皖江晚报", "wjwb", |day| {
                    mass_jzt_pages(&client, day, "wjwb")
                })
                .await
            }
            "zgxmsyb" => {
                download_and_merge_pdf(&client, date, "中国畜牧兽医报", |day| {
                    xmb_pages(&client, day)
                })
                .await
            }
            "yyb_cn" => {
                download_and_merge_pdf(&client, date, "中国渔业报", |day| yyb_pages(&client, day))
                    .await
            }
            "ntrb" => {
                download_and_merge_pdf(&client, date, "南通日报", |day| {
                    ntfabu_pages(&client, day, "ntrbszb")
                })
                .await
            }
            "jhwb" => {
                download_and_merge_pdf(&client, date, "江海晚报", |day| {
                    ntfabu_pages(&client, day, "jhwbszb")
                })
                .await
            }
            "hscb" => {
                download_and_merge_pdf(&client, date, "华声晨报", |day| hscb_pages(&client, day))
                    .await
            }
            "ngzb" => {
                download_and_merge_image(&client, date, "南国早报", "ngzb", |day| {
                    gxrb_family_pages(&client, day, "ngzb")
                })
                .await
            }
            "ddshb" => {
                download_and_merge_image(&client, date, "当代生活报", "ddshb", |day| {
                    gxrb_family_pages(&client, day, "ddshb")
                })
                .await
            }
            "ngjb" => {
                download_and_merge_image(&client, date, "南国今报", "ngjb", |day| {
                    gxrb_family_pages(&client, day, "ngjb")
                })
                .await
            }
            "ngcb" => {
                download_and_merge_image(&client, date, "南国城报", "ngcb", |day| {
                    gxrb_family_pages(&client, day, "ngcb")
                })
                .await
            }
            "jjrb" => download_and_merge_jingji(&client, date).await,
            "jfjb" => download_and_merge_jfjb(&client, date).await,
            "zggfb" => download_and_merge_zggfb(&client, date).await,
            "bjnews" => download_and_merge_bjnews(&client, date).await,
            "kjrb" => download_and_merge_stdaily(&client, date).await,
            "qdrb" => {
                download_and_merge_listed(&client, date, "青岛日报", |day| {
                    format!(
                        "https://epaper.qingdaonews.com/qdrb/html/{}-{:02}/{:02}/node_1.htm",
                        day.format("%Y"),
                        day.month(),
                        day.day()
                    )
                })
                .await
            }
            "hljrb" => {
                download_and_merge_listed(&client, date, "黑龙江日报", |day| {
                    format!(
                        "http://epaper.hljnews.cn/hljrb/pc/layout/{}{}/{:02}/node_01.html",
                        day.format("%Y"),
                        day.format("%m"),
                        day.day()
                    )
                })
                .await
            }
            "scrb" => download_and_merge_sichuan(&client, date).await,
            "scjjrb" => download_and_merge_scjjrb(&client, date).await,
            "lb" => download_and_merge_epaper(&client, date, "国家电网-亮报", "lb", "https://epaper.sgcctop.com/lb/{stamp}/").await,
            "gjdwb" => download_and_merge_epaper(&client, date, "国家电网-国家电网报", "gjdwb", "https://epaper.sgcctop.com/{stamp}/").await,
            "jjjcb" => download_and_merge_jjjcb(&jjjcb_client, date).await,
            "ccrb" => download_and_merge_ccrb(&client, date).await,
            "ccwb_cc" => download_and_merge_ccwb(&client, date).await,
            "szrb_sui" => {
                download_and_merge_pdf(&client, date, "随州日报", |day| suizhou_pages(&client, day))
                    .await
            }
            "cdrb" => download_and_merge_cdrb(&client, date).await,
            "jndsb" => download_and_merge_jndsb(&client, date).await,
            "jxfzb" => download_and_merge_jxfzb(&client, date).await,
            "hrb" => download_and_merge_hrb(&client, date).await,
            "cswb_cs" => download_and_merge_changsha_evening(&client, date).await,
            "wlmqwb" => download_and_merge_wulumuqi(&client, date).await,
            "xmrb" => download_and_merge_xmrb(&client, date).await,
            "xmwb_xm" => download_and_merge_xmwb(&client, date).await,
            "syzk" => download_and_merge_commontalk(&client, date).await,
            "xmzk" => download_and_merge_xmzk(&client, date).await,
            "jtzk" => download_and_merge_jtzk(&client, date).await,
            "zmdrb" => download_and_merge_zmdrb(&client, date).await,
            "tzwb_zmd" => download_and_merge_tzwb_zmd(&client, date).await,
            "jnrb_jn" => download_and_merge_jnrb(&client, date).await,
            "hbqn" => download_and_merge_hbqn(&client, date).await,
            "ynrb" => download_and_merge_yunnan(&client, date).await,
            "zgwhb" => download_and_merge_ccmedaily(&client, date).await,
            "ccwb" => download_and_merge_chuncheng(&client, date).await,
            "mzsb" => download_and_merge_mzsb(&client, date).await,
            "dzxqb" => {
                download_and_merge_image(&client, date, "滇中新区报", "dzxqb", |day| {
                    yunnan_pages_for(&client, day, "https://dzxqb.yunnan.cn")
                })
                .await
            }
            "ynlnb" => {
                download_and_merge_image(&client, date, "云南老年报", "ynlnb", |day| {
                    yunnan_pages_for(&client, day, "https://ynlnb.yunnan.cn")
                })
                .await
            }
            "nmgfzb" => download_and_merge_pdf(&client, date, "内蒙古法制报", |day| {
                xpaper_pages(&client, day, "http://www.nmgfzb.cn/xpaper")
            })
            .await,
            "scgrrb" => download_and_merge_pdf(&client, date, "四川工人日报", |day| {
                xpaper_pages(&client, day, "http://dzb.51grb.com/")
            })
            .await,
            "sxworker" => download_and_merge_pdf(&client, date, "陕西工人报", |day| {
                xpaper_pages(&client, day, "http://paper.sxworker.com/")
            })
            .await,
            "bzrb" => {
                download_and_merge_pdf(&client, date, "滨州日报", |day| bzrb_pages(&client, day)).await
            }
            "gdkjb" => {
                download_and_merge_pdf(&client, date, "广东科技报", |day| gdkjb_pages(&client, day)).await
            }
            "sxqnb" => {
                download_and_merge_pdf(&client, date, "山西青年报", |day| sxqnb_pages(&client, day)).await
            }
            "xjrb" => {
                download_and_merge_image(&client, date, "新疆日报", "xjrb", |day| xjrb_pages(&client, day))
                    .await
            }
            "nd" => download_and_merge_nandu(&client, date).await,
            "hhhtrb" => download_and_merge_hhhtrb(&client, date).await,
            "hkrb" => download_and_merge_hkrb(&client, date).await,
            "hgrb" => {
                download_and_merge_pdf(&client, date, "黄冈日报", |day| hgrb_pages(&client, day)).await
            }
            "jzrb_hb" => {
                download_and_merge_pdf(&client, date, "荆州日报", |day| jzrb_hb_pages(&client, day)).await
            }
            "hsrb_hs" => {
                download_and_merge_image(&client, date, "黄石日报", "hsrb_hs", |day| {
                    hash_flipbook_pages(&client, day, "http://epaper.6537777.com/hsrb/")
                })
                .await
            }
            "dcwb" => {
                download_and_merge_image(&client, date, "东楚晚报", "dcwb", |day| {
                    hash_flipbook_pages(&client, day, "http://epaper.6537777.com/dcwb/")
                })
                .await
            }
            "cenews" => {
                download_and_merge_image(&client, date, "中国环境报", "cenews", |day| {
                    hash_flipbook_pages(&client, day, "http://epaper.cenews.com.cn/")
                })
                .await
            }
            "ht" => {
                download_and_merge_image(&client, date, "Hindustan Times", "ht", |day| ht_pages(&client, day)).await
            }
            "ttindia" => {
                download_and_merge_image(&client, date, "Telegraph India", "ttindia", |day| {
                    ttindia_pages(&client, day)
                })
                .await
            }
            "scfzb" => {
                download_and_merge_image(&client, date, "四川法治报", "scfzb", |day| {
                    scfzb_pages(&client, day)
                })
                .await
            }
            "gjdb" => {
                download_and_merge_pdf(&client, date, "各界导报", |day| gjdb_pages(&client, day)).await
            }
            "fzshb" => {
                download_and_merge_pdf(&client, date, "贵州法治报", |day| fzshb_pages(&client, day)).await
            }
            "hxdsb" => {
                download_and_merge_pdf(&client, date, "华西都市报", |day| hxdsb_pages(&client, day))
                    .await
            }
            "cnstock" => {
                download_and_merge_pdf(&client, date, "上海证券报", |day| cnstock_pages(&client, day))
                    .await
            }
            "hunanrb" => {
                download_and_merge_pdf(&client, date, "湖南日报", |day| hunan_pages(&client, day))
                    .await
            }
            "xzrb" => {
                download_and_merge_pdf(&client, date, "西藏日报", |day| tibet_pages(&client, day))
                    .await
            }
            "zjrb" => {
                download_and_merge_pdf(&client, date, "浙江日报", |day| zjrb_pages(&client, day)).await
            }
            "tarb" => {
                download_and_merge_pdf(&client, date, "泰安日报", |day| taianrb_pages(&client, day)).await
            }
            "bjmtgnews" => {
                download_and_merge_pdf(&client, date, "京西时报", |day| bjmtgnews_pages(&client, day))
                    .await
            }
            "zgsyb" => {
                download_and_merge_image(&client, date, "中国石油报", "zgsyb", |day| {
                    zgsyb_pages(&client, day)
                })
                .await
            }
            "zgshb" => {
                download_and_merge_image(&client, date, "中国石化报", "zgshb", |day| {
                    sinopec_pages(&client, day)
                })
                .await
            }
            "zgjyb" => {
                download_and_merge_image(&client, date, "中国教育报", "zgjyb", |day| {
                    zgjyb_pages(&client, day)
                })
                .await
            }
            "zgshb_sh" => {
                download_and_merge_image(&client, date, "中国社会报", "zgshb_sh", |day| {
                    shehui_pages(&client, day)
                })
                .await
            }
            "rmga" => {
                download_and_merge_image(&client, date, "人民公安报", "rmga", |day| {
                    cpd_pages(&client, day, "rmga")
                })
                .await
            }
            "jtaqzk" => {
                download_and_merge_image(&client, date, "交通安全周刊", "jtaqzk", |day| {
                    cpd_pages(&client, day, "jtaqzk")
                })
                .await
            }
            "xxsb_gz" => {
                download_and_merge_image(&client, date, "信息时报", "xxsb_gz", |day| {
                    xxsb_pages(&client, day)
                })
                .await
            }
            "zgkxb" => {
                download_and_merge_pdf(&client, date, "中国科学报", |day| {
                    sciencenet_pages(&client, day, "https://news.sciencenet.cn")
                })
                .await
            }
            "yxkxb" => {
                download_and_merge_pdf(&client, date, "医学科学报", |day| {
                    sciencenet_pages(&client, day, "https://medical.sciencenet.cn")
                })
                .await
            }
            "ybrb" => {
                download_and_merge_image(&client, date, "延边日报", "ybrb", |day| {
                    ybrb_pages(&client, day)
                })
                .await
            }
            "pudong" => {
                download_and_merge_pdf(&client, date, "浦东时报", |day| {
                    yunpaper_pages(&client, day, "https://pudong-epaper.shmedia.tech/Media/pdsb/{date}")
                })
                .await
            }
            "jsgrb" => {
                download_and_merge_pdf(&client, date, "江苏工人报", |day| {
                    yunpaper_pages(&client, day, "https://epaper.jsgrb.com/Media/jsgrb/{date}")
                })
                .await
            }
            "sqrb" => {
                download_and_merge_pdf(&client, date, "宿迁日报", |day| {
                    yunpaper_pages(&client, day, "https://epaper.sqdaily.com/Media/sqrb/{date}")
                })
                .await
            }
            "jyrb" => {
                download_and_merge_pdf(&client, date, "江阴日报", |day| {
                    yunpaper_pages(&client, day, "http://epaper.routeryun.com/Media/jiangyin/{date}")
                })
                .await
            }
            "hmrb" => {
                download_and_merge_pdf(&client, date, "海门日报", |day| {
                    yunpaper_pages(&client, day, "http://epaper.routeryun.com/Media/hmrb/{date}")
                })
                .await
            }
            "dyrb_dy" => {
                download_and_merge_pdf(&client, date, "丹阳日报", |day| {
                    yunpaper_pages(&client, day, "https://dyrb.yunpaper.cn/Media/dyrb/{date}")
                })
                .await
            }
            "csrb" => {
                download_and_merge_pdf(&client, date, "常熟日报", |day| {
                    yunpaper_pages(&client, day, "https://csrb.yunpaper.cn/Media/csrb/{date}")
                })
                .await
            }
            "wujin" => {
                download_and_merge_pdf(&client, date, "武进日报", |day| {
                    yunpaper_pages(&client, day, "http://epaper.routeryun.com/Media/wujin/{date}")
                })
                .await
            }
            "dtdaily" => {
                download_and_merge_pdf(&client, date, "东台日报", |day| {
                    yunpaper_pages(&client, day, "http://digital.dtxww.com/Media/dtrb/{date}")
                })
                .await
            }
            "wjrb" => {
                download_and_merge_pdf(&client, date, "吴江日报", |day| {
                    yunpaper_pages(&client, day, "https://wjrb.yunpaper.cn/Media/wjrb/{date}")
                })
                .await
            }
            "jsjyb" => {
                download_and_merge_pdf(&client, date, "江苏教育报", |day| {
                    yunpaper_pages(&client, day, "http://epaper.jsenews.com/Media/jsjyb/{date}")
                })
                .await
            }
            "dfsports" => {
                download_and_merge_pdf(&client, date, "东方体育日报", |day| dfsports_pages(&client, day))
                    .await
            }
            "shxwcb" => {
                download_and_merge_pdf(&client, date, "新闻晨报", |day| shxwcb_pages(&client, day))
                    .await
            }
            "qnb" => {
                download_and_merge_pdf(&client, date, "青年报", |day| qnb_pages(&client, day)).await
            }
            "cnfund" => {
                download_and_merge_pdf(&client, date, "中国基金报", |day| chnfund_pages(&client, day))
                    .await
            }
            "rmzxb" => {
                download_and_merge_image(&client, date, "人民政协报", "rmzxb", |day| {
                    rmzxb_pages(&client, day)
                })
                .await
            }
            "zgyz" => {
                download_and_merge_pdf(&client, date, "中国邮政报", |day| zgyz_pages(&client, day)).await
            }
            "qbrb" => {
                download_and_merge_image(&client, date, "侨报日报", "qbrb", |day| {
                    qbrb_pages(&client, day)
                })
                .await
            }
            "mxtzb" => {
                download_and_merge_image(&client, date, "美西电子报", "mxtzb", |day| {
                    uschinapress_pages(&client, day)
                })
                .await
            }
            "zgxw" => {
                download_and_merge_image(&client, date, "中国新闻", "zgxw", |day| {
                    zgxw_pages(&client, day)
                })
                .await
            }
            "cmrnn" => {
                download_and_merge_image(&client, date, "中国市场监管报", "cmrnn", |day| {
                    cmrnn_pages(&client, day)
                })
                .await
            }
            "zgxxb" => {
                download_and_merge_image(&client, date, "中国信息报", "zgxxb", |day| {
                    zgxxb_pages(&client, day)
                })
                .await
            }
            "zscqb" => {
                download_and_merge_pdf(&client, date, "中国知识产权报", |day| zscqb_pages(&client, day))
                    .await
            }
            "zgsb" => {
                download_and_merge_pdf(&client, date, "中国商报", |day| zgsb_pages(&client, day)).await
            }
            "qxb" => {
                download_and_merge_pdf(&client, date, "中国气象报", |day| qxb_pages(&client, day)).await
            }
            "cnpharm" => {
                download_and_merge_pdf(&client, date, "中国医药报", |day| cnpharm_pages(&client, day))
                    .await
            }
            "rmfyb" => {
                download_and_merge_pdf(&client, date, "人民法院报", |day| rmfyb_pages(&client, day)).await
            }
            "jjckb" => {
                download_and_merge_image(&client, date, "经济参考报", "jjckb", |day| {
                    jjckb_pages(&client, day)
                })
                .await
            }
            "zgxfz" => {
                download_and_merge_image(&client, date, "中国消费者报", "zgxfz", |day| {
                    zgxfz_pages(&client, day)
                })
                .await
            }
            "jydb" => {
                download_and_merge_pdf(&client, date, "教育导报", |day| jydb_pages(&client, day)).await
            }
            "hkcd" => {
                download_and_merge_pdf(&client, date, "香港商报", |day| hkcd_pages(&client, day)).await
            }
            "amrb" => {
                download_and_merge_image(&client, date, "澳门日报", "amrb", |day| {
                    macaodaily_pages(&client, day)
                })
                .await
            }
            "exmoo" => {
                download_and_merge_image(&client, date, "澳门力报", "exmoo", |day| {
                    exmoo_pages(&client, day)
                })
                .await
            }
            "mdt" => {
                download_and_merge_pdf(&client, date, "澳門每日時報", |day| mdt_pages(&client, day))
                    .await
            }
            "chengpou" => {
                download_and_merge_pdf(&client, date, "正報", |day| chengpou_pages(&client, day)).await
            }
            "ydn" => {
                download_and_merge_pdf(&client, date, "台湾青年日报", |day| ydn_pages(&client, day)).await
            }
            "xxcb" => {
                download_and_merge_pdf(&client, date, "潇湘晨报", |day| xxcb_pages(&client, day)).await
            }
            "cdsb" => {
                download_and_merge_image(&client, date, "成都商报", "cdsb", |day| {
                    cdsb_pages(&client, day)
                })
                .await
            }
            "sxrb_sn" => {
                download_and_merge_image(&client, date, "陕西日报", "sxrb_sn", |day| {
                    sxrb_sn_pages(&client, day)
                })
                .await
            }
            "szdaily" => {
                download_and_merge_pdf(&client, date, "shenzhenDaily", |day| {
                    szdaily_pages(&client, day)
                })
                .await
            }
            "xwb" => download_and_merge_xwb(&client, date).await,
            "bjsb" => download_and_merge_bbt(&client, date).await,
            "thai" => download_and_merge_thai(&client, date).await,
            "llrb" => {
                download_and_merge_luliang(&client, date, "xyllrb", "吕梁日报", "llrb").await
            }
            "llwb" => {
                download_and_merge_luliang(&client, date, "xyllwb", "吕梁晚报", "llwb").await
            }
            "eeds" => {
                download_and_merge_image(&client, date, "鄂尔多斯日报", "eeds", |day| {
                    eeds_pages(&client, day)
                })
                .await
            }
            "rysb" => {
                download_and_merge_image(&client, date, "乳业时报", "rysb", |day| {
                    rysb_pages(&client, day)
                })
                .await
            }
            "bdcb" => {
                download_and_merge_image(&client, date, "半岛晨报", "bdcb", |day| {
                    bdcb_pages(&client, day)
                })
                .await
            }
            "wzrb_gx" => {
                download_and_merge_image(&client, date, "梧州日报", "wzrb_gx", |day| {
                    wuzhou_pages(&client, day)
                })
                .await
            }
            "bzb" => {
                download_and_merge_image(&client, date, "亳州晚报", "bzb", |day| {
                    bzb_pages(&client, day)
                })
                .await
            }
            "jjrb_jiu" => {
                download_and_merge_image(&client, date, "九江日报", "jjrb_jiu", |day| {
                    jjrb_pages(&client, day)
                })
                .await
            }
            "xyrb_jx" => {
                download_and_merge_pdf(&client, date, "新余日报", |day| {
                    xyrb_jx_pages(&client, day)
                })
                .await
            }
            "fzrb_jx" => {
                download_and_merge_image(&client, date, "抚州日报", "fzrb_jx", |day| {
                    fzrb_jx_pages(&client, day)
                })
                .await
            }
            "jgsb" => {
                download_and_merge_image(&client, date, "井冈山报", "jgsb", |day| {
                    jgsb_pages(&client, day)
                })
                .await
            }
            "fyrb" => {
                download_and_merge_pdf(&client, date, "阜阳日报", |day| {
                    fuyang_pages(&client, day, "fyrb")
                })
                .await
            }
            "yzwb_fy" => {
                download_and_merge_pdf(&client, date, "颍州晚报", |day| {
                    fuyang_pages(&client, day, "yzwb")
                })
                .await
            }
            "hsb" => {
                download_and_merge_image(&client, date, "华商报", "hsb", |day| {
                    hsb_pages(&client, day)
                })
                .await
            }
            "lzrb_sc" => {
                download_and_merge_image(&client, date, "泸州日报", "lzrb_sc", |day| {
                    luzhou_pages(&client, day, "lzrb")
                })
                .await
            }
            "cjdsb" => {
                download_and_merge_image(&client, date, "川江都市报", "cjdsb", |day| {
                    luzhou_pages(&client, day, "cjdsb")
                })
                .await
            }
            "mzrb_mz" => {
                download_and_merge_image(&client, date, "梅州日报", "mzrb_mz", |day| {
                    mzrb_pages(&client, day)
                })
                .await
            }
            "njrb_sc" => {
                download_and_merge_image(&client, date, "内江日报", "njrb_sc", |day| {
                    neijiang_pages(&client, day)
                })
                .await
            }
            "lcrb_lc" => {
                download_and_merge_image(&client, date, "临沧日报", "lcrb_lc", |day| {
                    lincang_pages(&client, day)
                })
                .await
            }
            "qdnrb" => {
                download_and_merge_image(&client, date, "黔东南日报", "qdnrb", |day| {
                    qdnrb_pages(&client, day)
                })
                .await
            }
            "glb_qh" => {
                download_and_merge_image(&client, date, "果洛报", "glb_qh", |day| {
                    guoluo_pages(&client, day)
                })
                .await
            }
            "yzrb_yong" => {
                download_and_merge_image(&client, date, "永州日报", "yzrb_yong", |day| {
                    yongzhou_pages(&client, day)
                })
                .await
            }
            "czrb_hun" => {
                download_and_merge_pdf(&client, date, "郴州日报", |day| chenzhou_pages(&client, day))
                    .await
            }
            "zjb_zuo" => {
                download_and_merge_pdf(&client, date, "左江日报", |day| zuojiang_pages(&client, day))
                    .await
            }
            "hsrb_heng" => {
                download_and_merge_pdf(&client, date, "衡水日报", |day| {
                    hengshui_pages(&client, day, "hengsrb")
                })
                .await
            }
            "hswb_heng" => {
                download_and_merge_pdf(&client, date, "衡水晚报", |day| {
                    hengshui_pages(&client, day, "hengswb")
                })
                .await
            }
            "bynerb" => {
                download_and_merge_image(&client, date, "巴彦淖尔日报", "bynerb", |day| {
                    bayannaoer_pages(&client, day, "bynerb")
                })
                .await
            }
            "bynewb" => {
                download_and_merge_image(&client, date, "巴彦淖尔晚报", "bynewb", |day| {
                    bayannaoer_pages(&client, day, "bynewb")
                })
                .await
            }
            "qqhrrb" => {
                download_and_merge_image(&client, date, "齐齐哈尔日报", "qqhrrb", |day| {
                    qqhr_pages(&client, day, 15)
                })
                .await
            }
            "qqhrwb" => {
                download_and_merge_image(&client, date, "鹤城晚报", "qqhrwb", |day| {
                    qqhr_pages(&client, day, 16)
                })
                .await
            }
            "lyrb_ly" => {
                download_and_merge_pdf(&client, date, "洛阳日报", |day| luoyang_pages(&client, day))
                    .await
            }
            "yiyang" => {
                download_and_merge_image(&client, date, "益阳日报", "yiyang", |day| {
                    yiyang_pages(&client, day)
                })
                .await
            }
            "cdrb_cd" => {
                download_and_merge_image(&client, date, "常德日报", "cdrb_cd", |day| {
                    changde_pages(&client, day, "cdrb")
                })
                .await
            }
            "cdwb_cd" => {
                download_and_merge_image(&client, date, "常德晚报", "cdwb_cd", |day| {
                    changde_pages(&client, day, "cdwb")
                })
                .await
            }
            "byrb_by" => {
                download_and_merge_image(&client, date, "白银日报", "byrb_by", |day| {
                    xinair_pages(&client, day, "byrm", "10349", XINAIR_BASE)
                })
                .await
            }
            "dhtjb" => {
                download_and_merge_image(&client, date, "德宏团结报", "dhtjb", |day| {
                    dhtjb_pages(&client, day)
                })
                .await
            }
            "zgrb" => {
                download_and_merge_pdf(&client, date, "自贡日报", |day| zigong_pages(&client, day))
                    .await
            }
            "zwrb" => {
                download_and_merge_image(&client, date, "中卫日报", "zwrb", |day| {
                    zhongwei_pages(&client, day)
                })
                .await
            }
            "xyrb_xy" => {
                download_and_merge_image(&client, date, "咸阳日报", "xyrb_xy", |day| {
                    xianyang_pages(&client, day)
                })
                .await
            }
            "dzrb_dz" => {
                download_and_merge_image(&client, date, "德州日报", "dzrb_dz", |day| {
                    dezhou_pages(&client, day)
                })
                .await
            }
            "harb_ha" => {
                download_and_merge_image(&client, date, "淮安日报", "harb_ha", |day| {
                    huai_pages(&client, day)
                })
                .await
            }
            "jswmb" => {
                download_and_merge_pdf(&client, date, "精神文明报", |day| jswmb_pages(&client, day))
                    .await
            }
            "zgzyyb" => {
                download_and_merge_pdf(&client, date, "中国中医药报", |day| zgzyyb_pages(&client, day))
                    .await
            }
            "zzrsb" => {
                download_and_merge_pdf(&client, date, "中国组织人事报", |day| zzrsb_pages(&client, day))
                    .await
            }
            "zhhz" => {
                download_and_merge_pdf(&client, date, "中华合作时报", |day| zhhz_pages(&client, day)).await
            }
            "zgnz" => {
                download_and_merge_pdf(&client, date, "中国农资", |day| zgnz_pages(&client, day))
                    .await
            }
            "hcwb" => {
                download_and_merge_pdf(&client, date, "河池日报", |day| hcwb_pages(&client, day)).await
            }
            "zgkyb" => {
                download_and_merge_pdf(&client, date, "中国矿业报", |day| zgkyb_pages(&client, day))
                    .await
            }
            "zrzyb" => {
                download_and_merge_pdf(&client, date, "中国自然资源报", |day| zrzyb_pages(&client, day))
                    .await
            }
            "cannews" => {
                download_and_merge_pdf(&client, date, "中国航空报", |day| cannews_pages(&client, day))
                    .await
            }
            "kpsb" => {
                download_and_merge_pdf(&client, date, "科普时报", |day| kpsb_pages(&client, day)).await
            }
            "cgpnews" => {
                download_and_merge_image(&client, date, "中国政府采购报", "cgpnews", |day| {
                    cgpnews_pages(&client, day)
                })
                .await
            }
            "gyrb_gy" => {
                download_and_merge_image(&client, date, "贵阳日报", "gyrb_gy", |day| {
                    guiyang_pages(&client, day, "rb.gywb.cn", "gyrb")
                })
                .await
            }
            "gywb" => {
                download_and_merge_image(&client, date, "贵阳晚报", "gywb", |day| {
                    guiyang_pages(&client, day, "wb.gywb.cn", "gywb")
                })
                .await
            }
            "tkp" => {
                download_and_merge_pdf(&client, date, "大公报", |day| wenweipo_pages(&client, day, "tkp")).await
            }
            "wwp" => {
                download_and_merge_pdf(&client, date, "香港文汇报", |day| wenweipo_pages(&client, day, "wwp")).await
            }
            "tkp_os" => {
                download_and_merge_pdf(&client, date, "大公报海外版", |day| wenweipo_pages(&client, day, "tkp-os")).await
            }
            "wwp_os" => {
                download_and_merge_pdf(&client, date, "文汇报海外版", |day| wenweipo_pages(&client, day, "wwp-os")).await
            }
            "xfrb" => {
                download_and_merge_pdf(&client, date, "消费日报", |day| {
                    qpaper_pages(&client, day, "http://dzb.xfrb.com.cn")
                })
                .await
            }
            "zgdyb" => {
                download_and_merge_pdf(&client, date, "中国电影报", |day| {
                    qpaper_pages(&client, day, "https://chinafilmnews.cn")
                })
                .await
            }
            "mrdx" => {
                download_and_merge_image(&client, date, "新华每日电讯", "mrdx", |day| {
                    mrdx_pages(&client, day)
                })
                .await
            }
            "lhrb" => {
                download_and_merge_pdf(&client, date, "联合日报", |day| lhrb_pages(&client, day)).await
            }
            "wzrb" => {
                download_and_merge_pdf(&client, date, "温州日报", |day| wendu_pages(&client, day, "wzrb")).await
            }
            "wzwb" => {
                download_and_merge_pdf(&client, date, "温州晚报", |day| wendu_pages(&client, day, "wzwb")).await
            }
            "wzdsb" => {
                download_and_merge_pdf(&client, date, "温州都市报", |day| wendu_pages(&client, day, "wzdsb")).await
            }
            "dtxw" => {
                download_and_merge_pdf(&client, date, "洞头新闻", |day| wendu_pages(&client, day, "dtxw")).await
            }
            "zgjjsb" => {
                download_and_merge_pdf(&client, date, "中国经济时报", |day| jjsb_pages(&client, day)).await
            }
            "xmwb" => {
                download_and_merge_pdf(&client, date, "新民晚报", |day| xinmin_pages(&client, day)).await
            }
            "grrb" => {
                download_and_merge_pdf_with(
                    &client,
                    date,
                    "工人日报",
                    |day| worker_pages(&client, day),
                    Some(worker_pdf_label),
                )
                .await
            }
            "gxrb" => {
                download_and_merge_pdf(&client, date, "广西日报", |day| guangxi_pages(&client, day)).await
            }
            other => {
                if let Some((_, paper_name, template)) =
                    LISTED_PAPERS.iter().find(|(code, _, _)| *code == other)
                {
                    download_and_merge_listed(&client, date, paper_name, |day| {
                        expand_date_template(template, day)
                    })
                    .await
                } else if let Some(paper) = NODE_PAPERS.iter().find(|paper| paper.code == other) {
                    download_and_merge_node(&client, date, paper).await
                } else if let Some((code, name, paper)) =
                    XIANCN_PAPERS.iter().find(|(code, _, _)| *code == other)
                {
                    download_and_merge_xiancn(&client, date, code, name, paper).await
                } else if let Some((code, name, paper)) =
                    FZNEWS_PAPERS.iter().find(|(code, _, _)| *code == other)
                {
                    download_and_merge_fznews(&client, date, code, name, paper).await
                } else if let Some((code, name, paper, number)) =
                    HZDAILY_PAPERS.iter().find(|(code, _, _, _)| *code == other)
                {
                    download_and_merge_hzdaily(&client, date, code, name, paper, *number).await
                } else if let Some((code, name, paper)) =
                    YINCHUAN_PAPERS.iter().find(|(code, _, _)| *code == other)
                {
                    download_and_merge_yinchuan(&client, date, code, name, paper).await
                } else if let Some((code, name, host, first_page)) =
                    HUBEI_PAPERS.iter().find(|(code, _, _, _)| *code == other)
                {
                    download_and_merge_hubei(&client, date, code, name, host, first_page).await
                } else if let Some((_, paper_name, prefix, template, resource)) =
                    ISSUE_PAPERS.iter().find(|(code, _, _, _, _)| *code == other)
                {
                    download_and_merge_issue(&client, date, paper_name, prefix, template, *resource)
                        .await
                } else if let Some((code, name, paper)) =
                    VOC_PAPERS.iter().find(|(code, _, _)| *code == other)
                {
                    download_and_merge_voc(&client, date, code, name, paper).await
                } else if let Some((paper_code, paper_name, host)) =
                    BJD_PAPERS.iter().find(|(code, _, _)| *code == other)
                {
                    download_and_merge_bjd(&client, date, paper_code, paper_name, host).await
                } else if let Some((_, pub_code, paper_name, output_prefix)) = CHINA_DAILY_PUBLICATIONS
                    .iter()
                    .find(|(source_id, _, _, _)| *source_id == other)
                {
                    download_and_merge_china_daily(
                        &client,
                        date,
                        pub_code,
                        paper_name,
                        output_prefix,
                    )
                    .await
                } else if let Some((paper_code, paper_name, layout_template)) = IMAGE_PAPERS
                    .iter()
                    .find(|(code, _, _)| *code == other)
                {
                    download_and_merge_amuc(
                        &client,
                        date,
                        paper_code,
                        paper_name,
                        layout_template,
                    )
                    .await
                } else if let Some((paper_code, paper_name)) = WEIBOO_PUBLICATIONS
                    .iter()
                    .find(|(code, _)| code.to_ascii_lowercase() == other)
                {
                    download_and_merge_weiboo(&client, date, paper_code, paper_name).await
                } else {
                    let (edition_code, edition_name, output_prefix) = WORLD_JOURNAL_EDITIONS
                        .iter()
                        .map(|(code, name)| (*code, *name, "世界日报"))
                        .chain(
                            WORLD_JOURNAL_WEEKLIES
                                .iter()
                                .map(|(code, name)| (*code, *name, "世界周刊")),
                        )
                        .find(|(code, _, _)| format!("wj-{}", code.to_ascii_lowercase()) == other)
                        .expect("menu contains every edition");
                    download_and_merge_world_journal(
                        &client,
                        date,
                        edition_code,
                        edition_name,
                        output_prefix,
                    )
                    .await
                }
            }
        };
        results.push((name.as_str(), result));
    }

    let mut succeeded = 0;
    for (name, result) in results {
        match result {
            Ok(()) => succeeded += 1,
            Err(error) => eprintln!("Failed to download {name}: {error:#}"),
        }
    }
    if succeeded == 0 {
        bail!("no newspaper was downloaded");
    }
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
    fn sorts_source_menu_by_province() {
        let menu = source_menu();
        let indices: Vec<usize> = menu.iter().map(|(code, _)| province_index(code)).collect();
        assert_eq!(indices.len(), all_source_codes().len());
        assert!(indices.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(indices.first(), Some(&0));
    }

    #[test]
    fn wraps_source_menu_into_columns() {
        let entries: Vec<String> = (1..=63).map(|n| format!("{n}) 报纸{n}")).collect();
        let lines = menu_lines(&entries, 80);
        assert!(lines.len() < entries.len());
        assert!(lines.iter().all(|line| display_width(line) <= 80));
        let joined = lines.join(" ");
        for n in 1..=63 {
            assert!(joined.contains(&format!("{n}) 报纸{n}")));
        }
        let wide = menu_lines(&entries, 160);
        assert!(wide.len() <= lines.len());
    }

    #[test]
    fn derives_stable_partial_paths_per_url() {
        let url = Url::parse("http://example.com/a/01.pdf").unwrap();
        let other = Url::parse("http://example.com/b/01.pdf").unwrap();
        let output = Path::new("downloads/01.pdf");
        assert_eq!(partial_path(output, &url), partial_path(output, &url));
        assert_ne!(partial_path(output, &url), partial_path(output, &other));
        assert!(partial_path(output, &url).to_string_lossy().ends_with(".part"));
    }

    #[test]
    fn detects_captcha_and_waf_challenge_responses() {
        assert!(jjjcb_is_captcha(
            reqwest::StatusCode::OK,
            b"<html><div id=\"seccaptcha\"></div></html>",
            None,
        ));
        assert!(jjjcb_is_captcha(
            reqwest::StatusCode::FOUND,
            b"",
            Some("/error/cc.html"),
        ));
        assert!(jjjcb_is_captcha(
            reqwest::StatusCode::FORBIDDEN,
            b"access denied",
            None,
        ));
        assert!(!jjjcb_is_captcha(
            reqwest::StatusCode::OK,
            b"%PDF-1.7 sample",
            None,
        ));
    }

    #[test]
    fn removes_cookies_with_non_positive_max_age() {
        let mut cookies = HashMap::from([
            ("SESSION".to_owned(), "old".to_owned()),
            ("KEEP".to_owned(), "yes".to_owned()),
        ]);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::SET_COOKIE,
            "SESSION=; Path=/; Max-Age=0".parse().unwrap(),
        );
        headers.append(
            reqwest::header::SET_COOKIE,
            "NEW=value; Path=/".parse().unwrap(),
        );
        capture_set_cookies(&mut cookies, &headers);
        assert!(!cookies.contains_key("SESSION"));
        assert_eq!(cookies.get("KEEP").map(String::as_str), Some("yes"));
        assert_eq!(cookies.get("NEW").map(String::as_str), Some("value"));
    }

    #[test]
    fn formats_cookie_header_deterministically() {
        let cookies = HashMap::from([
            ("Z_COOKIE".to_owned(), "z".to_owned()),
            ("A_COOKIE".to_owned(), "a".to_owned()),
        ]);
        assert_eq!(
            cookie_header(&cookies).as_deref(),
            Some("A_COOKIE=a; Z_COOKIE=z"),
        );
    }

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
                proxy: None,
                threads: None,
                sources: Vec::new(),
            }
        );
        assert_eq!(
            parse_args(
                ["--proxy", "http://127.0.0.1:7890", "--source", "rmrb,wj-la", "2024-02-29"],
                fallback
            )
            .unwrap(),
            CliAction::Run {
                date: explicit,
                proxy: Some("http://127.0.0.1:7890".to_owned()),
                threads: None,
                sources: vec!["rmrb".to_owned(), "wj-la".to_owned()],
            }
        );
        let CliAction::Run { sources, .. } =
            parse_args(["20240229", "--source", "all"], fallback).unwrap()
        else {
            panic!("expected a run action");
        };
        assert_eq!(sources, all_source_codes());
        let CliAction::Run { threads, .. } =
            parse_args(["--threads", "4"], fallback).unwrap()
        else {
            panic!("expected a run action");
        };
        assert_eq!(threads, Some(4));
        assert!(parse_args(["--unknown"], fallback).is_err());
        assert!(parse_args(["--proxy"], fallback).is_err());
        assert!(parse_args(["--threads"], fallback).is_err());
        assert!(parse_args(["--threads", "0"], fallback).is_err());
        assert!(parse_args(["--threads", "many"], fallback).is_err());
        assert!(parse_args(["--source", "nope"], fallback).is_err());
        assert!(parse_args(["20240229", "20240301"], fallback).is_err());
    }

    #[test]
    fn parses_interactive_source_selection() {
        let menu = source_menu();
        assert_eq!(parse_source_selection("").unwrap(), all_source_codes());
        assert_eq!(parse_source_selection("0").unwrap(), all_source_codes());
        assert_eq!(
            parse_source_selection("1,3").unwrap(),
            vec![menu[0].0.clone(), menu[2].0.clone()]
        );
        assert_eq!(
            parse_source_selection("cla, wj-la").unwrap(),
            vec!["cla".to_owned(), "wj-la".to_owned()]
        );
        assert_eq!(
            parse_source_selection("2-4").unwrap(),
            vec![menu[1].0.clone(), menu[2].0.clone(), menu[3].0.clone()]
        );
        assert_eq!(
            parse_source_selection("4-2").unwrap(),
            vec![menu[1].0.clone(), menu[2].0.clone(), menu[3].0.clone()]
        );
        assert_eq!(
            parse_source_selection("1-2,cla").unwrap(),
            vec![menu[0].0.clone(), menu[1].0.clone(), "cla".to_owned()]
        );
        assert!(parse_source_selection("0-3").is_err());
        let beyond = menu.len() + 1;
        assert!(parse_source_selection(&format!("5-{beyond}")).is_err());
        assert!(parse_source_selection("1-2-3").is_err());
        assert!(parse_source_selection(&beyond.to_string()).is_err());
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

    #[test]
    fn converts_jpeg_to_a_single_page_pdf() {
        const TINY_JPEG: &[u8] = &[
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
            0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0x08, 0x06, 0x06, 0x07, 0x06,
            0x05, 0x08, 0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B,
            0x0C, 0x19, 0x12, 0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20,
            0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29, 0x2C, 0x30, 0x31,
            0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32, 0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF,
            0xC0, 0x00, 0x0B, 0x08, 0x00, 0x03, 0x00, 0x04, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00,
            0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x07, 0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xDA, 0x00, 0x08,
            0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x7F, 0x7F, 0xFF, 0xD9,
        ];
        assert_eq!(jpeg_info(TINY_JPEG).unwrap(), (4, 3, 1));
        let pdf = jpeg_to_pdf(TINY_JPEG).unwrap();
        assert_eq!(pdf.get(..8), Some(b"%PDF-1.4".as_slice()));
        let document = Document::load_mem(&pdf).unwrap();
        assert_eq!(document.get_pages().len(), 1);
        // 原始 JPEG 字节被原样嵌入（DCTDecode），不重新编码，保证原版画质。
        let image_stream = document
            .objects
            .values()
            .find_map(|object| match object {
                Object::Stream(stream)
                    if stream.dict.get(b"Subtype").ok()
                        == Some(&Object::Name(b"Image".to_vec())) =>
                {
                    Some(stream)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(image_stream.content, TINY_JPEG);
    }

    #[test]
    fn labels_weiboo_pages_from_their_text() {
        assert_eq!(weiboo_page_label("A1"), Some("A1"));
        assert_eq!(weiboo_page_label("B12"), Some("B12"));
        assert_eq!(weiboo_page_label("2026 年 12 月 16 日星期三"), None);
        assert_eq!(weiboo_page_label("a1"), None);
        assert_eq!(weiboo_page_label("A1234"), None);
        assert_eq!(page_section_title(Some("01"), Some("要闻")), "01 要闻");
        assert_eq!(page_section_title(None, Some("  ")), "");
    }

    #[test]
    fn falls_back_to_the_most_recent_available_edition() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let available = NaiveDate::from_ymd_opt(2026, 12, 16).unwrap();
            let requested = NaiveDate::from_ymd_opt(2026, 12, 17).unwrap();
            let (day, links) = recent_links("test", requested, |day| async move {
                Ok((day == available).then(|| {
                    vec![PdfLink {
                        url: Url::parse("https://example.test/page.jpg").unwrap(),
                        section_title: day.to_string(),
                        news_titles: Vec::new(),
                    }]
                }))
            })
            .await
            .unwrap();
            assert_eq!(day, available);
            assert_eq!(links.len(), 1);

            let missing = recent_links("test", requested, |_| async { Ok(None) }).await;
            assert!(missing.is_err());
        });
    }

    #[test]
    fn converts_png_to_a_lossless_single_page_pdf() {
        const TINY_PNG: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
            0x52, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00, 0x00, 0x12,
            0x16, 0xF1, 0x4D, 0x00, 0x00, 0x00, 0x10, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xFC,
            0xCF, 0x00, 0x05, 0x4C, 0x30, 0x06, 0x03, 0x00, 0x13, 0x29, 0x01, 0x03, 0x3B, 0xB1, 0x69,
            0x1E, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        assert_eq!(image_to_pdf(TINY_PNG).is_ok(), true);
        let pdf = png_to_pdf(TINY_PNG).unwrap();
        let document = Document::load_mem(&pdf).unwrap();
        assert_eq!(document.get_pages().len(), 1);
        let image_stream = document
            .objects
            .values()
            .find_map(|object| match object {
                Object::Stream(stream)
                    if stream.dict.get(b"Subtype").ok()
                        == Some(&Object::Name(b"Image".to_vec())) =>
                {
                    Some(stream)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            image_stream.dict.get(b"Filter").unwrap(),
            &Object::Name(b"FlateDecode".to_vec())
        );
        // IDAT 数据原样嵌入，由 PDF 的 PNG predictor 解码，不重新压缩。
        assert_eq!(
            image_stream.content,
            &[
                0x08, 0xD7, 0x63, 0xFC, 0xCF, 0x00, 0x05, 0x4C, 0x30, 0x06, 0x03, 0x00, 0x13, 0x29,
                0x01, 0x03
            ]
        );
    }

    #[test]
    fn parses_amuc_section_titles() {
        assert_eq!(
            amuc_section_title("2026年12月17日 Thu_光明日报_第02版:要闻_光明网", 2),
            "02 要闻"
        );
        assert_eq!(
            amuc_section_title("中国青年报 2026年12月17日 01版：要闻", 1),
            "01 要闻"
        );
        assert_eq!(amuc_section_title("没有版号的标题", 5), "第5版");
    }

    #[test]
    fn normalizes_inline_startxref() {
        let mut buffer = b"%PDF-1.4\ntrailer\n<< /Size 1 >>\nstartxref 123\n%%EOF\n".to_vec();
        normalize_pdf_startxref(&mut buffer);
        assert!(
            buffer.windows(14).any(|window| window == b"startxref\n 123"),
            "{:?}",
            String::from_utf8_lossy(&buffer)
        );
        let mut already = b"startxref\n123\n%%EOF\n".to_vec();
        normalize_pdf_startxref(&mut already);
        assert_eq!(already, b"startxref\n123\n%%EOF\n");
    }

    #[test]
    fn solves_edgeone_bot_challenge() {
        let script = r#"var e={WTKkN:1429303379,bOYDu:808786293,dtzqS:function(a,n){return a+n},wyeCN:476249772,pCQRM:function(a){return a()}};t=a[_0x649a("0x7")](t,809893888)"#;
        assert_eq!(
            solve_bot_challenge(script).unwrap(),
            "__tst_status=2714339444#; EO_Bot_Ssid=809893888"
        );
        assert!(solve_bot_challenge("<html>blocked</html>").is_none());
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
            DownloadProgress::new(2, ProgressDrawTarget::term_like_with_hz(Box::new(term.clone()), 250))
                .unwrap();
        {
            let sized = progress.start_file("bad321e5-366d-4ce3-9e77-786ecf4389eb.pdf", Some(1024));
            sized.bar.inc(512);
            let unknown = progress.start_file("unknown-size.pdf", None);
            unknown.bar.inc(256);
            // 进度条默认有刷新节流，强制刷新一次再读取渲染结果。
            progress.overall.tick();

            // 绘制目标有刷新节流，等待节流窗口过去后再强制刷新。
            std::thread::sleep(std::time::Duration::from_millis(20));
            progress.overall.tick();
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

    #[test]
    fn merged_pdf_nests_pages_under_group_bookmarks() {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "people-pdf-group-test-{}-{nonce}",
            std::process::id()
        ));
        std_fs::create_dir_all(&directory).unwrap();

        let first = directory.join("first.pdf");
        let second = directory.join("second.pdf");
        let output = directory.join("merged.pdf");
        write_one_page_pdf(&first, "1.4").unwrap();
        write_one_page_pdf(&second, "1.4").unwrap();

        merge_pdfs(
            &[
                (
                    "要聞\u{1f}A01".to_owned(),
                    vec!["文章一".to_owned()],
                    first,
                ),
                ("要聞\u{1f}A02".to_owned(), vec![], second),
            ],
            &output,
        )
        .unwrap();

        let merged = Document::load(&output).unwrap();
        let toc = merged.get_toc().unwrap();
        assert_eq!(toc.toc.len(), 4);
        assert_eq!(toc.toc[0].title, "要聞");
        assert_eq!(toc.toc[0].level, 1);
        assert_eq!(toc.toc[1].title, "A01");
        assert_eq!(toc.toc[1].level, 2);
        assert_eq!(toc.toc[2].title, "文章一");
        assert_eq!(toc.toc[2].level, 3);
        assert_eq!(toc.toc[3].title, "A02");
        assert_eq!(toc.toc[3].level, 2);

        std_fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn finds_weiboo_page_labels_in_date_lines() {
        assert_eq!(weiboo_page_label("A2 2026 年 12 月 18 日星期五"), Some("A2"));
        assert_eq!(weiboo_page_label("2026 年 12 月 18 日星期五 A3"), Some("A3"));
        assert_eq!(weiboo_page_label("2026 年 12 月 18 日星期五"), None);
    }



    #[test]
    fn parses_edition_text_after_multibyte_characters() {
        assert_eq!(
            parse_edition_text("第01版：一版要闻"),
            Some(("01 一版要闻".to_owned(), "01".to_owned()))
        );
        assert_eq!(
            parse_edition_text("今日导读 第A2版：要闻"),
            Some(("A2 要闻".to_owned(), "A2".to_owned()))
        );
    }

    #[test]
    fn reads_meta_refresh_but_ignores_script_urls() {
        let html = r#"<html><head><META HTTP-EQUIV="REFRESH" CONTENT="0; URL=epaper/index.htm"></head>
            <body><script>var url=window.location.href</script></body></html>"#;
        assert_eq!(meta_refresh_url(html), Some("epaper/index.htm"));
        assert_eq!(
            meta_refresh_url("<script>var url=window.location.href</script>"),
            None
        );
    }

    #[test]
    fn parses_liangbao_epaper_object() {
        let html = r#"<script>var epaperObject = {"imgPrefix":"https://epaper.sgcctop.com/lb/pic/202612/16/","page_2":{"alias":"一周·时政","img_url":"b.jpg","pdf_url":"https://epaper.sgcctop.com/fzlb/att/202612/16/x.pdf","data":[{"title":"标题二"}]},"page_1":{"alias":"亮报","img_url":"a.jpg","data":[{"title":" 标题一 "},{"title":"标题一"}]}};</script>"#;
        let pages = parse_epaper_object(html, "https://epaper.sgcctop.com/lb/202612/16")
            .unwrap()
            .unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].section_title, "01 亮报");
        assert_eq!(pages[0].news_titles, vec!["标题一".to_owned()]);
        assert_eq!(
            pages[0].url.as_str(),
            "https://epaper.sgcctop.com/lb/pic/202612/16/a.jpg"
        );
        assert_eq!(pages[1].section_title, "02 一周·时政");
        assert_eq!(
            pages[1].url.as_str(),
            "https://epaper.sgcctop.com/fzlb/att/202612/16/x.pdf"
        );
    }
}
