# NestPaper

多报种电子报 PDF 下载与合并。

按指定日期抓取国内外主流报纸的数字报，合并为带树形书签的 PDF。目前支持 570 多个来源（含每版 PDF 与整版图片两类），包括《人民日报》《光明日报》《经济日报》、中国日报香港版/全球版周刊、解放日报、各省党报、北京日报报系、世界日报系列以及伟博线上看报系列。项目提供 Python 和 Rust 两种实现；两者写入相同的下载目录和输出文件名，请勿同时运行。

## 处理流程

1. 根据日期构造版面导航页地址，例如 `rmrb/pc/layout/YYYYMM/DD/node_01.html`。
2. 从导航页读取版面链接，并发访问版面页面。
3. 在版面页面中读取整版 PDF 或整版图片地址，以及 `.news .news-list` 内的新闻标题。
4. 复用 HTTP 客户端并发下载，保存到 `YYYYMMDD/downloads/`；失败的下载会重试，并校验 `Content-Length`。并发数等于处理器个数。下载中的内容写入带 URL 哈希的 `.part` 文件，中断后重试或下次运行会用 HTTP Range 断点续传，完成后才改名为正式文件；图片版已转换的版面按 URL 哈希缓存，重跑时只下载缺失版面，Python 与 Rust 共用同一缓存。
5. 按版面顺序合并 PDF：每个版面建立一级书签，版面中的每条新闻作为二级书签。

### 版面解析方式

| 解析器 | 适用结构 | 示例来源 |
| --- | --- | --- |
| `listedEditionPages` | 导航页直接列出“第N版：版名”和每版 PDF | 青岛日报、黑龙江日报、天津日报、今晚报、内蒙古日报、海南日报、河南日报、安徽日报、贵州日报、辽宁日报、新华日报 |
| `layoutNodePages` | 索引页列出各版 `node_NN.html`，每版页面含整版 PDF 或图片 | 河北日报、吉林日报、宁夏日报、青海日报、甘肃日报、中国旅游报、南方日报、湖北日报、兵团日报、广州日报、福建日报 |
| `singlePageEditionPages` | 一个页面按顺序列出全天整版图 | 陕西日报、山西日报 |
| 专用解析 | 各自独立的接口或页面结构 | 四川日报、云南日报、中国文化报、大众日报、新华每日电讯、南方都市报 |

### 特殊来源

- **China Daily（香港版与全球版周刊）**：`chinadailyhk.com` 的电子报接口，请求与响应均为 AES-128-CBC 加密，密钥和 IV 来自站点 JavaScript。
- **科技日报**：访客（`uv`）接口，每版 PDF 地址 = 整版图地址把扩展名换成 `.pdf`。
- **解放军报**：`www.81.cn/_szb/jfjb/YYYY/MM/DD/index.json` 提供每版 `paperPDF` 和文章标题；PDF 主机偶尔返回 EdgeOne 机器人挑战页，程序会解析挑战并带 cookie 重试。
- **新京报**：`/html/YYYY/YYYYMMDD/data.json` 提供整版图和文章标题。
- **图片版电子报**：光明报系、中国青年报、解放日报、世界日报/世界周刊、伟博线上看报等只有整版图片。程序下载原图后嵌入为单页 PDF：JPEG 以 `DCTDecode`、PNG 以 `FlateDecode` + PNG predictor、WebP 解码后以 `FlateDecode` 写入，均不重新编码。
- 请求日期尚未出报时（如北京时间当天上午的美国报纸，或每周出版的中华读书报），程序向前最多回退 14 天，并在输出中提示；文件保存到实际版面日期对应的目录。

更详细的信息来源、探测方法与解析器说明见 [METHODS.md](METHODS.md)；全部来源与失败清单见 [INVENTORY.md](INVENTORY.md)。

## 命令行选项

不带 `--source` 运行时，如果标准输入是终端，会先打印按省别分组的报纸菜单：输入编号（逗号分隔可多选，支持 `n-m` 区间），直接回车或 `0` 表示全部；非交互环境默认下载全部。

```bash
python get.py 20261214 --source jiefang --source wj-la
cargo run --release -- --source cla,wj-ny 20261214
```

- `--source NAME`（`-s`）：只下载指定来源，可重复或逗号分隔，`all` 表示全部；来源代码见菜单。
- `--threads N`（`-t`）：并发下载线程数，默认为 CPU 核数。中国纪检监察报限制访问频次，该来源最多 3 个并发请求，运行时会打印提示。
- `--proxy URL`：指定 HTTP 代理，如 `http://127.0.0.1:7890`。不指定时不使用代理，并忽略 `HTTP_PROXY`/`HTTPS_PROXY` 等环境变量；国内站点始终直连。

## Python

需要 Python 3.9 或更高版本：

```bash
uv venv
source .venv/bin/activate
uv pip install aiohttp aiofiles tqdm pypdf
python get.py
python get.py 20261214
python get.py 2026-12-14
```

## Rust

需要 Rust 1.85 或更高版本（edition 2024）：

```bash
cargo run --release
cargo run --release -- 20261214
cargo run --release -- 2026-12-14
cargo test
```

## 输出

- 单版 PDF / 图片下载到当前工作目录下的 `YYYYMMDD/downloads/`。
- 合并文件写到 `YYYYMMDD/`，命名为 `报纸名-YYYYMMDD.pdf`，例如 `人民日报-YYYYMMDD.pdf`、`ChinaDailyHK-YYYYMMDD.pdf`、`解放日报-YYYYMMDD.pdf`、`科技日报-YYYYMMDD.pdf`、`天津日报-YYYYMMDD.pdf`、`陕西日报-YYYYMMDD.pdf`、`世界日报-{CODE}-YYYYMMDD.pdf`、`世界周刊-{CODE}-YYYYMMDD.pdf`。

## PDF 版本说明

合并器不做 PDF/A 转换。Python 端沿用 pypdf 根据输入文件选择的版本；Rust 端采用所有输入 PDF 中最高的文件头版本。PDF 1.4 和 PDF 2.0（ISO 32000-2）是 PDF 的不同版本；PDF/A-4（ISO 19005-4）是以 PDF 2.0 为基础、面向长期保存的约束集。仅修改文件头版本声明不能使文件符合 PDF/A-4：归档合规还要求字体嵌入、XMP 元数据与 PDF/A 标识、颜色空间处理等，并需用 veraPDF 等校验器检查。

## 辅助脚本

`zgjx_extract.py` 抓取中国记协聚合平台（paper.zgjx.cn）的近期头版列表，并与 `INVENTORY.md` 对比：

```bash
python zgjx_extract.py                       # 截止今天，最近 15 天
python zgjx_extract.py --date 2026-12-20 --days 7
```

输出 `zgjx-{日期}-with-layout.json`（layoutImg 不为空的记录，含 first_news_url）和 `zgjx-{日期}-not-in-inventory.json`（其中有地址、且不在 INVENTORY 已支持清单中的记录）。脚本直连国内站点，不使用代理。

## 使用提示

运行需要访问各报纸的电子报站点。请遵守网站条款和内容版权要求；下载内容仅应在获授权的范围内用于个人阅读或研究，不要未经授权转载、分发或用于商业用途。
