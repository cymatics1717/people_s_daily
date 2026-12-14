# 人民日报 PDF 下载与合并

本项目按本地当前日期抓取《人民日报》和《人民日报海外版》的版面 PDF，分别合并为带树形书签的 PDF。提供 Python 和 Rust 两种实现；两者会写入相同的下载目录和输出文件名，请勿同时运行。

## 处理流程

1. 根据当前日期构造版面导航页地址，例如 `rmrb/pc/layout/YYYYMM/DD/node_01.html`；海外版使用 `rmrbhwb`。
2. 从导航页读取 `pageLink` 标记的版面链接，并发访问版面页面。
3. 在版面页面中读取 PDF 下载链接，以及 `.news .news-list a` 内的新闻标题。
4. 复用 HTTP 客户端并发下载 PDF，保存到 `downloads/`。并发上限为 16；下载失败会报告，合并时只使用成功下载的文件。
5. 按版面顺序合并 PDF。每个版面建立一级书签，版面中的每条新闻作为其二级书签；新闻书签跳转到对应版面 PDF 的首页。

Python 合并时，若源 PDF 含有重复的 `/Ascent` 字典键，pypdf 会保留首个值并在写出时重建字典。程序只过滤这类重复提示并输出汇总，其他 pypdf 警告仍会显示；源 PDF 不会被修改。

## Python

需要 Python 3.9 或更高版本。建议在虚拟环境中安装依赖：

```bash
uv venv 
source .venv/bin/activate
uv pip install aiohttp aiofiles tqdm pypdf
python get.py
```

## Rust

需要 Rust 1.85 或更高版本（支持 edition 2024）。依赖由 Cargo 根据 `Cargo.toml` 和 `Cargo.lock` 管理：

```bash
cargo run --release
```

## 输出

- 单版 PDF 下载到 `downloads/`。
- 合并文件写到项目根目录，文件名为 `人民日报-YYYYMMDD.pdf` 和 `人民日报-海外版-YYYYMMDD.pdf`。
- `cargo test` 运行 Rust 单元测试。

## PDF 对比结果（2026-12-14）

`release/` 下的文件是 Python 合并结果，项目根目录中的同名文件是 Rust 合并结果。对比结果如下：

| 文件 | Rust（根目录）大小 | Python（`release/`）大小 | 页数 | 提取文字 |
| --- | ---: | ---: | ---: | --- |
| `人民日报-20261214.pdf` | 63,345,150 字节 | 63,463,153 字节 | 均为 20 页 | 逐页一致 |
| `人民日报-海外版-20261214.pdf` | 16,539,628 字节 | 16,611,749 字节 | 均为 12 页 | 逐页一致 |

两组文件的二进制内容不同，但页面尺寸相同，提取出的文字逐页一致。Rust 输出的 PDF 版本标记为 1.5，Python 输出为 1.4。文字对比不能证明页面渲染后的像素完全相同。

## 使用提示

运行需要访问人民网电子报页面。请遵守网站条款和内容版权要求；下载内容仅应在获授权的范围内用于个人阅读或研究，不要未经授权转载、分发或用于商业用途。
