# 人民日报 PDF 下载与合并

本项目按指定日期抓取《人民日报》《人民日报海外版》和《中国日报香港版》（China Daily HK）的版面 PDF，分别合并为带树形书签的 PDF；未指定日期时使用本地当天。提供 Python 和 Rust 两种实现；两者会写入相同的下载目录和输出文件名，请勿同时运行。

## 处理流程

1. 根据选定日期构造版面导航页地址，例如 `rmrb/pc/layout/YYYYMM/DD/node_01.html`；海外版使用 `rmrbhwb`。
2. 从导航页读取 `pageLink` 标记的版面链接，并发访问版面页面。
3. 在版面页面中读取 PDF 下载链接，以及 `.news .news-list a` 内的新闻标题。
4. 复用 HTTP 客户端并发下载 PDF，保存到 `YYYYMMDD/downloads/`。并发上限为 16；下载失败会报告，合并时只使用成功下载的文件。
5. 按版面顺序合并 PDF。每个版面建立一级书签，版面中的每条新闻作为其二级书签；新闻书签跳转到对应版面 PDF 的首页。

Python 合并时，若源 PDF 含有重复的 `/Ascent` 字典键，pypdf 会保留首个值并在写出时重建字典。程序只过滤这类重复提示并输出汇总，其他 pypdf 警告仍会显示；源 PDF 不会被修改。

### China Daily HK

《中国日报香港版》取自 `https://www.chinadailyhk.com/hk/newspaper?pub_code=chinadaily` 背后的电子报接口，流程与人民网不同：

1. 向 `https://www.chinadailyhk.com/api/epaper/pageList` 发送 POST 请求，JSON 请求体为 `{"code":"chinadaily","date":"YYYY-MM-DD"}`。请求体需用站点 JavaScript 中内嵌的固定密钥与 IV 做 AES-128-CBC（零填充）加密并 Base64 编码，同时带上浏览器 User-Agent、`Referer` 和 `XY-Api-Version`/`XY-Device-Type`/`XY-Lang` 请求头。
2. 响应同样经过 AES-128-CBC 加密，解密后得到当天的版面列表（`page_no`、`page_name`、`pdf_url` 等）；按 `page_no` 排序。
3. 从 `https://www.chinadailyhk.com` 拼接 `pdf_url` 并并发下载 PDF，保存到同一个 `YYYYMMDD/downloads/`。
4. 按版面顺序合并，每个版面以 `page_name`（如 `Front Page`、`Business`）建立一级书签。该接口不提供新闻标题，因此没有二级书签。

某日期没有版面时接口返回空列表，程序会报错退出。加密与解密由 Python 内置实现和 Rust 的 `aes`/`cbc` crate 完成。

## Python

需要 Python 3.9 或更高版本。建议在虚拟环境中安装依赖：

```bash
uv venv 
source .venv/bin/activate
uv pip install aiohttp aiofiles tqdm pypdf
python get.py
python get.py 20261214
python get.py 2026-12-14
```

## Rust

需要 Rust 1.85 或更高版本（支持 edition 2024）。依赖由 Cargo 根据 `Cargo.toml` 和 `Cargo.lock` 管理：

```bash
cargo run --release
cargo run --release -- 20261214
cargo run --release -- 2026-12-14
```

## 输出

- 单版 PDF 下载到当前工作目录下的 `YYYYMMDD/downloads/`。
- 合并文件写到当前工作目录下的 `YYYYMMDD/`，文件名为 `人民日报-YYYYMMDD.pdf`、`人民日报-海外版-YYYYMMDD.pdf` 和 `ChinaDailyHK-YYYYMMDD.pdf`。
- `cargo test` 运行 Rust 单元测试。

## PDF 对比结果（2026-12-14）

`release/` 和 `ppp/` 下的文件由 Python 合并，项目根目录和 `rust_pdf/` 下的文件由 Rust 合并。四个目录中的同名 PDF 对比如下：

| 目录 | 合并实现 | 《人民日报》大小 / PDF 版本 / 页数 | 《人民日报海外版》大小 / PDF 版本 / 页数 |
| --- | --- | --- | --- |
| 项目根目录 | Rust | 63,345,150 字节 / 2.0 / 20 页 | 16,539,628 字节 / 2.0 / 12 页 |
| `rust_pdf/` | Rust | 63,345,150 字节 / 1.5 / 20 页 | 16,539,628 字节 / 1.5 / 12 页 |
| `ppp/` | Python | 63,463,153 字节 / 2.0 / 20 页 | 16,611,749 字节 / 2.0 / 12 页 |
| `release/` | Python | 63,463,153 字节 / 1.4 / 20 页 | 16,611,749 字节 / 1.4 / 12 页 |

同一实现的两份输出（`ppp/` 与 `release/`、项目根目录与 `rust_pdf/`）大小相同，除 PDF 文件头中的版本号外，其余字节完全一致。四个目录的同名文件页数、页面尺寸和逐页提取文字均一致；Python 与 Rust 输出的文件大小不同。文字和文件字节对比不能证明不同实现生成的页面渲染像素完全相同。

上表记录的是现有 PDF 文件；合并器调整不会自动修改这些文件。当前 `downloads/` 中的 32 个单版 PDF 文件头版本均为 1.4。Python 合并器沿用 pypdf 根据输入文件选择的版本；Rust 合并器采用所有输入 PDF 中最高的文件头版本。因此，重新合并这批下载文件时，输出版本应为 1.4。继承文件头版本只保证版本声明与输入一致，不等于对合并文件完成该版本规范的全面符合性验证。

## PDF 1.4、PDF 2.0 与 PDF/A-4：区别与本项目的关系

**结论：** PDF 1.4 和 PDF 2.0 是不同版本的 PDF 基础格式；PDF/A-4 是以 PDF 2.0（ISO 32000-2）为基础、面向长期保存的约束集。PDF/A-4 的符合性不能只凭文件头版本推断：把 `%PDF-1.4` 改成 `%PDF-2.0` 只改变版本声明，不能使文件符合 PDF/A-4，也不能证明文件满足 PDF 2.0 的全部要求。

### 三者的定位

| 项目 | PDF 1.4 | PDF 2.0 | PDF/A-4 |
| --- | --- | --- | --- |
| 规范 | Adobe《PDF Reference》第三版（对应 PDF 1.4）[[1]](#sources)；这是历史版本和 Adobe 规范文档，不是 ISO 32000-1（ISO 32000-1 对应 PDF 1.7，不是 1.4） | ISO 32000-2:2020 [[2]](#sources) | ISO 19005-4:2020，标题为“Use of ISO 32000-2”[[3]](#sources) |
| 性质 | 通用 PDF 文件格式的一个历史版本 | 通用 PDF 文件格式的 ISO 版本 | 以 ISO 32000-2 为基础、面向长期保存的约束集 |
| 文件头 | 符合 1.4 的文件头应为 `%PDF-1.4`；早期版本的文件头也可接受。若文件含二进制数据，只是“建议”文件头后跟含至少四个码值大于等于 128 的字节的注释行[[1]](#sources) | 文件头如 `%PDF-2.0`；按 PDF Association 勘误页引用的 7.5.2 条文，若文件含二进制数据，文件头后“shall”紧跟含至少四个二进制字节（码值 ≥128）的注释行[[4]](#sources) | 文件头必须是 `%PDF-2.n`（`n` 为 0–9），并且必须带至少四个码值大于 127 的二进制注释字节；`Version` 键如存在也必须是 `2.n`[[5]](#sources) |
| `Version` 键 | PDF 1.4 起，文档目录（catalog）的 `Version` 键可覆盖文件头版本；仅当其晚于文件头版本时才有效[[1]](#sources) | PDF 1.4 及以后版本可用 `Version` 覆盖文件头版本[[4]](#sources) | 见上，只接受 `2.n`[[5]](#sources) |
| 文档级元数据 | 文档目录的 `Metadata` 流从 PDF 1.4 起可选[[1]](#sources) | 同样是 PDF 文件格式的一部分（ISO 32000-2 14.3.2，veraPDF 规则中有引用）[[5]](#sources) | 必须有 XMP `Metadata` 流，并含 PDF/A 标识（`pdfaid:part=4`、`pdfaid:rev=2020`；级别 4/4E/4F）[[5]](#sources) |

文件头不能替代元数据中的 PDF/A 标识，也不能替代下述其他规则。

### PDF/A-4 的三个级别

按 veraPDF 规则页：

- **PDF/A-4**：基础级别，不带 `pdfaid:conformance`（6.7.3-3）。
- **PDF/A-4f**：必须在文档目录的 Names 字典中有 `EmbeddedFiles`（6.9-5）。
- **PDF/A-4e**：允许 3D 流（U3D 或 PRC）以及 `SetOCGState`、`GoTo3DView` 动作，这些只对 4E 开放（6.1.6.1-3、6.6.1-1）。
- **嵌入文件（各级别）**：MIME 类型、`F`/`UF` 键和 `AFRelationship` 都有要求；在基础级别 4，嵌入文件还必须符合 PDF/A-1、-2 或 -4（6.9-1 至 6.9-4）[[5]](#sources)。

### 与本项目合并 PDF 相关的 PDF/A-4 约束

下列条目来自 veraPDF 对 ISO 19005-4:2020 的 PDF/A-4 校验规则页[[5]](#sources)。它们是 PDF/A-4 的校验规则，并非全都是 PDF 2.0 基础格式之外的新增限制：文件头、流 `Length`、`%%EOF` 等语法规则与核心 PDF 语法要求有重叠（veraPDF 规则页对 `%%EOF` 引用 ISO 32000-2 7.5.5，对 `Length` 和标准过滤器分别引用 7.4 等），PDF/A-4 的措辞更直接：二进制注释在 PDF 1.4 中只是建议，在 PDF 2.0 中针对含二进制数据的文件为 shall（据勘误页引用的条文），而 PDF/A-4 规则 6.1.2-2 无条件要求。字体嵌入、禁止加密、元数据流、颜色空间、动作限制则是 PDF/A-4 的归档约束；本节没有逐条核对 ISO 32000-2 正文来判断每条规则是否在基础格式中已有对应要求。

- **字体与资源**：所有用于渲染的字体程序必须嵌入（6.2.10.4.1-1，仅用渲染模式 3 的字体除外）；嵌入字体必须包含被引用的全部字形（6.2.10.4.1-2），标准 14 种字体也不例外。内容流引用图像、字体等资源时，必须有显式关联的 `Resources` 字典（6.2.2-2）。
- **加密**：trailer 中不得有 `Encrypt`（6.1.3-2）；`Crypt` 过滤器仅可用于 `Identity`（6.1.6.2-1）。
- **外部依赖**：流字典不得含 `F`、`FFilter`、`FDecodeParms`，以避免外部内容依赖（6.1.6.1-2）。
- **动作**：禁止 Launch、Sound、Movie、ResetForm、ImportData、Hide、Rendition、Trans 等动作（6.6.1-1）；命名动作只允许 NextPage、PrevPage、FirstPage、LastPage（6.6.1-2）。
- **元数据**：文档目录必须有 XMP `Metadata` 流（6.7.2.1-1）并包含 PDF/A 标识（6.7.3-1 至 6.7.3-6）。trailer 必须有 `ID`（6.1.3-1）。文档信息字典（`Info`）只能有 `ModDate`，且除非存在 `PieceInfo`，trailer 中不得有 `Info`（6.1.3-4、6.1.3-5）。
- **颜色**：`DeviceRGB`、`DeviceCMYK`、`DeviceGray` 只有在设置了对应设备无关的默认色彩空间，或有 PDF/A OutputIntent / 满足条件的透明混合空间时才可使用（6.2.4.3-2 至 6.2.4.3-4）。
- **文件结构**：流 `Length` 必须与实际长度一致（6.1.6.1-1），最后一个 `%%EOF` 之后不得有数据（6.1.3-3），文件头后需有至少四个码值大于 127 的二进制注释字节（6.1.2-2）。

### 本仓库当前合并文件的已验证情况

2026-12-14 用 pypdf 检查项目根目录中的两份合并文件：

- 未加密；trailer 无 `Info`、无 `ID`。
- 文档目录无 `Metadata`、`OutputIntents`、`Names`（因而无嵌入文件）、`AA`、`OpenAction`。
- 所有页面没有注释，因此没有链接或动作注释。
- **字体嵌入（有限验证）**：遍历每页直接 `Resources` 中的 `/Font` 条目，对 Type0 字体沿 `/DescendantFonts` 找到 `/FontDescriptor`，检查是否有 `/FontFile`、`/FontFile2` 或 `/FontFile3`。两份文件共 195 + 120 个页面直接字体条目均已嵌入，没有 Type 3 或无法解析的字体。该检查没有遍历 Form XObject 内嵌套的资源树，也没有检查字形是否完整，因此不能据此断言所有用于渲染的字体都满足 PDF/A-4 规则。

据此，这两份文件至少缺少 PDF/A-4 要求的 XMP `Metadata`/PDF/A 标识和 trailer `ID`，不能声称符合 PDF/A-4。色彩空间、透明混合空间、嵌套资源、字形完整性等尚未验证。

### 验证与转换的边界

- veraPDF 的校验引擎把 PDF/A 与 PDF/UA 规范中的“shall”条款形式化为验证配置文件规则，再在运行时应用[[6]](#sources)。因此，校验结果只表示文件在所选 veraPDF 配置文件的规则范围内是否通过；它不能证明规范之外的内容正确，也不替代人工检查、渲染结果检查或业务要求。
- 只有重新生成或转换文件，使其满足上述字体、元数据、颜色等要求，并用校验器检查对应 PDF/A-4 配置文件，才有依据声明符合性。当前合并器继承输入文件的头部版本，不执行 PDF/A 转换。

<a id="sources"></a>

### 来源

1. Adobe《PDF Reference》第三版（PDF 1.4）：<https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.4.pdf>（3.4.1 File Header；3.6.1 Document Catalog 中的 `Version`、`Metadata`）
2. ISO 32000-2:2020（PDF 2.0）：<https://www.iso.org/standard/75839.html>
3. ISO 19005-4:2020（PDF/A-4）：<https://www.iso.org/standard/89209.html>
4. PDF Association 对 ISO 32000-2:2020 的勘误页，其中包含 7.5.2 文件头和 `Version` 键相关条文：<https://pdf-issues.pdfa.org/32000-2-2020/clause07.html>
5. veraPDF PDF/A-4 校验规则：<https://github.com/veraPDF/veraPDF-validation-profiles/wiki/PDFA-Part-4-rules>
6. veraPDF 校验文档：<https://docs.verapdf.org/validation/>

说明：撰写时 ISO 页面访问受限，本节未读取 ISO 正文；ISO 链接仅作标准标识。PDF 1.4 的条文直接取自 Adobe 规范文档；PDF 2.0 和 PDF/A-4 的条文依据以 4、5 的 PDF Association 勘误页和 veraPDF 规则页为准。

## 使用提示

运行需要访问人民网电子报页面和 chinadailyhk.com。请遵守网站条款和内容版权要求；下载内容仅应在获授权的范围内用于个人阅读或研究，不要未经授权转载、分发或用于商业用途。
