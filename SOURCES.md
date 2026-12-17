# 报刊来源清单

本文件记录已经尝试过的国内外报刊、支持情况和失败原因。最后更新：2026-12-17。

- ✅ 已支持
- ⚠️ 可访问但未接入（附原因）
- ❌ 不可用（付费、反爬或无法访问）

网络策略：国内站点直连（运行时临时移除代理环境变量）；国外站点使用 `--proxy` 或 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（本机测试用 `http://127.0.0.1:13080`）。下载并发数等于处理器个数，失败的下载会重试最多 3 次并校验 `Content-Length`。

## 已支持（36 个来源）

| 报刊 | 来源平台 | 获取方式 | 输出 |
| --- | --- | --- | --- |
| 人民日报、人民日报海外版 | paper.people.com.cn | 每版一个 PDF | 直接合并 |
| 中国日报香港版、中国日报全球版周刊 | chinadailyhk.com API（AES-128-CBC 加密） | 每版一个 PDF | 直接合并 |
| 光明日报、中华读书报、文摘报 | epaper.gmw.cn | ✅ 整版图片 → 单页 PDF | 合并加书签 |
| 中国青年报 | zqb.cyol.com | ✅ 整版图片（4215×6067） | 合并加书签 |
| 解放日报 | jfdaily.com `navi.json` | ✅ 整版图片 | 合并加书签 |
| 经济日报 | paper.ce.cn | ✅ 每版一个 PDF | 直接合并 |
| 青岛日报 | epaper.qingdaonews.com | ✅ 每版一个 PDF | 直接合并 |
| 黑龙江日报 | epaper.hljnews.cn | ✅ 每版一个 PDF | 直接合并 |
| 解放军报 | www.81.cn `_szb/jfjb/YYYY/MM/DD/index.json` | ✅ 每版一个 PDF，二级书签为文章标题 | 直接合并 |
| 新京报 | epaper.bjnews.com.cn `/html/YYYY/YYYYMMDD/data.json` | ✅ 整版图片（2600×3678），二级书签为文章标题 | 合并加书签 |
| 科技日报 | epaper.stdaily.com（访客 `uv/` 接口） | ✅ 每版一个 PDF，二级书签为文章标题 | 直接合并 |
| 北京日报、北京晚报、北京城市副中心报、北京商报、北京青年报 | www.bjd.com.cn / bjrbdzb.bjd.com.cn / bjsbdzb.bjd.com.cn / bqbdzb.bjd.com.cn | ✅ 整版图片（如 1200×1800），二级书签为文章标题 | 合并加书签 |
| 中国日报美国版、台湾时报、新新闻 | 伟博线上看报 epaper.chinesedaily.com | ✅ 整版图片 | 合并加书签 |
| 世界日报 SF/LA/NY/NJ/DC/BO/AT/CH/TX/SE | ep.worldjournal.com | ✅ 整版图片 | 合并加书签 |
| 世界周刊 NW/LW/SW | ep.worldjournal.com | ✅ 整版图片 | 合并加书签 |

图片版均为原图无损嵌入（JPEG `DCTDecode`；PNG `FlateDecode` + PNG predictor），不重新编码。

## 探测过但未接入

### 国内报刊

| 报刊 | 地址 | 状态 | 原因 |
| --- | --- | --- | --- |
| 中国日报（国内版） | epaper.chinadaily.com.cn | ❌ | 只有免费 HTML 文章；版面 PDF 在 newspress.chinadaily.net.cn，属订阅制，且该域名 502 |
| 财新周刊 / 财新网 | weekly.caixin.com / caixin.com | ❌ | 订阅制（财新通）；`epaper.caixin.com` 无法访问；`download.caixin.com/upload/cbw.pdf` 只是 1 页宣传单，不是整期 |
| 环球时报 | paper.huanqiu.com / epaper.globaltimes.cn | ❌ | 数字报已改订阅付费；旧免费版面 404 |
| 中国教育报 | paper.jyb.cn | ❌ | 登录守卫页，2026-01-11 起仅前四版免费 |
| 工人日报 | paper.workercn.cn | ❌ | 连接失败（502 / TLS 错误） |
| 钱江晚报 | qjwb.tidenews.com.cn | ❌ | 腾讯 EdgeOne WAF 返回 567，无头 Chrome 也被拦截 |
| 新京报（旧记录） | epaper.bjnews.com.cn | ✅ | 已接入：`/html/YYYY/YYYYMMDD/data.json` 提供每版整版图和文章标题 |
| 南方日报 | epaper.southcn.com | ❌ | 电子报入口失效，跳转南方网文章页 |
| 羊城晚报 | ep.ycwb.com | ❌ | 连接失败 |
| 新民晚报 | xmwb.xinmin.cn | ❌ | 502 |
| 扬子晚报 | epaper.yzwb.net | ❌ | 首页 200，版面页 500 |
| 北京日报（旧记录） | www.bjd.com.cn/bjrb/dzb | ✅ | 已接入：移动版索引中的整版 JPG（`news-bjrb-...-300.jpg`）可下载；同名 PDF 链接返回 404 |
| 冬奥会会刊、冬残奥会会刊 | 北京日报网电子报目录 | ❌ | 当前电子报索引（epaper.shtml）未列出，未找到可下载地址（2022 年出版物） |
| 科技日报 | epaper.stdaily.com | ✅ | 已接入，无需登录（访客 `uv/` 接口）。版面 PDF 地址 = 整版图地址把扩展名换成 `.pdf` |
| 天津日报、今晚报、湖南日报、广州日报、四川日报、辽宁日报、重庆晨报 | 各官网 | ⚠️ | 站点可达，电子版结构各异，尚未逐个接入 |
| 河南日报/大河报、潇湘晨报、成都商报、湖北日报、安徽日报、河北日报、宁夏日报、新疆日报、海南日报、大众日报、新华日报、济南时报、上海证券报、中国证券报、检察日报、农民日报、健康报、中国科学报 | 各电子报地址 | ❌ | 连接失败（502） |
| 证券时报 | epaper.stcn.com | ❌ | 405 |
| 内蒙古日报 | szb.northnews.cn | ❌ | 403 |
| 陕西日报、贵州日报 | esb.sxdaily.com.cn / szb.gzrbs.com.cn | ❌ | 无法连接 |
| 云南日报 | yndaily.yunnan.cn | ❌ | 404 |
| 华西都市报 | e.thecover.cn | ❌ | 405 |
| 解放军报（旧记录） | www.81.cn/szb_223187/szblb/index.html | ✅ | 已改为从 `_szb/jfjb/YYYY/MM/DD/index.json` 获取每版 PDF（见上表） |
| 国际金融报 | paper.people.com.cn/gjjrb | ❌ | 403 |

### 国外报刊

| 报刊 | 状态 | 原因 |
| --- | --- | --- |
| 纽约时报 | ❌ | 直接访问 403；电子报为付费订阅 |
| 华尔街日报 | ❌ | 401；电子报为付费订阅 |
| The Hindu | ❌ | 订阅（Piano/TinyPass） |
| Times of India | ⚠️ | 需注册/登录 |
| Hindustan Times | ⚠️ | 可访问，但只有 WebP 整版图，需新增 WebP 解码依赖 |
| Dawn（巴基斯坦） | ⚠️ | 免费，但整版图仅 660×934，画质太低 |
| Manila Bulletin | ❌ | Cloudflare 拦截 |
| 星岛日报（加拿大） | ❌ | Cloudflare 拦截 |
| 自由时报 | ❌ | epaper.ltn.com.tw 无法连接 |
| PressReader（China Daily 等） | ❌ | 聚合平台需订阅 |

## 候选报纸清单（来自 yikeaigc 批量下载器目录，39 种）

综合：人民日报 `rmrb`、新华每日电讯 `xinhua`、光明日报 `gmrb`
财经：经济日报 `jjrb`、中国经济时报 `zgjjsb`
文旅：中国旅游报 `zglyb`、中国文化报 `zgwhb`

省市日报：北京日报 `bjrb`、天津日报 `tjrb`、河北日报 `hbrb`、山西日报 `sxrb`、内蒙古日报 `nmgrb`、辽宁日报 `lnrb`、吉林日报 `jlrb`、黑龙江日报 `hljrb`、文汇报 `whb`、新华日报 `xhrb`、浙江日报 `zjrb`、安徽日报 `ahrb`、福建日报 `fjrb`、江西日报 `jxrb`、大众日报 `dzrb`、河南日报 `hnrb`、湖北日报 `hbrb_hb`、湖南日报 `hnrb_hn`、南方日报 `nfrb`、广西日报 `gxrb`、海南日报 `harb`、重庆日报 `cqrb`、四川日报 `scrb`、贵州日报 `gzrb`、云南日报 `ynrb`、西藏日报 `xzrb`、陕西日报 `sxrb_sn`、甘肃日报 `gsrb`、青海日报 `qhrb`、宁夏日报 `nxrb`、新疆日报 `xjrb`、兵团日报 `btrb`

## 补充探测记录（2026-12-17）

- **网络策略**：国内站点默认直连（运行时临时 unset 代理环境变量）；国外站点走 `--proxy` 或环境变量代理（本机为 `http://127.0.0.1:13080`）。
- **直连后恢复可访问**（此前经代理 502）：河南日报/大河报、湖北日报、安徽日报、河北日报、上海证券报、检察日报、扬子晚报、羊城晚报。电子版结构尚未逐个接入。
- **黑龙江日报**：`epaper.hljnews.cn/hljrb` 每版有独立 PDF，已接入（与青岛日报共用“版面列表页”解析）；下载服务器偶尔断流，重试与 `Content-Length` 校验可缓解。
- **解放军报**：通过 `http://www.81.cn/_szb/jfjb/YYYY/MM/DD/index.json` 获取每版 `paperPDF` 和文章标题，12 版实测合并成功。PDF 主机 `rmt-static-publish.81.cn` 会返回 EdgeOne 机器人挑战页，程序已实现“解析挑战脚本 → 带 cookie 重试”的通用处理（Python 和 Rust 均通过）。
- **北京日报**：`wap.bjd.com.cn/common/epaper.html` 是 JS 单页应用，需要逆向接口。
- **WebP**：已支持（Python 用 Pillow，Rust 用 `image` crate）；源站提供 WebP 时解码为 RGB 后以 FlateDecode 无损写入 PDF。
- **并发**：下载线程数改为处理器个数（`os.cpu_count()` / `available_parallelism()`）。

## 规律

- 能免费拿到高清资源的，基本是人民网系、光明网系、中国日报香港/海外版、世界日报、伟博这类提供原始整版图片或 PDF 的平台。
- 国内大报的 PDF 电子报大多转向订阅制；其余多是带反爬或纯 JS 的查看器。
- 国外主流大报（NYT、WSJ、The Hindu 等）电子报均为付费，免费的往往画质或结构不理想。
