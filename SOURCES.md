# 报刊来源清单

记录已经尝试过的国内外报刊、支持情况和失败原因。最后更新：2026-12-17。

- ✅ 已支持
- ⚠️ 可访问但受限（画质、证书、入口稳定性等）
- ❌ 不可用（付费、反爬或无法访问）

网络策略：默认不使用代理（忽略 `HTTP_PROXY`/`HTTPS_PROXY` 等环境变量）；需要代理时显式传 `--proxy`（本机测试用 `http://127.0.0.1:13080`）。国内站点始终直连。下载并发数等于处理器个数，失败的下载会重试最多 3 次并校验 `Content-Length`。

## 已支持（94 个来源）

| 报刊 | 来源平台 | 获取方式 | 输出 |
| --- | --- | --- | --- |
| 人民日报、人民日报海外版 | paper.people.com.cn | 每版一个 PDF | 直接合并 |
| 中国日报香港版、中国日报全球版周刊 | chinadailyhk.com API（AES-128-CBC 加密） | 每版一个 PDF | 直接合并 |
| 光明日报、中华读书报、文摘报 | epaper.gmw.cn | 整版图片 → 单页 PDF | 合并加书签 |
| 中国青年报 | zqb.cyol.com | 整版图片（4215×6067） | 合并加书签 |
| 解放日报 | jfdaily.com `navi.json` | 整版图片 | 合并加书签 |
| 经济日报 | paper.ce.cn | 每版一个 PDF | 直接合并 |
| 青岛日报、黑龙江日报 | epaper.qingdaonews.com / epaper.hljnews.cn | 每版一个 PDF | 直接合并 |
| 解放军报 | www.81.cn `_szb/jfjb/YYYY/MM/DD/index.json` | 每版一个 PDF，二级书签为文章标题 | 直接合并 |
| 新京报 | epaper.bjnews.com.cn `/html/YYYY/YYYYMMDD/data.json` | 整版图片（2600×3678），二级书签为文章标题 | 合并加书签 |
| 科技日报 | epaper.stdaily.com（访客 `uv/` 接口） | 每版一个 PDF，二级书签为文章标题 | 直接合并 |
| 北京日报、北京晚报、北京城市副中心报、北京商报、北京青年报 | www.bjd.com.cn / bjrbdzb.bjd.com.cn / bjsbdzb.bjd.com.cn / bqbdzb.bjd.com.cn | 整版图片（如 1200×1800），二级书签为文章标题 | 合并加书签 |
| 中国日报美国版、台湾时报、新新闻 | 伟博线上看报 epaper.chinesedaily.com | 整版图片 | 合并加书签 |
| 世界日报 SF/LA/NY/NJ/DC/BO/AT/CH/TX/SE | ep.worldjournal.com | 整版图片 | 合并加书签 |
| 世界周刊 NW/LW/SW | ep.worldjournal.com | 整版图片 | 合并加书签 |
| 天津日报、今晚报 | epaper.tianjinwe.com / jinwanbaoepaper.enorth.com.cn | 每版一个 PDF | 直接合并 |
| 内蒙古日报 | szb.northnews.cn | 每版一个 PDF | 直接合并 |
| 海南日报 | news.hndaily.cn | 每版一个 PDF | 直接合并 |
| 河南日报 | newpaper.dahe.cn | 每版一个 PDF | 直接合并 |
| 安徽日报 | szb.ahnews.com.cn | 每版一个 PDF | 直接合并 |
| 贵州日报 | szb.eyesnews.cn | 每版一个 PDF | 直接合并 |
| 河北日报 | hbrb.hebnews.cn | 每版一个 PDF | 直接合并 |
| 吉林日报 | jlrbszb.dajilin.com | 每版一个 PDF | 直接合并 |
| 宁夏日报 | szb.nxrb.cn | 每版一个 PDF | 直接合并 |
| 青海日报 | epaper.tibet3.com/qhrb | 每版一个 PDF | 直接合并 |
| 甘肃日报 | szb.gansudaily.com.cn | 每版一个 PDF | 直接合并 |
| 辽宁日报 | epaper.lnd.com.cn | 每版一个 PDF | 直接合并 |
| 新华日报 | xh.xhby.net | 每版一个 PDF | 直接合并 |
| 大众日报 | paper.dzwww.com | 每版一个 PDF | 直接合并 |
| 中国旅游报 | ctnews.com.cn/paper | 每版一个 PDF | 直接合并 |
| 新华每日电讯 | mrdx.cn | 整版图片（PDF 链接已失效，源站提供 1500 像素宽整版图） | 合并加书签 |
| 陕西日报 | esb.sxdaily.com.cn | 整版图片（2813×4082） | 合并加书签 |
| 山西日报 | epaper.sxrb.com | 整版图片（1379×1941） | 合并加书签 |
| 南方日报 | epaper.southcn.com | 整版图片（1434×2061） | 合并加书签 |
| 湖北日报 | epaper.hubeidaily.net | 整版图片（1355×1981） | 合并加书签 |
| 兵团日报 | epaper.bingtuannet.com | 整版图片（1427×1979），服务器很慢 | 合并加书签 |
| 广州日报 | gzdaily.dayoo.com | 整版图片（2826×4038） | 合并加书签 |
| 四川日报 | epaper.scdaily.cn | 整版图片（4171×6021） | 合并加书签 |
| 云南日报 | yndaily.yunnan.cn | 整版图片（1200×1654） | 合并加书签 |
| 中国文化报 | epaper.ccdy.cn | 整版图片（2131×3118） | 合并加书签 |
| 福建日报 | fjrb.fjdaily.com | 整版图片 | 合并加书签 |
| 检察日报 | newspaper.jcrb.com | 每版一个 PDF | 直接合并 |
| 羊城晚报 | ep.ycwb.com | 每版一个 PDF | 直接合并 |
| 扬子晚报 | epaper.yzwb.net | 每版一个 PDF | 直接合并 |
| 华西都市报 | e.thecover.cn（PDF 托管于 wmgimg.thecover.cn） | 每版一个 PDF | 直接合并 |
| 上海证券报 | paper.cnstock.com | 每版一个 PDF | 直接合并 |
| 新民晚报 | paper.xinmin.cn | 每版一个 PDF | 直接合并 |
| 工人日报 | www.workercn.cn/papers/grrb | 每版一个 PDF | 直接合并 |
| 青岛晚报、青岛早报 | epaper.qingdaonews.com | 每版一个 PDF | 直接合并 |
| 南国都市报 | szb.ngdsb.cn | 每版一个 PDF | 直接合并 |
| 西海都市报 | epaper.tibet3.com/xhdsb | 每版一个 PDF | 直接合并 |
| 新消息报、宁夏法治报 | szb.nxrb.cn | 每版一个 PDF | 直接合并 |
| 安徽法治报 | szb.ahnews.com.cn/fzb | 每版一个 PDF | 直接合并 |
| 江淮时报 | szb.ahnews.com.cn/jhsb | 每版一个 PDF | 直接合并 |
| 安徽商报 | ahsbszb.ahnews.com.cn | 整版图片（2835×4252） | 合并加书签 |
| 江西日报 | epaper.jxxw.com.cn | 每版一个 PDF（HTTPS 证书无效，仅该来源关闭证书校验） | 直接合并 |
| 湖南日报 | epaper.voc.com.cn | 每版一个 PDF，二级书签为文章标题 | 直接合并 |
| 西藏日报、西藏商报、西藏法制报 | e.xzxw.com | 每版一个 PDF，二级书签为文章标题 | 直接合并 |
| 长江日报 | cjrb.cjn.cn | 每版一个 PDF | 直接合并 |
| 郑州日报 | zzrb.zynews.cn | 每版一个 PDF | 直接合并 |
| 南京日报 | njrb.njdaily.cn | 每版一个 PDF | 直接合并 |
| 辽沈晚报、大连晚报、辽宁法治报 | epaper.lnd.com.cn | 每版一个 PDF | 直接合并 |
| 深圳晚报、深圳商报 | sznews.com | 每版一个 PDF | 直接合并 |
| 武汉晚报 | whwb.cjn.cn | 每版一个 PDF | 直接合并 |
| 广西日报 | ssw.gxrb.com.cn | 每版一个 PDF（按版面 code 递增探测） | 直接合并 |

图片版均为原图无损嵌入（JPEG `DCTDecode`；PNG `FlateDecode` + PNG predictor；WebP 解码后 `FlateDecode`），不重新编码。

## 暂不可用

### 国内报刊

| 报刊 | 地址 | 状态 | 原因 |
| --- | --- | --- | --- |
| 浙江日报 | zjrb.zjol.com.cn | ❌ | 版面只提供 300×432 缩略图 |
| 重庆日报 | epaper.cqrb.cn | ❌ | 版面图仅 417×600，无 PDF |
| 新疆日报 | xjrb.ts.cn | ⚠️ | 版面图 960×1364，清晰度一般；未找到 PDF |
| 重庆晨报 | epaper.cqcb.com | ⚠️ | 整版图仅 967×1507，画质偏低 |
| 文汇报 | wenhui.whb.cn / dzb.whb.cn | ❌ | 官网可达；其链接的数字报 dzb.whb.cn 无法连接 |
| 中国经济时报 | cet.com.cn | ❌ | `epaper.cet.com.cn` 无法连接，官网无数字报入口 |
| 中国日报（国内版） | epaper.chinadaily.com.cn | ❌ | 只有免费 HTML 文章；版面 PDF 属订阅制且域名 502 |
| 财新周刊 / 财新网 | weekly.caixin.com / caixin.com | ❌ | 订阅制（财新通）；`epaper.caixin.com` 无法访问 |
| 环球时报 | paper.huanqiu.com / epaper.globaltimes.cn | ❌ | 数字报已改订阅付费；旧免费版面 404 |
| 中国教育报 | paper.jyb.cn | ❌ | 登录守卫页，2026-01-11 起仅前四版免费 |
| 钱江晚报 | qjwb.tidenews.com.cn | ❌ | 腾讯 EdgeOne WAF 返回 567，无头 Chrome 也被拦截 |
| 证券时报 | epaper.stcn.com | ❌ | 405 |
| 国际金融报 | paper.people.com.cn/gjjrb | ❌ | 403 |
| 潇湘晨报、成都商报、济南时报、中国证券报、农民日报、健康报、中国科学报 | 各电子报地址 | ❌ | 连接失败（502） |
| 冬奥会会刊、冬残奥会会刊 | 北京日报网电子报目录 | ❌ | 索引未列出，未找到可下载地址（2022 年出版物） |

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

## yikeaigc 候选目录对照

该目录共 39 种候选，已全部探测：34 种已接入；1 种受限（新疆日报清晰度低）；4 种不可用（中国经济时报、文汇报、浙江日报、重庆日报）。具体原因见上表。

## 说明

- 能免费拿到高清资源的，基本是人民网系、光明网系、中国日报香港/海外版、世界日报、伟博这类提供原始整版图片或 PDF 的平台；多数省级党报的方正电子报也提供每版 PDF。
- 国内大报的 PDF 电子报不少已转向订阅制；其余多是带反爬或纯 JS 的查看器。
- 国外主流大报（NYT、WSJ、The Hindu 等）电子报均为付费，免费的往往画质或结构不理想。
