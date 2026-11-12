# CyberMate 分析报告

- 生成时间：2026-11-12T05:05:38Z
- 工具版本：1.7.3（规则集 2026.16，提交 b837005+dirty）
- 输入指纹（sha256 前 16 位）：wp-plugins.raw=9b6df0556c753199
- https_hint：auto
- 输入：1 项（成功 1 / 失败 0）

## 结论

1 份报文共 7 条信号：0 条要立刻处理、3 条尽快修、3 条可选加固、1 条加固建议（有空再修）、0 条可忽略。五项相加等于总数（3 + 1 = 4 条 optional）；下面按影响排序列出该动手的部分。「0 条要立刻处理」只说明抓包里没有同时满足两项的证据——① 暴露面由证据确证、② 受影响对象已确证；缺口在哪一条都写在每条 rationale 里。这不代表站点安全：下面 3 条仍建议按优先级处理。

> **检查范围**：你提供的抓包里出现的 HTTP 响应头、Cookie 属性与请求侧配置，共 34 条规则。证据出处按容器不同：raw / curl / legacy（本工具的标记文本）是原文（可在文件里逐字搜到）；Burp(XML) 是解码后的报文文本（`base64="true"` 的元素在文件里是 base64 串，搜不到明文）；HAR 是按 name/value 重建的头行（头字段的 name 与 value 都能在文件里逐字搜到）；HAR 的**起始行/状态行**（如 `HTTP/1.1 200 OK`）由 `httpVersion` + `status` + `statusText` 三个字段重建，文件里搜不到这行原文——这也是重建。
> **不检查**：不验证漏洞是否可被利用、不发任何请求、不做注入/目录/弱口令扫描、不判断业务逻辑缺陷，也看不到抓包里没出现的响应。HAR 的 `cookies` / `queryString` 数组不参与判定（只看头行与 URL 原文，见输入注记）。
> **结论性质**：这是配置层信号 + 整改建议，不是漏洞报告；severity 的 high 表示「影响大、修复成本低，建议立刻处理」，**不等于本站已经被利用**。
> **`--redact` 的射程**：它只遮蔽 Cookie / `Authorization` 凭据的**值**（名字、属性、位置全部保留，因为规则判的就是这些）；**URL 查询参数的值不专门遮** —— 规则判的就是「哪个参数带了会话」，值本身就是证据，遮掉不可复核，遮罩层不会针对它做替换；但若它出现在被遮罩的头部行里（`Cookie:` / `Authorization:`），会随那一段一起被替换；**若 URL 里确有真凭据，请自行处理后再对外发送**；**不做站点匿名化** —— 域名、完整 URL、文件名在报告里仍是原文。对外发送前请自行判断哪些字段需要手工删除。

## 现在就要动手（3 条）

> 同一规则可能同时出现在两节：档位按条判定（CSRF / 分析类 cookie 等例外），各节只数属于该节档位的条数——所以同一条 finding 不会在两节里重复计数。

> 排序口径：按**实际后果**排（must-fix 先于 should-fix，同级按责任方），不按 severity 字母序，也不按命中数。标记「配置矛盾（功能问题）」的条目属于配置自相矛盾、后果是功能失效。
> 排序：按处置等级 → 风险类别 → 命中数（非按严重度）。

| # | 问题 | 谁改 | 改什么 | 怎么验证 | 不改会怎样 | 命中 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `header.csp-missing` | 后端 | 第一步：把策略先以 Content-Security-Policy-Report-Only 上线，观察并收集违规，直到每条违规都能说出它来自哪个第三方脚本或哪段内联代码（不需要清零，需要能解释来源）；第二步：按「只有 Report-Only」那条的样子做——把现有 RO 的策略串复制成强制版，先在一个页面上启用（单页灰度），确认无白屏再扩大；第三步：单页稳定后再全量切换，并保留 Report-Only 继续收集新违规。注意：此时报告会把本项降为「有空再修」（csp-report-only-only）——这是迁移中的正常状态，不是问题已解决 | `curl -sI https://<域名>/ \| grep -i '^content-security-policy'` | 没有任何来源限制，一旦页面存在注入点，脚本可直接从任意外部域加载执行。 | 1 |
| 2 | `header.missing-coop` | 后端 | 先判断：你的页面会被**别的站点**开窗或弹窗调用吗（OAuth 回调、嵌入式登录）？不会被调用 → 用 Cross-Origin-Opener-Policy: same-origin（最简单，直接切断 window.opener）；会被调用 → 用 same-origin-allow-popups，并让对端改用 postMessage 传值。（原文保留如下）响应头加 Cross-Origin-Opener-Policy: same-origin；需要被别的站点开窗调用的页面（OAuth 回调、嵌入式登录）改用 same-origin-allow-popups，并说明：OAuth / 支付回调这类 openers 场景（页面被第三方开窗/弹窗被调用）需要与对端确认用 postMessage 传值；同一站点下的多个子域（如 a.example.com / b.example.com）要逐个单独评估，不能一把改成 same-origin。不要退回到 unsafe-none：它让打开的窗口继续与本页共享浏览上下文，等于关闭了这项保护（与不设这个头等价）。边界情况：如果你的页面确实被别人跨域开窗、且依赖 window.opener 回传结果，这一项在当前架构下没有既安全又可用的取值（same-origin 与 same-origin-allow-popups 都会切断回传）——此时正确的做法是拆分独立子域或改用 postMessage 传值，而不是退回 unsafe-none | `curl -sI https://<域名>/ \| grep -i '^cross-origin-opener-policy'` | 同源打开的窗口之间仍共享浏览上下文，window.opener 可被用来做跨站脚本注入。另外：`unsafe-none` 本来就是浏览器的缺省值，所以「没配」在将来浏览器收紧默认值时能自动受益；把 `unsafe-none` 显式写死的站点则不会。这一点属于将来的收益，不是当下的额外暴露面。 | 1 |
| 3 | `header.missing-nosniff` | 后端 | 响应加 `X-Content-Type-Options: nosniff` | `curl -sI https://<域名>/ \| grep -i x-content-type-options` | 浏览器可能把上传的文本文件当脚本执行，上传功能等于半个 XSS 入口。 | 1 |

## 可以忽略（0 条）

（没有这一类）

## 有空再修（1 条）

共 1 条，按规则分行说明为什么改了更好但非必须：

| 规则 | 条数 | 为什么改了更好但非必须 |
| --- | --- | --- |
| `header.hsts-short-max-age` | 1 | 已有 HSTS，只是保护窗口偏短；补到一年是加分项，不是缺口。 |

## 可选加固（3 条）

这一组按「是否需要独立的整改排期」划分：它们通常是加固建议，不构成立即被攻破的路径。若你的业务在这些点上暴露（例如 URL 里带 token、页面依赖 window.opener），请以每条明细的 impact 为准优先处理——分档不替你判断后果。

| 规则 | 条数 | severity |
| --- | --- | --- |
| `header.missing-coep` | 1 | info |
| `header.missing-permissions-policy` | 1 | info |
| `header.missing-referrer-policy` | 1 | info |

## 摘要

| 指标 | 值 |
| --- | --- |
| 输入文件数 | 1 |
| 成功 / 失败 | 1 / 0 |
| 信号总数 | 7 |
| severity：high | 0 |
| severity：medium | 1 |
| severity：low | 2 |
| severity：info | 4 |
| category：cookie | 0 |
| category：response-header | 7 |
| category：request | 0 |
| 格式：har | 0 |
| 格式：curl | 0 |
| 格式：burp | 0 |
| 格式：raw | 1 |
| 格式：legacy | 0 |

severity 口径：high = 影响大、修复成本低，建议立刻处理（不等于本站已被利用）；medium = 影响取决于具体上下文；急不急以 verdict 为准（不等于本站已被利用）；low = 加固建议；若 verdict 是 must-fix，说明后果是确定的，照样要立刻做；info = 提示；是否需要动手只看 verdict——info 也可能进「现在就要动手」（例如 Referrer-Policy 写成 unsafe-url，比不写更危险：URL 里的参数会被带到第三方）

severity 与 verdict 是两套坐标：severity 说这条信号有多要紧，verdict 说该不该动手、由谁动手——同一条规则在不同目标上 verdict 可以不同（例如 CSRF token cookie 的 HttpOnly 建议会被改成「不要加」）。

## 聚合视图

| 规则 | 目标 | 命中 | 涉及文件 | 最高 severity | 处置 | 谁改 | 改什么 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `header.csp-missing` | Content-Security-Policy | 1 | 1 | medium | 尽快修 | 后端 | 第一步：把策略先以 Content-Security-Policy-Report-Only 上线，观察并收集违规，直到每条违规都能说出它来自哪个第三方脚本或哪段内联代码（不需要清零，需要能解释来源）；第二步：按「只有 Report-Only」那条的样子做——把现有 RO 的策略串复制成强制版，先在一个页面上启用（单页灰度），确认无白屏再扩大；第三步：单页稳定后再全量切换，并保留 Report-Only 继续收集新违规。注意：此时报告会把本项降为「有空再修」（csp-report-only-only）——这是迁移中的正常状态，不是问题已解决 |
| `header.missing-coop` | Cross-Origin-Opener-Policy | 1 | 1 | low | 尽快修 | 后端 | 先判断：你的页面会被**别的站点**开窗或弹窗调用吗（OAuth 回调、嵌入式登录）？不会被调用 → 用 Cross-Origin-Opener-Policy: same-origin（最简单，直接切断 window.opener）；会被调用 → 用 same-origin-allow-popups，并让对端改用 postMessage 传值。（原文保留如下）响应头加 Cross-Origin-Opener-Policy: same-origin；需要被别的站点开窗调用的页面（OAuth 回调、嵌入式登录）改用 same-origin-allow-popups，并说明：OAuth / 支付回调这类 openers 场景（页面被第三方开窗/弹窗被调用）需要与对端确认用 postMessage 传值；同一站点下的多个子域（如 a.example.com / b.example.com）要逐个单独评估，不能一把改成 same-origin。不要退回到 unsafe-none：它让打开的窗口继续与本页共享浏览上下文，等于关闭了这项保护（与不设这个头等价）。边界情况：如果你的页面确实被别人跨域开窗、且依赖 window.opener 回传结果，这一项在当前架构下没有既安全又可用的取值（same-origin 与 same-origin-allow-popups 都会切断回传）——此时正确的做法是拆分独立子域或改用 postMessage 传值，而不是退回 unsafe-none |
| `header.missing-nosniff` | X-Content-Type-Options | 1 | 1 | low | 尽快修 | 后端 | 响应加 `X-Content-Type-Options: nosniff` |
| `header.missing-coep` | Cross-Origin-Embedder-Policy | 1 | 1 | info | 有空再修 | 后端 | 注意 require-corp 会打断未声明 CORP/CORS 的第三方资源加载（图片/脚本/iframe 会缺）。**先判断你要不要跨源隔离**：只有需要 SharedArrayBuffer / 高精度计时 / Spectre 类隔离的应用（视频编辑、Web 游戏、WASM 高性能计算）才需要它；普通站点、营销页、博客不需要，加了只会增加页面损坏风险。做法：① 盘点页面上的第三方资源并逐一给它们声明 CORP 或 CORS 头；② 给本页面加 Cross-Origin-Embedder-Policy: require-corp，过渡期可用 credentialless 或先灰度一个页面；③ 观察异常后再扩大。两个注意事项：COEP 要与 COOP 成对配置（只加一个不会进入跨源隔离）；credentialless 在 Safari 上不支持，稳妥起见别把它当唯一方案；被嵌入的 iframe 目标自身仍需 CORP，否则照样加载失败 |
| `header.missing-permissions-policy` | Permissions-Policy | 1 | 1 | info | 有空再修 | 后端 | 响应头加 Permissions-Policy: camera=(self), microphone=(self), geolocation=(self)，只允许本站使用，再按业务需要逐项放开 |
| `header.missing-referrer-policy` | Referrer-Policy | 1 | 1 | info | 有空再修 | 后端 | HTML 响应加 `Referrer-Policy: strict-origin-when-cross-origin` |
| `header.hsts-short-max-age` | Strict-Transport-Security | 1 | 1 | info | 有空再修 | 运维 | 把 `Strict-Transport-Security` 的 max-age 提到 31536000（一年）以上 |

> 聚合只是索引：下面「输入明细」保留全部 7 条 finding 与逐条证据，未删除任何一条。

## 输入明细

### 1. `wp-plugins.raw`

- 格式：raw
- 通道：https
- 事务数：1
- 输入注记：解析范围：本工具按「一份文件 = 一笔事务」解析，本份解析了 1 笔（请求 + 响应）。同一文件里的其它报文不会被分析——如需逐笔分析，请用 legacy 标记，或把报文拆成多个文件。
- 输入注记：宽松正文模式：声明与实际不符时降级不抛错（头部一字节不改）
- 信号：7 条（本文件全部 7 条，high 0 / medium 1 / low 2 / info 4）

#### `header.csp-missing`（medium）

- where：response
- transaction：0
- header：`Content-Security-Policy`
- 证据：`HTTP/1.1 200 OK`
- 处置（verdict）：should-fix（尽快修）
- 谁改（who）：后端
- 改什么（how）：第一步：把策略先以 Content-Security-Policy-Report-Only 上线，观察并收集违规，直到每条违规都能说出它来自哪个第三方脚本或哪段内联代码（不需要清零，需要能解释来源）；第二步：按「只有 Report-Only」那条的样子做——把现有 RO 的策略串复制成强制版，先在一个页面上启用（单页灰度），确认无白屏再扩大；第三步：单页稳定后再全量切换，并保留 Report-Only 继续收集新违规。注意：此时报告会把本项降为「有空再修」（csp-report-only-only）——这是迁移中的正常状态，不是问题已解决
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -i '^content-security-policy'
- 不改会怎样：没有任何来源限制，一旦页面存在注入点，脚本可直接从任意外部域加载执行。
- 依据：该 HTML 响应没有可用的 Content-Security-Policy。浏览器不会限制任何脚本/样式/框架来源。证据取本响应起始行。
- 参考：`MDN: Content-Security-Policy`

#### `header.missing-coop`（low）

- where：response
- transaction：0
- header：`Cross-Origin-Opener-Policy`
- 证据：`HTTP/1.1 200 OK`
- 处置（verdict）：should-fix（尽快修）
- 谁改（who）：后端
- 改什么（how）：先判断：你的页面会被**别的站点**开窗或弹窗调用吗（OAuth 回调、嵌入式登录）？不会被调用 → 用 Cross-Origin-Opener-Policy: same-origin（最简单，直接切断 window.opener）；会被调用 → 用 same-origin-allow-popups，并让对端改用 postMessage 传值。（原文保留如下）响应头加 Cross-Origin-Opener-Policy: same-origin；需要被别的站点开窗调用的页面（OAuth 回调、嵌入式登录）改用 same-origin-allow-popups，并说明：OAuth / 支付回调这类 openers 场景（页面被第三方开窗/弹窗被调用）需要与对端确认用 postMessage 传值；同一站点下的多个子域（如 a.example.com / b.example.com）要逐个单独评估，不能一把改成 same-origin。不要退回到 unsafe-none：它让打开的窗口继续与本页共享浏览上下文，等于关闭了这项保护（与不设这个头等价）。边界情况：如果你的页面确实被别人跨域开窗、且依赖 window.opener 回传结果，这一项在当前架构下没有既安全又可用的取值（same-origin 与 same-origin-allow-popups 都会切断回传）——此时正确的做法是拆分独立子域或改用 postMessage 传值，而不是退回 unsafe-none
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -i '^cross-origin-opener-policy'
- 不改会怎样：同源打开的窗口之间仍共享浏览上下文，window.opener 可被用来做跨站脚本注入。另外：`unsafe-none` 本来就是浏览器的缺省值，所以「没配」在将来浏览器收紧默认值时能自动受益；把 `unsafe-none` 显式写死的站点则不会。这一点属于将来的收益，不是当下的额外暴露面。
- 依据：COOP 缺失：同源打开的窗口之间仍共享浏览上下文；当页面存在可被诱导跳转或 opener 引用时，window.opener 会成为跨站脚本注入面。证据取本响应起始行。只按头名与值匹配，未做完整语义解析。
- 参考：`MDN: Cross-Origin-Opener-Policy`

#### `header.missing-nosniff`（low）

- where：response
- transaction：0
- header：`X-Content-Type-Options`
- 证据：`HTTP/1.1 200 OK`
- 处置（verdict）：should-fix（尽快修）
- 谁改（who）：后端
- 改什么（how）：响应加 `X-Content-Type-Options: nosniff`
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -i x-content-type-options
- 不改会怎样：浏览器可能把上传的文本文件当脚本执行，上传功能等于半个 XSS 入口。
- 依据：该头整行不存在（X-Content-Type-Options: nosniff），浏览器可能自行嗅探类型。证据取本响应起始行。
- 参考：`OWASP Secure Headers`, `CWE-436`

#### `header.hsts-short-max-age`（info）

- where：response
- transaction：0
- header：`Strict-Transport-Security`
- 证据：`Strict-Transport-Security: max-age=3600`
- 处置（verdict）：optional（有空再修）
- 谁改（who）：运维
- 改什么（how）：把 `Strict-Transport-Security` 的 max-age 提到 31536000（一年）以上
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -i strict-transport-security
- 不改会怎样：HSTS 保护窗口太短，频繁回落到不强制 HTTPS 的状态。
- 依据：max-age=3600 秒（约 0 天）短于 180 天，强制 HTTPS 的窗口偏短。
- 参考：`RFC 6797 §6.1.1`

#### `header.missing-coep`（info）

- where：response
- transaction：0
- header：`Cross-Origin-Embedder-Policy`
- 证据：`HTTP/1.1 200 OK`
- 处置（verdict）：optional（有空再修）
- 谁改（who）：后端
- 改什么（how）：注意 require-corp 会打断未声明 CORP/CORS 的第三方资源加载（图片/脚本/iframe 会缺）。**先判断你要不要跨源隔离**：只有需要 SharedArrayBuffer / 高精度计时 / Spectre 类隔离的应用（视频编辑、Web 游戏、WASM 高性能计算）才需要它；普通站点、营销页、博客不需要，加了只会增加页面损坏风险。做法：① 盘点页面上的第三方资源并逐一给它们声明 CORP 或 CORS 头；② 给本页面加 Cross-Origin-Embedder-Policy: require-corp，过渡期可用 credentialless 或先灰度一个页面；③ 观察异常后再扩大。两个注意事项：COEP 要与 COOP 成对配置（只加一个不会进入跨源隔离）；credentialless 在 Safari 上不支持，稳妥起见别把它当唯一方案；被嵌入的 iframe 目标自身仍需 CORP，否则照样加载失败
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -iE '^cross-origin-(embedder|opener)-policy'；同时用浏览器控制台看有无 CORP/CORS 报错
- 不改会怎样：无法声明只加载明确授权的跨域资源，也就用不上依赖隔离的强特性（如 SharedArrayBuffer）。
- 依据：COEP 缺失：页面无法声明「只加载明确授权的跨域资源」，因此也用不上依赖隔离的强特性（如 SharedArrayBuffer）。证据取本响应起始行。只按头名与值匹配，未做完整语义解析。
- 参考：`MDN: Cross-Origin-Embedder-Policy`

#### `header.missing-permissions-policy`（info）

- where：response
- transaction：0
- header：`Permissions-Policy`
- 证据：`HTTP/1.1 200 OK`
- 处置（verdict）：optional（有空再修）
- 谁改（who）：后端
- 改什么（how）：响应头加 Permissions-Policy: camera=(self), microphone=(self), geolocation=(self)，只允许本站使用，再按业务需要逐项放开
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -i '^permissions-policy'
- 不改会怎样：缺这个头不会让跨源 iframe 获得这些能力（camera/microphone/geolocation 的默认允许列表本来就是 self）；真正后果是**无法进一步收紧**——不能用 () 彻底关掉，也不能只放给某个合作方。
- 依据：该 HTML 响应没有 Permissions-Policy：无法限制摄像头、麦克风、地理位置等浏览器特性。本轮只看有无，不校验允许列表内容。证据取本响应起始行。
- 参考：`MDN: Permissions-Policy`

#### `header.missing-referrer-policy`（info）

- where：response
- transaction：0
- header：`Referrer-Policy`
- 证据：`HTTP/1.1 200 OK`
- 处置（verdict）：optional（有空再修）
- 谁改（who）：后端
- 改什么（how）：HTML 响应加 `Referrer-Policy: strict-origin-when-cross-origin`
- 怎么验证（verify）：curl -sI https://<域名>/ | grep -i referrer-policy
- 不改会怎样：跳转到第三方时可能把带查询参数的完整 URL 一起送出去（可能含 token）。注意方向：不设时现代浏览器默认 strict-origin-when-cross-origin（安全），本项只是少一层显式声明；把值写成不安全的值反而更糟 → 见 referrer-policy-unsafe。
- 依据：该头整行不存在（Referrer-Policy），跨站跳转会按浏览器默认策略携带 Referer。证据取本响应起始行。
- 参考：`OWASP Secure Headers`

## 证据完整性

无证据完整性告警

## 规则覆盖

| 状态 | 条数 |
| --- | --- |
| hit | 7 |
| clean | 7 |
| skipped | 0 |
| not-applicable | 3 |
| not-triggered | 17 |

> **0 命中要分四种读法**：`clean` 是「判据前提成立、检查后未命中」（确实看过、确实没中）；`not-applicable` 是「看过前提，判定这条规则对这份输入没意义」（不是没看）；`not-triggered` 是「规则已启用，但本次输入没触发它的判据」（不是没问题，是没机会判）；`skipped` 是「证据不足，想看看不了」，**也包含判据前提不可知**（例如传输方式未知，具体原因见下方 skip 原因表）。四者混着读会把「没测」当成「没问题」。

#### 既无命中也无 clean 的规则（20 条）

这些规则既没有命中、也没有「看过但没中」；说明它们的判据前提在这批抓包里没成立。**这不等于「没有问题」，也不等于「工具没看」**——原因要么是不适用（例如没有明文 HTTP 响应、没有 CORS 相关头），要么是证据不足（例如通道未知）。要确认风险状态，得补上能让前提成立的样本。

| 规则 | 不适用 | 证据不足 |
| --- | --- | --- |
| `cookie.missing-httponly` | 0 | 0 |
| `cookie.missing-secure` | 0 | 0 |
| `cookie.missing-samesite` | 0 | 0 |
| `cookie.samesite-none-without-secure` | 0 | 0 |
| `cookie.domain-too-wide` | 0 | 0 |
| `cookie.expires-too-long` | 0 | 0 |
| `cookie.prefix-violation` | 0 | 0 |
| `cookie.session-cookie-on-auth` | 0 | 0 |
| `header.weak-csp` | 0 | 0 |
| `header.cors-wildcard-with-credentials` | 0 | 0 |
| `header.cors-reflect-origin` | 0 | 0 |
| `header.cors-null-origin` | 0 | 0 |
| `request.cookie-over-http` | 1 | 0 |
| `header.x-xss-protection-legacy` | 0 | 0 |
| `header.csp-wildcard-allowlist` | 0 | 0 |
| `header.csp-report-only-only` | 0 | 0 |
| `header.missing-corp` | 1 | 0 |
| `header.referrer-policy-unsafe` | 0 | 0 |
| `header.cross-domain-policies-not-none` | 0 | 0 |
| `header.h2-connection-specific` | 1 | 0 |

（没有规则因证据不足被跳过）

## 附录

#### 规则清单

| rule_id | 标题 | 依据 |
| --- | --- | --- |
| `cookie.missing-httponly` | Set-Cookie 缺少 HttpOnly 属性 | `RFC 6265bis §4.1.3, CWE-1004` |
| `cookie.missing-secure` | Set-Cookie 缺少 Secure 属性 | `RFC 6265bis §4.1.3, CWE-614` |
| `cookie.missing-samesite` | Set-Cookie 缺少 SameSite 属性 | `RFC 6265bis §4.1.4, CWE-1275` |
| `cookie.samesite-none-without-secure` | SameSite=None 但缺少 Secure | `RFC 6265bis §4.1.4, CWE-1275` |
| `cookie.domain-too-wide` | Cookie Domain 过宽（单标签域） | `RFC 6265bis §4.1.2.3, CWE-1275` |
| `cookie.expires-too-long` | Cookie 有效期过长 | `RFC 6265bis §4.1.2.2, OWASP WSTG-SESS-02` |
| `cookie.prefix-violation` | Cookie 名称前缀约束被违反 | `RFC 6265bis §4.1.3, CWE-1004` |
| `cookie.session-cookie-on-auth` | 鉴权相关 Cookie 无持久化属性（会话 Cookie） | `RFC 6265bis §4.1.2` |
| `header.missing-hsts` | HSTS 未声明或已失效 | `RFC 6797 §6.1, OWASP Secure Headers` |
| `header.hsts-short-max-age` | HSTS max-age 短于 180 天 | `RFC 6797 §6.1.1` |
| `header.missing-nosniff` | 缺少 X-Content-Type-Options: nosniff | `OWASP Secure Headers, CWE-436` |
| `header.missing-frame-options` | 缺少有效帧保护（X-Frame-Options / CSP frame-ancestors） | `OWASP Secure Headers, CWE-1021` |
| `header.weak-csp` | CSP 含弱指令（unsafe-inline / unsafe-eval / 单独 *） | `CSP Level 3 §6.1, CWE-79` |
| `header.cors-wildcard-with-credentials` | CORS 通配来源与凭据同时出现 | `Fetch Standard §3.2, CWE-942` |
| `header.cors-reflect-origin` | CORS 反射请求 Origin 并放行凭据 | `Fetch Standard §3.2, CWE-942` |
| `header.cors-null-origin` | CORS 允许 null 来源 | `Fetch Standard §3.2, CWE-942` |
| `header.server-version-leak` | Server / X-Powered-By 泄露版本号 | `OWASP WSTG-INFO-02` |
| `header.missing-referrer-policy` | 缺少 Referrer-Policy | `OWASP Secure Headers` |
| `header.cache-on-sensitive` | 敏感响应缺少 Cache-Control: no-store | `OWASP WSTG-ATHN-06, CWE-525` |
| `request.sensitive-param-in-url` | 查询串携带会话类参数 | `OWASP WSTG-ATHN-05, CWE-598` |
| `request.get-with-body` | GET/HEAD 请求带正文 | `RFC 9110 §9.3.1` |
| `request.cookie-over-http` | 明文 HTTP 上传输 Cookie | `OWASP WSTG-SESS-02, CWE-319` |
| `request.duplicate-param` | 同名查询参数重复且值不同 | `OWASP WSTG-INPV-04, CWE-235` |
| `header.x-xss-protection-legacy` | X-XSS-Protection 处于启用态（该头已被现代浏览器废弃） | `OWASP Secure Headers Project: X-XSS-Protection` |
| `header.csp-missing` | HTML 响应完全没有 CSP | `MDN: Content-Security-Policy` |
| `header.csp-wildcard-allowlist` | CSP 的关键指令里出现裸 *（无方案限制） | `MDN: CSP source values（* 通配）` |
| `header.csp-report-only-only` | 只有 Report-Only，没有强制生效的 CSP | `MDN: Content-Security-Policy-Report-Only` |
| `header.missing-permissions-policy` | HTML 响应缺少 Permissions-Policy | `MDN: Permissions-Policy` |
| `header.missing-coop` | COOP 缺失或被显式关闭 | `MDN: Cross-Origin-Opener-Policy` |
| `header.missing-coep` | COEP 缺失或被显式关闭 | `MDN: Cross-Origin-Embedder-Policy` |
| `header.missing-corp` | 非 HTML 资源未声明 Cross-Origin-Resource-Policy | `MDN: Cross-Origin-Resource-Policy` |
| `header.referrer-policy-unsafe` | Referrer-Policy 的取值比不写更差（unsafe-url 等） | `MDN: Referrer-Policy, OWASP Secure Headers Project: Referrer-Policy` |
| `header.cross-domain-policies-not-none` | X-Permitted-Cross-Domain-Policies 存在但不是 none | `OWASP Secure Headers Project: X-Permitted-Cross-Domain-Policies` |
| `header.h2-connection-specific` | HTTP/2 响应里出现连接专属头（connection / keep-alive / transfer-encoding / upgrade / proxy-connection） | `RFC 9113 §8.2.2 Connection-Specific Header Fields` |

#### 已知局限

1. curl -v 不承载正文：适配器按「无正文」处理，并把 [data not shown] 记进 notes。
2. raw 的请求/响应分界按声明长度消费后再找状态行；正文里恰有一行以 HTTP/ 开头且声明长度不可用时，可能误判分界。
3. HAR 不补 Content-Length：适配器不伪造头，源报文没有定界信息时正文不落进原始字节里；但条目声明了 postData 时 `request.get-with-body` 仍会触发（判据取自 postData，不是 CL）。
4. HTTP/2、HTTP/3 的版本串会被归一（`h2`/`h3`/`h2c`/`HTTP/2` → `HTTP/2.0` 等）才能通过请求行校验；本工具不实现长连接与帧层语义（HAR 里的 h2 头已经是解码后的明文头）。
5. Burp 的 <url>/<host>/<mimetype>/<extension>/<comment> 只进 notes，不参与判定。
6. 正文为 gzip/deflate 时解压后只查敏感字段字面量（证据仍取 Content-Encoding 那一行原文，解压内容不进报告）；br/zstd 标准库无实现，仍记 not-applicable 并写明编码名。
7. 证据以规范化文本（canonical_text）为基准，不是原始文件；HAR 等格式的原文里找不到头行原文属正常。
8. 本工具只列信号，不下漏洞结论，也不发起任何网络请求。
