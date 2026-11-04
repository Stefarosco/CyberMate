# CSP 家族 5 条 · 第一阶段审计（只读，锚 `49c311d`）

审计人：主管1 ｜ 时间：2026-11-04 ｜ 范围：`header.weak-csp` / `header.csp-missing` /
`header.csp-wildcard-allowlist` / `header.csp-report-only-only` / `header.h2-connection-specific`
方法：读实现 → 造对立样本 → 看 `coverage` 与 `verdict` 归到哪一档 → 拿三批语料数命中。
纪律：本阶段**不改代码**；判不出写 `unknown`，不写"没问题"。

---

## 表一：五条规则（六列）

| 规则 ID | 当前逻辑 | 预期行为 | 已发现问题 | 修正方案 | 测试证据 |
|---|---|---|---|---|---|
| `header.csp-missing` | `_rule_csp_gap()`（`src/analyzer.py:1293`）先过 `_csp_applicable()`（`:1205`）：1xx/204/304/3xx → 不适用；**无 `Content-Type` → 视为 HTML 继续判**（`:1214`，备注「按 HTML 假档处理，需人工确认」）。无强制 CSP 且无 RO → emit，`evidence=response.start_line`；有强制 CSP → `checked` 不报；RO-only → 只让 `csp-report-only-only` 报 | 只在**确实会渲染 HTML**的响应上判；拿不准时档位要跟证据走，不能既写"需人工确认"又给 `should-fix` | **P1 假阳性（可复现，已按响应体细分）**：`data/wire` 里 4 条"无 CT"命中，**只有 1 条是假阳性**——`wire_json-no-ctype.raw` 响应体 `{"a":1}`；另 3 条响应体是 `<html>no ct</html>`，判得对。原方案"无 CT 一律降档"会漏掉那 3 条真问题（V2 用响应体首字符反驳，我复算一致）。| **响应体嗅探**而不是一刀切：首个非空白字符 `<` → 按 HTML 维持现档；`{`/`[` → `info`+`optional`（"响应体看起来是 JSON"）；其他 / 空体 / 仅头抓包 → `info`+`optional`（"无法判断内容类型"）。嗅探结论写进 rationale，档位跟它走 | `python -m src.report data/wire --format json` → 4 条 `header.csp-missing` 含「无 Content-Type」字样，`verdict=should-fix`；`data/wire/wire_json-no-ctype.raw` 响应体 `{"a":1}` |
| `header.csp-missing`（覆盖语义） | RO-only 时 `ctx.checked("header.csp-missing")` 但不 emit（`:1313`） | 同族规则代报可以，但 `coverage` 的 `clean` 不能被读成"有 CSP" | **P3 语义歧义**：`ro_none.raw`（只有 RO、无强制 CSP）里 `header.csp-missing` 记 **clean**，实际强制 CSP 完全不存在 | 文档写明 `clean` 只表示"本规则无需另报"，并在报告里给同族代报的指向；或新增 `delegated` 状态 | `python -m src.report <ro_none.raw> --format json` → `coverage["header.csp-missing"] == "clean"`，`findings` 只有 `csp-report-only-only` |
| `header.weak-csp` | `_rule_csp()`（`:1579`）遍历强制 + RO 全部值，按指令分级：`script-src/default-src/object-src/base-uri` → `medium`，其余 → `info`；关键字表 `WEAK_CSP_KEYWORDS`（`:111`）**大小写敏感**，注释明写「'UNSAFE-INLINE' 不算」（`:109`） | 与浏览器实际解析一致；不然弱 CSP 会被说成 clean | **P1 假阴性（已用真浏览器证实）**：`'UNSAFE-INLINE'` 我们判 clean，但 Chrome 把它当 `'unsafe-inline'` 执行——弱 CSP 被我们说成没问题。实测见下方「表四」 | 比较前 `.lower()`（CSP 关键字按 ASCII 不区分大小写）；注释那句「大小写敏感」是错的，要删；补 `'UNSAFE-INLINE'` 正例与 `'self'` 反例 | 工具侧：`python -m src.report <upper.raw> --format json` → `coverage["header.weak-csp"]=="clean"`、0 finding；浏览器侧：`upper.html` 内联脚本**执行了**（`RAN`），`strict.html`（`script-src 'self'`）被拦（`NOT_RUN`） |
| `header.weak-csp` / `header.csp-wildcard-allowlist`（字段一致性） | `weak-csp` 用 `raw_name = raw_pairs[0][0]`（`:1593`，取**第一个强制**头的名字）；`wildcard` 直接写死 `header="Content-Security-Policy"`（`:1388`） | `header` 字段必须指向**证据所在那一行**的头 | **P2 字段与证据打架（可复现）**：只有 Report-Only 命中时，`evidence` 是 `Content-Security-Policy-Report-Only: …`，而 `header` 写 `Content-Security-Policy`。客户按 `header` 去原文里搜会搜错处 | 让 `header` 跟随命中行的原始名（`line_of` 已经知道是哪一个） | `weak_ro.raw`（强制 `'self'` + RO `'unsafe-inline'`）→ finding 的 `header=Content-Security-Policy`、`evidence=Content-Security-Policy-Report-Only: script-src 'unsafe-inline'`；`ro_only.raw` 同形 |
| `header.csp-wildcard-allowlist` | `_rule_csp_wildcard()`（`:1346`）逐指令逐 token 比对 `_CSP_WILDCARD_TOKENS`（`:1194`，6 个字面量：`*`、`https://*`、`http://*`、`*://*`、`https:`、`http:`）；高风险指令 `medium`，仅非脚本类或仅 RO → `info` | 只认字面量就要说清边界；别让 `https://*:*` 这类变体静默漏掉 | **P3 覆盖边界**：带端口/多段的写法（`https://*:*`、`*:*`）不在表里 → 静默 clean；真实语料 `real 4 / wire 5 / wire-tls 0` 命中里没有这类，**属未测形态**，不是已证明没问题 | 要么把变体补进表，要么在 `SCOPE_LINES` 写明"只认这 6 种写法" | `data/real 4 条（info）｜data/wire 5 条（info 4 / medium 1）｜wire-tls 0` |
| `header.csp-report-only-only` | 由 `_rule_csp_gap()` 两处 emit（`:1311`、`:1338`）：无强制 CSP + 有 RO，或强制 CSP 为空值 + 有 RO | 一条事实只报一次，不因"强制版是缺失还是空值"变成两条不同规则 | **未见问题**（构造 + 语料均自洽）：`ro_none.raw` → 1 条 low；强制版为空值 + RO → 仍 1 条 low，且 `csp-missing` 同时报出并写明「头存在但值为空」 | 无 | `data/real 1 / wire 1 / wire-tls 0`；构造两形态各 1 条 |
| `header.h2-connection-specific` | `_rule_h2_connection_specific()`（`:1260`）：只在 `response.version` 以 `HTTP/2` 开头时判（`:1271`），扫 `H2_FORBIDDEN_HEADERS`（`:398`，6 个），`te: trailers` 例外放行 | 只报能拿真证据的那一件事（版本串是 h2 + 文本头出现禁用头），不碰帧层 | **P3 证据等级不足**：三批语料 **0 命中**（`real 0 / wire 0 / wire-tls 0`），至今**只有构造样本**证据；HTTP/3 不覆盖（文档已声明）。另：HAR 的 `httpVersion: "h2"` 会被 loader 归一到 `HTTP/2.0`（已验，不是缺陷） | 交付材料里给这条标「证据等级：仅构造样本」，别和"真实语料命中"的规则并排展示 | `h2.har`（`httpVersion:"h2"` + `connection: keep-alive`）→ 1 条 `low`，`evidence=connection: keep-alive`；语料 0 |

---

## 表二：三批语料命中（现算，`49c311d`）

| 规则 | data/real（25 份 / 190 条） | data/wire（50 / 418） | data/wire-tls（16 / 141） |
|---|---|---|---|
| `header.weak-csp` | 14（medium 5 / info 9） | 2（medium 2） | 1（medium 1） |
| `header.csp-missing` | 3（medium 3） | 35（medium 35） | 14（medium 14） |
| `header.csp-wildcard-allowlist` | 4（info 4） | 5（info 4 / medium 1） | 0 |
| `header.csp-report-only-only` | 1（low 1） | 1（low 1） | 0 |
| `header.h2-connection-specific` | 0 | 0 | 0 |

算式：`data/real` 190 条里 CSP 家族 = 14+3+4+1+0 = **22**；`data/wire` 418 里 = 2+35+5+1+0 = **43**；
`data/wire-tls` 141 里 = 1+14+0+0+0 = **15**。

## 表三：需要另一个人独立复核的三条（我不自证）

| # | 待复核 | 为什么我一个人不够 |
|---|---|---|
| 1 | ~~`'UNSAFE-INLINE'` 浏览器是否真的生效~~ → **已自证**（Chrome 实测，见表四） | 仍需**另一浏览器**复核：我只测了 Chrome，Firefox/Safari 未测 |
| 2 | ~~`wire_json-no-ctype` 是否该降档~~ → **已定：改成响应体嗅探**（V2 用响应体首字符反驳了我的"一刀切"：3 份是 `<html>no ct</html>`、只有 1 份是 `{"a":1}`；我复算一致，他对） | 仍需别人复核的只剩"嗅探阈值"：我只把 `<` 与 `{`/`[` 当判据，其他一律判不出 |
| 3 | `header` 字段跟随命中行改名后，有没有下游按键名分组的地方会受影响 | 我改的是我写的代码，看不出别人怎么用它 |

## 本阶段不动的

- 不改任何代码、不改语料、不改文档；以上都是**问题清单**，等主管/V2 确认后再落。
- 未做渗透语义复核（"这条 CSP 到底挡不挡得住某类 XSS"）——超出本阶段范围。

---

## 表四：`'UNSAFE-INLINE'` 是否生效（真浏览器，2026-11-04）

方法：本地 `file://` 页 + `<meta http-equiv="Content-Security-Policy" content="…">`，
内联脚本改写 `#r` 的文本；页面里读回 `RAN` / `NOT_RUN`。**不用外网**。

| 页面 | CSP 内容 | 内联脚本 | 说明 |
|---|---|---|---|
| `none.html` | 无 | **RAN** | 基线：没有 CSP 时内联脚本当然执行 |
| `lower.html` | `script-src 'unsafe-inline'` | **RAN** | 基线：小写放开 |
| `upper.html` | `script-src 'UNSAFE-INLINE'` | **RAN** | **关键格**：大写同样放开 → 关键字**不区分大小写** |
| `strict.html` | `script-src 'self'` | **NOT_RUN** | 反例：`'self'` 不许内联，证明判据没失效 |

结论：Chrome 126 把 `'UNSAFE-INLINE'` 当 `'unsafe-inline'`。
所以 `src/analyzer.py:109` 那句「大小写敏感：'UNSAFE-INLINE' 不算」是**把弱 CSP 说成 clean**，
不是保守选择。**这是本轮唯一一条我用真实验证过、不需要别人再点头的缺陷。**

边界：只测了 Chrome（UA `…Chrome/126…`），`file://` 源。Firefox/Safari 未测；
规范上关键字按 ASCII 不区分大小写，两家应当一致，但**未测就不写"一致"**。
