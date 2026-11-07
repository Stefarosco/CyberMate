# ARCHITECTURE_MAP.md — CyberMate 核心架构与调用关系

锚：`4f3522c`（干净）｜ 正文来源：1 BOT（vibec-1）19:08:30 报告 ｜ 校对：V1，交叉核对 2-bot / 4-bot

> ⚠️ **两套行号，别混用。**
> - 正文里的行号取自 1 BOT 的 **2806 行脏快照**（`sha256 17c055bd…`，19:07:27 取数）。
> - **干净锚 `4f3522c` 上的同一批符号**（V1 18:47 用 Serena 实测）：
>   `analyze` 2467 ｜ `resolve_rules` 2394 ｜ `_Context` 573 ｜ `Finding` 130 ｜ `AnalysisReport` 149 ｜
>   `_RuleSpec` 270 ｜ `main` 2619 ｜ `RULE_IDS` 394 ｜ `_COOKIE_RULES` 710 ｜ `_RESPONSE_HEADER_RULES` 1022 ｜
>   `_REQUEST_RULES` 2269 ｜ `_GROUP_MEMBERS` 2420 ｜ `_GROUP_ORDER` 2427
> - 两套相差 28–86 行（依符号在文件中的位置）。引用前先 `sha256sum src/analyzer.py`。

## V1 校对：四处更正（2-bot / 4-bot 复核后）

1. **`analyzer` 并没有调用 `hp.parse_http_*`。** `rg -c "hp\.parse_http" src/analyzer.py` = **1**，且那一处是 docstring + 错误消息。
   analyzer 只用了 `hp.BODY_TRUNCATED` / `hp.BODY_OPAQUE` / `hp.BODY_NONE` 三个常量；**解析发生在 loader 内部**。
2. **`Finding` 的唯一构造点是 `_Context.emit`**（干净锚 `src/analyzer.py:638` 的 `finding = Finding(`；脏快照 :666）。
   所以架构文档该写「Finding 的唯一构造点在 emit」，而不是「analyze 是唯一入口」——`tools/regress_real.py:117` 也调用 `analyze`，入口不止一个。
3. **依赖方向是 DAG**：`analyzer → loader → http_parser`；`http_parser` 里 `rg loader` = **0**，无循环导入。
4. **本图未覆盖两块，且是 V2 判定「最贵的遗漏」**：`src/actions.py`（957 行，档位/处置/覆盖层）与 `src/gitinfo.py`
   （出处行 `提交 <sha>` / `+dirty` 的唯一来源）。缺了 `analyzer → actions → report → gitinfo` 这条输出边，
   架构图回答不了「finding 怎么变成客户看得见的 must-fix / should-fix / optional」。下一轮必须补。

---

【Phase 1 + Phase 2 · 1 BOT · 架构图 + Serena 能力验收】

## 0. 观测条件（必读，否则行号会对不上）
```
HEAD           = 4f3522c（master），但**工作区已脏**（第三方写入，非我）
analyzer.py    = 2806 行 / 131,976 字节 / sha256 17c055bdbfbb6d64（快照 19:07:27）
                 干净基线那版是 2722 行 / 126,813 字节（18:59 实测，V1 基线同口径）
符号数（Serena）= 干净版 124（6 类 + 49 常量 + 69 函数）；脏快照 127（6 + 51 + 70）
其它脏项        = M src/actions.py、?? tools/probe_160_p_items.py、?? .repro_2bot/、?? .serena/
```
本报告行号：**除符号数外全部取自 2806 行脏快照**（1-based）。引用前请 `sha256sum src/analyzer.py` 比对。

---

## Phase 1 架构与调用关系

### 1.1 模块职责表（行数=脏快照 `wc -l`；符号数=Serena `get_symbols_overview`）

| 模块 | 一句话定位 | 行数 | 符号数（类/常量/函数） |
|---|---|---|---|
| `src/analyzer.py` | 规则引擎：`HttpExchange` → `Finding`/`AnalysisReport`，34 条规则 + 34 条 `_RuleSpec` 元数据 | 2806 | 124（6/49/69）干净版；127（6/51/70）脏快照 |
| `src/http_parser.py` | 报文解析层：字节/文本 → `HttpExchange`(transactions/request/response) | 1727 | 61（9/21/31） |
| `src/report.py` | 报告层：批量输入 → 结论/汇总/判定块 → Markdown/HTML/JSON | 2376 | 90（4/27/59） |
| `src/loader.py` | 适配层：curl/har/burp/raw/legacy → 规范化 `LoadedExchange`（含 scheme、notes、canonical_text） | 1485 | 75（7/22/46） |
| `src/ingest.py` | 第三方结果接入（ZAP/humble）→ 跨工具对照 | 1041 | 40（1/15/24） |
| 合计（5 个） | | 9435 | 390 |

### 1.2 核心符号清单（文件:行号，脏快照）

| 符号 | 位置 | 说明 |
|---|---|---|
| `class Finding` | analyzer.py:130 | 单条信号（rule_id/severity/evidence/where/rationale/how） |
| `class AnalysisReport` | analyzer.py:149 | 聚合结果（findings/skipped/counters/coverage/message_warnings） |
| `class _RuleSpec` | analyzer.py:269 | 规则元数据（第 4 个位置参数是 `title`） |
| `_RULE_SPECS` | analyzer.py:278 | 34 条元组 |
| `class _Context` | analyzer.py:601 | 单事务分析上下文（emit/skip/checked/status） |
| `_COOKIE_RULES` / `_RESPONSE_HEADER_RULES` / `_REQUEST_RULES` | analyzer.py:738 / 1050 / 2355 | 8 / 22 / 4 |
| `_rule_cookies` / `_rule_response_headers` / `_rule_request_side` | analyzer.py:750 / 1079 / 2363 | 三个规则组实现 |
| `_GROUP_ORDER` | analyzer.py:2511 | `(_rule_cookies, _rule_response_headers, _rule_request_side)` |
| `def resolve_rules` | analyzer.py:2478 | 白名单/取反 → `frozenset` |
| `def analyze` | analyzer.py:2551 | 唯一对外分析入口 |
| `def _sort_findings` | analyzer.py:2618 | 稳定排序 |
| `def main`（analyzer CLI） | analyzer.py:2703 | `python -m src.analyzer` |
| `class HttpExchange` | http_parser.py:1345 | 解析产物（dict 子类） |
| `parse_http_bytes` / `parse_http_transactions` | http_parser.py:1524 / 1564 | 解析入口 |
| `class LoadedExchange` | loader.py:95 | 适配产物（exchange/source_format/scheme/notes/canonical_text） |
| `def load_exchange` | loader.py:1350 | 统一装载入口（返回处 :1419） |
| `def analyze_input` | report.py:270 | 单文件分析（吞异常→InputResult.error） |
| `render_markdown` / `render_html` / `write_report` | report.py:954 / 1528 / 2162 | 渲染与落盘出口 |
| `def main`（report CLI） | report.py:2232 | `python -m src.report` |

### 1.3 三条调用链

**(a) CLI 两条**
```
python -m src.report  →  report.main:2232 → collect_inputs:169 → analyze_input:270 ─┐
                                                                                    ↓ 见 (b)
python -m src.analyzer → analyzer.main:2703 → (http_parser 解析) → analyze:2551 → 打印 MD/JSON
```

**(b) 文件 → 报告**
```
report.analyze_input:270
  ├─ loader.load_exchange:1350
  │    ├─ detect_format:356  ↔ _looks_like_har:291 / _looks_like_burp:309 / _looks_like_curl:313
  │    ├─ adapt_har:487 / adapt_legacy:404 / (curl/burp 适配器)
  │    └─ 返回 LoadedExchange:1419（exchange, source_format, scheme, notes, canonical_text）
  ├─ analyzer.analyze:2551  ← 传 https_hint=_hint_for(loaded, https_hint)
  └─ report 侧渲染：render_markdown:954 / render_html:1528 / write_report:2162
```
（`http_parser.HttpExchange:1345` 在 loader 适配器内部生成，经 `parse_http_transactions:1564`）

**(c) 规则引擎内部**
```
analyze:2551
  ├─ resolve_rules:2478 → enabled: frozenset
  ├─ for transaction (:2589) ─ ctx = _Context(:604, 快照自变量)
  │     └─ for implementation in _GROUP_ORDER (:2595)
  │           _rule_cookies:750 / _rule_response_headers:1079 / _rule_request_side:2363
  │             ├─ ctx.checked:634  ctx.emit:657  ctx.skip:682
  │             └─ ctx.sorted_findings:717
  ├─ records.extend(ctx.sorted_findings()) (:2600)；skipped 汇总 (:2601)
  ├─ status 跨事务聚合 (:2605-2606)
  └─ return AnalysisReport(:2609)  ← coverage=_coverage(status, enabled) :2613
```

### 1.4 数据流（每段标负责符号）

| 阶段 | 负责符号 | 产物 |
|---|---|---|
| 输入识别 | `loader.detect_format:356` + `_looks_like_*` | 格式名（har/burp/curl/legacy/raw/sqlite） |
| 适配 | `adapt_har:487` / `adapt_legacy:404` / curl/burp 适配器 | `LoadedExchange`（:95；:1419 构造） |
| 解析 | `http_parser.parse_http_transactions:1564` | `HttpExchange:1345`（transactions/request/response/encoding/data） |
| 分析 | `analyze:2551` + `_Context:601` + 三组规则 | `AnalysisReport:149` |
| 汇总 | `report.summarize:551` / `decision_blocks:599` / `aggregate_rows:679` | 计数、判定块 |
| 渲染 | `render_markdown:954` / `render_html:1528` / `write_report:2162` | MD / HTML / JSON |
| PDF | **无生产者**（手工 Chrome headless，见我这轮另一份 PDF 审计结论） | `docs/样例交付件.pdf` |

### 1.5 规则注册表 ↔ 三组映射（算术证明）

```
_RULE_SPECS 条目            = 34（AST 取 _RuleSpec(...) 元素数；id 去重后仍 34）
_COOKIE_RULES:738           =  8
_RESPONSE_HEADER_RULES:1050 = 22
_REQUEST_RULES:2355         =  4
                             ----
                    8+22+4  = 34  == _RuleSpec 34  ✅
游离（在 spec 不在分组）    = 0 条
幽灵（在分组不在 spec）      = 0 条
category 直方图 = cookie 8 / response-header 22 / request 4 → 与三组条目数逐一相等（交叉验证）
severity 直方图 = low 11 / medium 10 / info 11 / high 2
```

### 1.6 `_Context` 生命周期（脏快照行号）
```
构造   :604  __init__(exchange, https_hint, enabled, as_of, …)
记号   :634  checked(rule_id) → 记「判过」；:638 status() → dict；:651 _locatable(evidence)
产出   :657  emit(...) → Finding（evidence 不可定位时降级为 skip）
       :682  skip(rule_id, reason)
取出   :717  sorted_findings() → list[(sort_key, Finding)]
消费   :2600 records.extend(...) ｜ :2601 ctx.skipped ｜ :2605-2606 ctx._status 聚合 ｜ :2609 交给 AnalysisReport
```

---

## Phase 2 Serena 能力验收

### A 符号定位 —— **已验证可用**
| 用例 | 结论 | 实测 |
|---|---|---|
| 函数定位（按路径） | ✅ | `find_symbol('analyze', relative_path='src/analyzer.py')` → n=1，`src/analyzer.py` line0=2466 |
| 同名区分（7 个 `analyze`） | ✅ | 不带 path：n=**7** = src 1 + tests 6（`test_a5_scheme_hint_and_clues.py:32`、`test_actions.py:148`、`test_analyzer_blackbox.py:157`(Method)、`test_rules_258.py:193`(Method)、`test_v15_h2_connection_specific.py:26`、`test_v15_har_array_skip.py:50`），按路径能精确区分 |
| 方法定位（name_path） | ✅ | `find_symbol('_Context/emit')` → Method，line0=628（当时） |
| 常量定位 | ✅ | `MAX_AGE_LIMIT` → Constant line0=84 |
| 定义 vs 引用 | ✅ | `find_symbol`=定义；`find_referencing_symbols`=引用（见 B） |
| `find_declaration` | ⚠️ 部分可用 | ① 正则不唯一直接报错：`ValueError: Match must be unique; found 4 matches for regex: (analyze)\(`；② 返回对象没有 `.name/.line/.relative_path`，真值在 `.symbol`（`LanguageServerSymbol[name='load_exchange', kind='Function', …]`） |
| 类的方法枚举 | ⚠️ 部分可用 | `find_symbol('_Context', depth=1)` 与 `get_symbols_overview(..., depth=1)` 的 `children` 均为 **0**；只能逐个 `_Context/xxx` 查 |

### B 引用追踪 —— **部分可用（强类型可用 / 弱类型必漏）**
```
analyze（src/analyzer.py）→ 引用 82 条 / 21 个文件
  tests\test_loader_blackbox.py        21
  tests\test_analyzer_blackbox.py      13
  tests\test_analyzer.py                9
  tests\test_rules_258.py               8
  tests\test_loader.py                  6
  … 其余 16 个文件各 1–3 条
  src\analyzer.py 1（:2779）｜ src\report.py 1（:275 ← analyze_input）
```
**弱类型遗漏（本轮核心结论，独立复现）**

| 符号 | LSP 引用数 | 文本调用数（`ctx.xxx(`） | 差 |
|---|---|---|---|
| `_Context.emit` | **1** | analyzer.py **44** / 全仓 **50**（含 `_r26.py` 5、`tests/test_analyzer.py` 1） | 44 vs 1 |
| `_Context.skip` | **2** | analyzer.py **21** / 全仓 **22** | 21 vs 2 |
| `_Context.checked` | **0** | analyzer.py **32** / 全仓 **40** | 32 vs 0 |

根因：规则函数签名是 `def _rule_cookies(ctx)`（无类型标注），Pyright 把 `ctx` 当 Unknown，`ctx.emit(...)` 不绑定到 `_Context.emit`；LSP 唯一算到的 1 条是测试里对实例的**属性访问**（`test_unlocatable_evidence_falls_back_to_skipped`）。**所以「谁在调规则」这类问题必须 rg 兜底，LSP 引用数不能当调用图。**

强类型对照（LSP 可信的场合）：`RULE_SPECS` 14 条 / `Finding` 19 / `AnalysisReport` 11 / `resolve_rules` 7 / `_sort_findings` 3 / `HSTS_MIN_MAX_AGE` 1。

### C 影响分析（只读模拟：改 `analyze` 签名）
| 面 | 实测 |
|---|---|
| src 依赖方 | `src/report.py:275`（`analyze_input`，传 `https_hint=`）、`src/analyzer.py:2779`（自身 CLI 路径） |
| 测试文件（19 个，LSP 计） | `test_loader_blackbox` 21、`test_analyzer_blackbox` 13、`test_analyzer` 9、`test_rules_258` 8、`test_loader` 6、`test_real_gates` 3、`test_rules_252` 3、`test_lenient_body` 2 … |
| 受影响输出 | `render_markdown:954`、`render_html:1528`、`summarize:551`、`decision_blocks:599` → 样例报告/站点数字类守卫（static samples / site numbers） |
| 改签名需重验的边界（关键字用法实测） | `https_hint=` **178** 处（最大面）、`as_of=` 9、`rules=` 5、`now=` 1，跨 **16** 个文件 |
| 可信度 | 依赖面来自 LSP（强类型可信）；**弱类型调用方（`ctx.*` 那一层）LSP 看不到**，需 rg 复核 |

### D 诊断 —— **部分可用（噪声低，但只能报类型严格性问题）**
```
GroupedDiagnostics 真实接口：只有 .add / .get_dict（无 .items() / .dict()）
结构：{相对路径 → {severity → {name_path → [diagnostic,...]}}}
src/analyzer.py → 3 条，全部 Error，全部 reportOptionalSubscript
   '_rule_cache_on_sensitive' line0=2337「Object of type "None" is not subscriptable」×3
src/report.py   → 7 条，全部 Error
   6 × 「"verdict" is not a known attribute of "None"」（decision_blocks:662、render_markdown:1007/1009/1011/1013/1044）
   1 × 「"VERDICT_RANK" is not a known attribute of module "..actions"」(_verdict_text:900)
```
判断：没有语法错/未定义名错，噪声低（3+7 条）；但**全是 Optional/相对导入严格性问题**，不能当业务缺陷。`VERDICT_RANK` 那条是否真缺（相对导入 `from ..actions import` 在非包上下文下 Pyright 常见误报）**未验证**。

### E 编辑 —— **不可用（在本轮 `tmp/` 约束下）**
```
s.edit 暴露：insert_after_symbol / insert_before_symbol / replace_content / replace_in_files / replace_symbol_body
实测（tmp/serena_probe_1bot.py）：
  s.fs.create_text_file            → 'File created: tmp/serena_probe_1bot.py.'   ✅
  s.lsp.get_symbols_overview(tmp)  → ValueError: Cannot extract symbols from file …（Active language servers: ['python']）
  s.edit.replace_symbol_body(...)  → ValueError: Explicitly requested symbols in 'tmp/serena_probe_1bot.py'
                                      while the path is ignored                          ← 根因：/tmp/ 在 .gitignore
  s.fs.read_file(...)              → 返回 FileContent 对象（有 .text/.lines，**不是 str**）
探针已删除；删除后 git status 只剩第三方那几个改动 + ?? .serena/
```
结论：**编辑器对 .gitignore 里的路径整体罢工**（符号概览也一样）。要验 E 必须授权一个非忽略路径（如 `tools/_probe_serena_edit.py`），否则只能停在「不可用」。

---

## 结论等级汇总
| 项 | 等级 |
|---|---|
| A 符号定位 | **已验证可用**（find_declaration/类方法枚举为部分可用） |
| B 引用追踪 | **部分可用**（强类型准；`ctx.*` 弱类型 44→1、21→2、32→0，必须 rg 兜底） |
| C 影响分析 | **部分可用**（依赖面可信，弱类型调用层缺失） |
| D 诊断 | **部分可用**（10 条 / 2 文件，全是 Optional 严格性；1 条待核） |
| E 编辑 | **不可用**（tmp/ 被忽略 → 符号级操作被拒；fs 层可用） |

## 未知事项
1. `VERDICT_RANK` 那条是不是真缺（未读 actions.py 导出面）。
2. 脏快照下 127 符号里新增的 `url_param_tier` 等是否正确（第三方在写，非我职责）。
3. Serena 的 `find_symbol(depth=1)` 为何不展开 children（可能需 `name_path` 前缀）——未深挖。

## 建议
1. 引用数一律双轨：LSP 出「强类型引用」，rg 出「文本调用」，两数并列；只报前者会漏掉 44/21/32 这类真实调用。
2. 编辑类验收改到非忽略路径（`tools/` 或根目录临时名），否则永远验不到。
3. 基线/行号必须带 `sha256(src/analyzer.py)`；现在主树正被第三方改写，2722 与 2806 行的差异全部来自那笔未提交改动。
