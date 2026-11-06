# SERENA_VALIDATION.md — Serena 能力验收（只读）

锚：`4f3522c` ｜ 正文来源：1 BOT（vibec-1）19:08:30 ｜ 独立复核：2-bot（19:12，第三路口径）｜ 攻击：4-bot（H4）

> ⚠️ 本文件 LSP 数字取自 **19:05–19:10**，而 `src/analyzer.py` 于 **19:10:53** 又被第三方改过 → 标「**部分验证**」，需在静默树上复测。

## V1 交叉核对：三路口径并列（这是本文件最该先看的一张表）

| 符号 | LSP `find_referencing_symbols` | 代码 token（tokenize，仅 NAME/属性） | `rg` 行数 | 判读 |
|---|---:|---:|---:|---|
| `analyze` | 82 | 283 | 326 | LSP 严重欠计（模块别名 `az.` 也不绑） |
| `resolve_rules` | 7 | 8 | 9 | 对齐（差 1 = 定义行） |
| `_Context` | 2 | 3 | 9 | 对齐（rg 含注释/字符串） |
| `_Context.emit` | **1** | 46 | 47 | 报废级欠计（`ctx` 无类型标注） |
| `_Context.skip` | **2** | 24 | 26 | 报废级欠计 |
| `_Context.checked` | **0** | 32 | 37 | 完全判不出 |
| `Finding` | 19 | 20 | 59 | 对齐 |
| `AnalysisReport` | 11 | 12 | 39 | 对齐 |

**判据（可直接抄进工作流）**：报引用完整性时，同一符号必须同时给 **LSP 数**与**文本数**；
`文本数 > LSP 数` 的差额要写出原因（无标注 / 动态属性 / 同名不同域），否则该结论只能标「部分验证」。

**已实验证实的根因**（2-bot 在 `.repro_2bot/` 建了两个同构极小文件，用完删除）：
```
repro_typed.py   : def run_typed(ctx: Ctx, rules):   ctx.emit(r,"x")   → find_referencing_symbols = 1
repro_untyped.py : def run_untyped(ctx, rules):      ctx.emit(r,"x")   → = 0
```
反向证据更硬：`tests/test_analyzer.py:303-305` 是**唯一**被 LSP 绑上的 `ctx.emit`，因为那里 `ctx = az._Context(...)` 由构造函数直接赋值、类型可推断；
而 `src/analyzer.py` 里 45 处 `ctx.emit(` **一条都没被绑上**（LSP 分布里 analyzer.py 出现 0 次）。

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
