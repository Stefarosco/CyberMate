# TEST_REPORT.md — 测试与回归盘点

锚：`4f3522c` + 在飞改动（3bot 实跑时刻 19:09）｜ 来源：3bot 19:09:01（本轮**唯一**授权跑测试的 BOT）

## V1 判读

1. `Ran 2110 tests → FAILED (failures=4)` **不是回归红**。4 红同源于同一处在飞改动（`url_param_tier('token')` 判成 plain →
   `request.sensitive-param-in-url` 不再产生 3 条 finding → `data/real` 由 190/84 变 187/81）。
2. **在干净锚 `4f3522c` 上「全绿」本轮无人证明过**（派工限跑一次）。任何引用「2110 条」的地方必须带 `+dirty`。
3. 3bot 自己追加的第 9 条盲区最重要：`docs/` 一个字没改（`git status --porcelain docs/` 为空），
   而代码注释引用的「裁决 §B-F8」在 `docs/*.md` 里 **0 命中** → 规格、代码、测试期望三者互不一致，只有测试在报警。
4. 三条可立即执行的改进：补一条走**公开 `analyze()`** 的 evidence 负例（现在只有私有 `_Context` 一条）；
   给三个 `_rule_*` 分发入口各加一条按名引用的契约测试（当前 **0 命中**）；`skipUnless(WIRE.is_dir())` 改成缺语料即**硬失败**。

---

Ran 2110 tests → **FAILED (failures=4)**

**【阻断】我跑的这条命令测到的不是 4f3522c，而是 `4f3522c+dirty`** —— 开跑时 `git status --porcelain` 只有 `?? .serena/`，跑完变成 2 个 `M` + 2 个未跟踪（见 ①-3）。4 条失败**同源于一处未提交的在飞改动**（`src/analyzer.py` 的 P2-8 URL 参数分档 + `src/actions.py` 一句 impact 文案），不是回归红，也不是我引入的。在这处改动落地或回退之前，任何人报「4f3522c 全绿」都不成立。

## 七字段摘要（规格 §6）

| 字段 | 内容 |
|---|---|
| 结论 | 4f3522c+dirty 上 2110 条用例 **4 红**，4 红同源：在飞的 `url_param_tier()` 把裸 `token` 判为 plain 后不再触发 `request.sensitive-param-in-url`，`data/real` 由 190 条降为 187 条 |
| 证据位置 | `src/analyzer.py:533` `url_param_tier()`、`:2438-2442` `_rule_sensitive_param()` 的 `if tier == "plain": continue`；`tests/test_v16_mustfix_two_dimensions.py:62/87`；`tests/test_v16_redact_scope_claim.py:106/125` |
| 验证方法 | `python -m unittest discover -s tests -q` 跑一次（本轮唯一授权）；`git diff --stat`；实调 `url_param_tier('token')`；对照 `docs/2.3-规格.md` §3.1 |
| 验证结果 | 末行原文 `Ran 2110 tests in 472.472s` / `FAILED (failures=4)`，RC=1；`url_param_tier('token') = 'plain'`；规格 §3.1 会话名判据原文含 `token` |
| 可信程度 | 跑与 diff 是我现取的（已验证）；「4 红同源」为**部分验证**——代码与三个数字双重吻合，但我没回退那处改动去反证 |
| 未知事项 | 没在干净 4f3522c 上跑（派工限一次）；skip 明细未逐条统计；`check_all.py`/`soak.py`/`probe_*.py` 未执行 |
| 建议 | ①先定这处在飞改动去留；②保留则同步改规格 §3.1/§3 与两处测试期望（190→187）；③回退则在干净锚重跑一次全量 |

## ① 实跑（原文，未修饰）

```
$ cd D:/CyberMate-Project/CyberMate && python -m unittest discover -s tests -q
…
Ran 2110 tests in 472.472s

FAILED (failures=4)
```

**1) 四条失败（名字 + 错误原文）**

```
FAIL: test_counts_per_corpus (test_v16_mustfix_two_dimensions.TestMustFixRequiresTwoDimensions.test_counts_per_corpus) (corpus='data/real')
AssertionError: {'total': 187, 'should-fix': 81, 'optional': 103, 'ignore': 3, 'must-fix': 0}
             != {'total': 190, 'must-fix': 0, 'should-fix': 84, 'optional': 103, 'ignore': 3}

FAIL: test_should_fix_absorbed_the_downgrades (test_v16_mustfix_two_dimensions…)
AssertionError: 11 != 14 : P0-2 后仍留在 should-fix 的增量应为 14（22 − 8），实际 11

FAIL: test_plain_output_keeps_values_verbatim (test_v16_redact_scope_claim.TestRedactScopeClaim)
AssertionError: 'token=SECRETVALUE-9f3ac1b2' not found in '…'

FAIL: test_redact_masks_value_but_keeps_name (test_v16_redact_scope_claim.TestRedactScopeClaim)
AssertionError: 'token=REDACTED' not found in '…'    ← 该报告正文里 category：request = 0
```

**2) 4 红同源（推导 + 取证）**

| 步骤 | 实测 |
|---|---|
| 在飞改动新增 | `_URL_CREDENTIAL_PARAMS`（api_key/apikey/…/auth_token/session_id…）、`_URL_SHORT_LIVED_PARAMS`（csrf_token/xsrf/code） |
| 关键缺项 | 实调 `url_param_tier('token')` → **`'plain'`**；`'token' in C` = False；`url_param_tier('session')` 也 `'plain'` |
| 规则闸口 | `_rule_sensitive_param()` 里 `if tier == "plain": continue` |
| 后果 | `data/real` 里 3 条证据为 `token=…` 的 finding 不再产生 → **190 − 3 = 187**，should-fix 84 − 3 = **81**，与失败①的三个数逐一吻合 |
| 失败③④ | 报告 `category：request = 0`，所以 `token=…` / `token=REDACTED` 全程不出现 —— 不是"遮错值"，是**那条 finding 根本没生成** |
| 失败② | `absorbed 11 != 14`：`14` 是旧口径的降档增量，同样少这 3 条 → 11 |

**3) 树状态（我必须报告的事实）**

```
开跑前：?? .serena/
跑完后： M src/actions.py
        M src/analyzer.py
        ?? .repro_2bot/
        ?? .serena/
        ?? tools/probe_160_p_items.py
git diff --stat：src/actions.py | 2 +-    src/analyzer.py | 132 +++++----   （109 insert / 25 delete）
```
报告抬头写的是 `提交 4f3522c+dirty`，与这段一致。**我没有改任何文件**：未 commit、未写 `src/`/`tests/`/`tools/`，测试临时文件落在 `C:\Users\a\AppData\Local\Temp\`，日志写在 profile scratch。

## ② 分层盘点（76 个文件）

| 层 | 文件数 | 代表文件 | 这层在验什么 |
|---|---:|---|---|
| 黑盒契约 `*_blackbox.py` | 4 | `test_analyzer_blackbox.py`、`test_report_blackbox.py` | 只走公开入口（`analyze` / CLI），断言「给定报文 → 出哪条 finding / 渲染成什么」 |
| 真实样本 | 1（另 21 个文件引 `data/real`、10 个引 `data/wire*`） | `test_real_gates.py` | 2.5.5 G1/G2/G3「锁定当前达标状态，防回退」——回归锁，不是正确性证明 |
| 回归专项 `test_rules_2*`/`test_v15_*`/`test_v16_*` | 40 = 3+19+18 | `test_rules_258.py`、`test_v15_har_array_skip.py`、`test_v16_action_table_order.py` | 每份都是「某具体缺陷被抓到后钉住的现场」 |
| 单元/其它 | 31 | `test_analyzer.py`、`test_http_parser.py`、`test_loader.py` | 单模块行为与边界（含直接调私有函数那批，见 ⑤-6） |
| 合计 | **76** | 4+1+40+31 = 76 ✓ | 规模：`def test_` **2109** 个、`TestCase` 类 **207** 个、24 个文件用 `subTest` |

## ③ 覆盖映射（`rg -l`，单位＝文件）

| 符号 | 模式 | 文件数 | 代表文件 |
|---|---|---:|---|
| `analyze` | `analyzer\.analyze\(` \| `az\.analyze\(` \| `from src\.analyzer import analyze` \| `analyze_text\(` | 17 | `test_analyzer.py`、`test_analyzer_blackbox.py`、`test_h2_har_parity.py` |
| `resolve_rules` | 字面量 | 1 | `test_analyzer.py`（6 处：None→全开、[]→全关、`!` 反选、未知规则抛错、显式清单） |
| `_Context` | 字面量 | 1 | `test_analyzer.py`（唯一一处直接构造，用于 ⑤-1 负例） |
| `_rule_cookies` | 字面量 | **0** | 无 |
| `_rule_response_headers` | 字面量 | **0** | 无 |
| `_rule_request_side` | 字面量 | **0** | 无 |
| `Finding` | `\bFinding\b` | 3 | `test_analyzer_blackbox.py`、`test_analyzer.py`、`test_v16_no_orphan_override.py` |
| `AnalysisReport` | 字面量 | 4 | `test_analyzer_blackbox.py`、`test_analyzer.py`、`test_loader_blackbox.py` |

补充：34 条规则**每条**至少被 1 个测试文件按 `rule_id` 字面量提及（`RULE_SPECS` 取键逐个比对，零提及 = 0）；最薄三条：`header.h2-connection-specific`(1)、`header.csp-report-only-only`(2)、`cookie.session-cookie-on-auth`(3)。**"被提及"≠"被断言会命中"，这个数只能当下界。**

## ④ 真实样本链路

| 项 | 实测 |
|---|---|
| `data/real` | **25** 份 = raw **12** + curl **9** + har **4**（`find -maxdepth 1 -type f`，排除 README/.gitattributes） |
| 吃真实样本的测试 | 直接引 `data/real` 21 个文件；引 `data/wire`/`wire-tls` 10 个文件，**均套 `@unittest.skipUnless(WIRE.is_dir(), …)`** |
| `tools/check_all.py` | 结项前总自检（一条命令跑完全部可自动化验收）——**我没执行**，避免抢资源 |
| `tools/regress_real.py` | 真实样本回归（阶段 2.5），跑 25 份出计数 |
| `tools/probe_*.py`（12 个） | 每个对应一个 1.6 验收件（coop 真值表、证据可搜、must-fix 可达、skip_reasons、title 门槛…）——**只读判断角色，未执行** |
| `tools/soak.py`/`verdict_consistency.py`/`check_totals.py`/`check_sections.py` | 长跑稳定性 / 档位一致性 / 守恒独立核算，**都不在 unittest 内** |

## ⑤ 盲区（全绿也证明不了什么）

1. **evidence 铁律负例存在，但只在私有入口**：`tests/test_analyzer.py:302 test_unlocatable_evidence_falls_back_to_skipped` 构造「不在报文里的内容」并断言降级 skipped（判词 `证据无法在输入文本中定位`），但它直接 `az._Context(...)` + `ctx.emit(...)`；**没有一条走公开 `analyze()` 的同类负例**。
2. **coverage 四态每态都被断言，但无单点齐全**：`"hit"` 9 / `"clean"` 12 / `"skipped"` 12 / `"not-applicable"` 9 个文件；集中断言只在 `not-applicable` 一侧（`test_analyzer.py:341/348/355/471`）。**四态互斥性**（一条规则不可能同时两态）没有单点断言。
3. **多事务覆盖是真的，但真实语料只有 1 份多事务**：`test_analyzer.py:216` 断言 `[0,1]`、`:1315-1335` 断言 `{0,1}` 且 JSON 带 `transaction`；`data/` 里只有 `har_multi_2entries.har` 是 2 事务，其余全单事务 →「同一 cookie 出现在两份响应里」这类语义没被真实样本验证。
4. **HAR 数组降级有专测**：`test_v15_har_array_skip.py` 断言「HAR 只给 `response.cookies` 数组时 cookie 规则必须记 `skipped`、不许记 `not-applicable`」；`queryString` 侧另一条规则——`test_loader_blackbox.py:498`/`test_loader.py:248` 断言「`queryString` 与 `url` 冲突时以 url 原文为准」。两条都钉住。
5. **chunked 截断/折行/重复头都有正反例**：截断正例 `test_lenient_body.py:109`、`test_loader_blackbox.py:1114`；反例 `test_real_gates.py:64/75`（G1 样本**不许**出现 `body-truncated`/`chunked-unparsable`）；obs-fold 专测 `test_http_parser.py:417`（续行不并入上一个头、单独记 invalid）；重复 `Set-Cookie` 多值用例 `test_analyzer_blackbox.py:1218/1239`、`test_http_parser.py:490/503`。
6. **有测试直接调私有函数**：4 个文件用私有名（`test_analyzer.py`、`test_v15_h2_connection_specific.py`、`test_v16_cookie_name_vocab_agree.py`、`test_v15_tier_semantics.py`）→ 给不了端到端保证。三个分发入口 `_rule_cookies`/`_rule_response_headers`/`_rule_request_side` **按名引用 0 命中**。
7. **本层全是自我参照断言**：`test_real_gates.py`/`test_static_samples_fresh.py`/`test_site_numbers_fresh.py` 锁的是**当前输出**，无外部参照（第二实现、人工标注集、已知漏洞清单）→ 绿只证明「与上一次一致」。
8. **skip 能让绿变假**：`data/wire*` 那 10 个文件用 `skipUnless(WIRE.is_dir())`，语料缺失时静默跳过、末行仍可能写 OK。
9. **本轮新增盲区（这 4 红暴露的）**：`request.sensitive-param-in-url` 的判据从「会话名子串匹配（§3.1：sess/sid/token/auth/jwt/login/csrf）」换成「URL 凭据参数名白名单」，**而 `docs/` 一个字没改**（`git status --porcelain docs/` 为空）；代码注释引用的「裁决 §B-F8」在 `docs/*.md` 里 **0 命中**（我搜过）。→ 规格、代码、测试期望三者现在互不一致，只有测试在报警。

## 结论口径（派工要求原样）

> 本轮跑的是**回归**，不是正确性证明。测试通过只说明「没有触发已知断言」，不说明规则判据正确、不说明运行期无缺陷。

## 建议

1. **先定 P2-8 去留**：保留 → 同批同步 `docs/2.3-规格.md` §3.1 与 §3 规则表、并把两处测试期望 190 改 187；回退 → 在干净锚上重跑一次全量（派工限我一次）。
2. 补一条**走公开 `analyze()`** 的 evidence 负例（现在只有私有 `_Context` 一条）。
3. 给三个 `_rule_*` 分发入口各加一条按名引用的契约测试（0 命中是当前事实）。
4. `skipUnless(WIRE.is_dir())` 改成缺语料即**硬失败**，避免"语料不在 → 静默绿"。
