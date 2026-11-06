# RED_TEAM.md — 红队对抗审查（H1–H6）

锚：`4f3522c` + 两处未提交改动（4-bot 取证时刻 19:03:51）｜ 来源：4-bot 19:05:11

## V1 判读

| 假设 | 裁定 | 对下一步的含义 |
|---|---|---|
| H1 `analyze` 唯一生产入口 | **成立（限 src/）**，但措辞要改 | 写成「Finding 的唯一构造点在 `emit`」；入口不止一个（`tools/regress_real.py:117`） |
| H2 34 条全覆盖 | **算术成立，措辞被推翻** | 改成「分区完整；5 条在对外语料零触发，`h2` 已用受控样本证明可达」 |
| H3 文档漂移只有两处 | **部分成立** | 现存 8 处（2-bot 逐处给了行号）；真风险是 `docs/` 缺「历史版本」标记，不是数字本身 |
| H4 方法级引用不可信 | **成立，且不止 emit** | 改签名必须 `rg` 兜底；漏改会**推迟到冷分支**才爆（34 条里有 5 条零触发） |
| H5 只读 / 确定性 / 无动态派发 | **部分推翻** | `analyze` 层确定（`DEFAULT_AS_OF`），`report` 层默认不确定（`datetime.now`），要 `--no-timestamp` |
| H6 evidence 铁律 | **部分推翻（两处）** | 文件级 ≠ 事务级；`Set-Cookie` 折行会**猜报** |

**本轮唯一「必须修」的是 6-2（`Set-Cookie` obs-fold 折行）**：parser 有意不并折行（正确），但下游没接住，
于是客户明明写了 `HttpOnly; Secure`，报告却报 `missing-httponly` / `missing-secure` / `missing-samesite` / `session-cookie-on-auth` 四条。
这是「猜报」，与本项目「宁可漏报不许猜报」的铁律直接冲突，且客户一眼能反驳。

---

【阻断】主树在我分析期间被改动（`src/analyzer.py` +86/−20 未提交，关键行号从 `_locatable:623` 漂到 `:651`）——**所有基于行号的引用在汇总前必须重新对齐到同一个 sha**，否则两个人的"同一行"说的不是同一段代码。

# 4 BOT 红队回执（H1–H6 + 边界 + 最脆弱三条）

## 0. 取证环境（先说清楚，否则下面的数没有归属）

```
现取 2026-11-06 19:03:51 ｜ HEAD = 4f3522c
工作树脏 2（跟踪）：M src/actions.py ｜ M src/analyzer.py
          未跟踪：?? .serena/ ｜ ?? tools/probe_160_p_items.py
diff 规模：analyzer.py +86/−20、actions.py +1/−1（**未提交**）
我读/跑时的指纹：src/analyzer.py sha256 前 16 = f025209e7268334e
                 src/actions.py  sha256 前 16 = e0ddd98612eb91a8
入口：一律 `python -m src.report`（脚本入口在 `from src.actions import` 上会 ModuleNotFound）
未跑 unittest（按边界），未改任何文件；临时夹具建在 `tmp/`，用完已删。
```

**关键含义**：本回执的结论是"**4f3522c + 上述两处未提交改动**"这一状态下的结论，不是 `4f3522c` 的历史结论。谁要复核，先 `git stash` 或先把 sha 对上。

---

## H1「`analyze` 是唯一生产入口」→ **成立（限 src/）**

| 字段 | 内容 |
|---|---|
| 结论 | `src/` 内 `Finding` 只在 `_Context.emit` 里构造，规则函数无法绕过闸门直接产出；`analyze` 是 src 内唯一装配入口 |
| 证据位置 | `src/analyzer.py:666`（`finding = Finding(`，在 `emit` 内）；`src/analyzer.py:2563` 起 `text = raw.decode(...)`，`analyze` 逐事务建 `_Context` |
| 验证方法 | `grep -rn "Finding(" --include=*.py src tools tests` |
| 验证结果 | `src` 命中 **1** 处（:666）；`tests` 命中 9 处（测试自建，非生产）；`tools` 0 处 |
| 可信程度 | 已验证（文本+符号层双重） |
| 未知事项 | `dataclasses.replace` 若作用在 Finding 上会绕过 `emit`；我查了 src 里 8 处 `replace(`，作用对象全是 `Action`/`datetime`，**没有**对 Finding 的 replace |
| 建议 | 这条可以写进架构文档，但要写成"`Finding` 的唯一构造点在 `emit`"，而不是"`analyze` 是唯一入口"——`tools/regress_real.py:117` 也调 `analyze`，入口不止一个 |

---

## H2「34 条、8+22+4 全覆盖」→ **算术成立，"全覆盖"要被推翻成"分区完整"**

```
RULE_SPECS=34 ｜ _COOKIE_RULES=8 ｜ _RESPONSE_HEADER_RULES=22 ｜ _REQUEST_RULES=4
三组并集=34、重叠=0、未注册 id=0（不会 KeyError）、注册未分组=0
```

但**注册完整 ≠ 每条被判过**。五批语料（real / wire / wire-tls / v16-mustfix / v16-deletion）合计**命中 0** 的有 5 条：

| rule_id | coverage 里出现过的状态 |
|---|---|
| `header.hsts-short-max-age` | clean / not-applicable / **skipped** |
| `header.cors-null-origin` | clean / not-applicable |
| `request.get-with-body` | clean |
| `request.duplicate-param` | clean |
| **`header.h2-connection-specific`** | **只有 not-applicable** |

**最后一条是唯一"从没 clean 过"的**——它连"判过但没问题"都没有。我构造 `HTTP/2 200 OK` + `connection: keep-alive` + `keep-alive: timeout=5` 实测**命中 2 条**（每个头一条），所以它**不是结构性不可达**，是语料里没有 HTTP/2 响应。可信程度：已验证。

建议：文档里把"34 条全覆盖"改成"34 条分区完整；其中 5 条在三批对外语料上零触发，`h2-connection-specific` 用 `HTTP/2` 受控样本证明可达"。

---

## H3「文档漂移只有两处」→ **部分成立：那两处是历史快照，真正的风险是"没有历史标记"**

- `docs/2.3-实现说明.md:91/143/164/173`、`docs/2.3-审查报告.md:14` 写 **23 条**（8+**11**+4）——那是 2.3 时期快照，文件名自带 2.3，**内容对它自己的版本是准确的**。
- 全仓含 "23 条/十一条" 的 md/html 共 **23 个文件**（2.3～3.0 各期 + `docs/裁决索引.md`、`docs/项目复盘.md`、`ROADMAP.md`、`README.md`）——所以"只有两处"在**文件数**上不成立，在**当前口径**上成立。
- 真正该改的是**入口层**：`README.md:108` 把 `docs/2.3-*` 介绍成「分析层：23 条规则、19 条歧义裁决」。读者从 README 进来会把它当现状。建议改成「（2.3 时期快照：当时 23 条；现行 34 条）」。

可信程度：已验证（文件清单 + 行号）。建议：给 `docs/` 里所有 ≤2.6 的文档加一行"历史版本，现行口径见 `docs/1.6-口径总闸.md`"，比逐处改数字省事且不会再漂。

---

## H4「Serena 方法级引用不可信」→ **成立，漏报不止 `emit` 一处**

```
文本调用点：ctx.emit( 44 ｜ ctx.skip( 21 ｜ .skip( 合计 23 ｜ ctx.checked( 32
           cookie.has( 7 ｜ _judge_cookie 8（含 1 处定义）
```

**为什么 LSP 会漏**：这些方法的接收者 `ctx` / `cookie` 都是**无类型标注的参数**，Pyright 绑不上类型 → 引用集合只包含能静态确定的调用点，落在"同一函数内传参"的调用被整片漏掉。这不是 Serena 的 bug，是 LSP 的固有限制。

**「漏报会不会导致漏改」——具体推演（这是本条的答案）**：

把 `_Context.emit(..., where=...)` 的 `where` 改成必填位置参数。若只看 LSP 引用去改，假设漏掉 8 处：
1. **import 期不会报错**（Python 不在 import 时校验调用签名）；
2. 只有在执行到那条规则、且那条规则的分支命中时，才 `TypeError`；
3. 而 34 条里有 **5 条在五批语料上零命中**（见 H2），**其中 `h2-connection-specific` 只有 HTTP/2 输入才进**；
4. ⇒ 那 8 处漏改在 CI 全绿、跑批全绿的情况下活着，**等真实客户喂进一个 HTTP/2 抓包才崩**。

也就是说：**漏报不会让"改签名"当场失败，而是把失败推迟到最不可能被测试覆盖的分支上**——这正是"测试通过 ≠ 业务逻辑正确"的一个实例。

同类漏报候选（都要用 `rg` 兜底）：`Cookie.has`（7 处，全部形如 `cookie.has("x")`）、`_judge_cookie`（8 处）、`ctx.status()`（文本 0 处，方法存在但**无调用者**——这类"有定义没调用"LSP 反而看得见）。

可信程度：计数已验证；"漏改会推迟到冷分支暴露"是**基于上面数据的推演**（标：部分验证，未做真实改签名实验，因为那是改源码）。

---

## H5「只读、确定性、无动态派发」→ **部分推翻：三处动态/不确定**

| 位置（当前工作树） | 形态 | 影响 |
|---|---|---|
| `src/report.py:470-489` `_version_module()` → `:484 spec.loader.exec_module(module)` | **等价 exec 一个本地 py 文件**（按路径加载 `src/version.py`） | 不是 `eval/exec` 字面量，但确实是运行期执行代码；路径由 `__file__` 派生，可控性低 |
| `src/report.py:462` `moment = timestamp or datetime.now(timezone.utc)` | **报告层取墙钟** | 同一输入两次生成的报告**字节不同**（除 `--no-timestamp`）。`analyze` 层时钟是固定的（`DEFAULT_AS_OF`），**report 层没有固定**——两条时钟各自为政 |
| `src/gitinfo.py:23` / `:303` `CYBERMATE_GIT`、`CYBERMATE_NO_GIT` | 环境变量分支 | 出处行的 commit/dirty 随环境变（`CYBERMATE_NO_GIT=1` 直接关掉来源） |

`eval(` / `exec(` / `__import__` / `globals()` 在 `src/` 里 **0 处**（`tools/` 里 `probe_160_title_gate.py:28` 用了 `__import__("pathlib")`，属工具，不影响产品）。

结论：把"确定性"写成"**analyze 层确定 + report 层默认不确定（需 `--no-timestamp`）**"；V1 说的"作者刻意固定了时钟"只对 analyze 层成立。

---

## H6「evidence 必须是输入子串这条铁律守得住」→ **部分推翻（两处），且第二处会向客户报错话**

### 6-1 铁律只保证「文件里出现过」，不保证「这条 finding 的事务里出现过」（已验证）

```
src/analyzer.py:651  def _locatable(self, evidence):  return evidence in self.text or evidence in self.text_alt
src/analyzer.py:2563 text = raw.decode(encoding, errors="surrogateescape")     ← 整份文件
src/analyzer.py:2572  ctx = _Context(..., text=text, ...)                      ← 每个事务都用同一份全文
```

**实测**（`tmp/` 内一次性脚本，已删）：两份事务的文件里，把只存在于**事务 0** 的 `X-Only-Txn1: secret` 作为**事务 1** 的 evidence emit：

```
只存在于事务 0：True ｜ 存在于事务 1：False
emit 被接受：True ｜ 记到 transaction = 1
```

⇒ 任何"从 exchange 级缓存/别处取一段文本当证据"的规则，都能让 finding 带着**别的事务的证据**通过闸门，而报告里事务号是错的。

### 6-2 `Set-Cookie` 折行（obs-fold）→ 会向客户报三条不存在的缺陷（已验证，**这是本次最该修的一条**）

parser 有意**不并折行**（`tests/test_http_parser.py:418` 的 docstring：「obs-fold 续行不并入上一个头的值（避免篡改证据）」）——这个取舍本身是对的。**问题在下游没有接住它**：

```
输入：Set-Cookie: sid=abc;
       HttpOnly; Secure; SameSite=Lax          ← 续行（属性都在这一行）
实测：ex.cookies = 0 ｜ warnings = [] ｜ notes = None ｜ 无 skip 记录
产出：cookie.missing-httponly / missing-secure / missing-samesite / session-cookie-on-auth
      四条 finding，evidence 全是 'Set-Cookie: sid=abc;'（字面可搜 → 过闸门）
```

**这是"猜报"不是"漏报"**，与项目自己的规则「宁可漏报不许猜报」直接冲突；而客户明明写了 `HttpOnly`。老代理/老服务器把长 `Set-Cookie` 折行是现实存在的形态。

三条修法（按代价升序）：
1. 最省：检测到续行且该头是 `Set-Cookie` → `skip(rule, "Set-Cookie 存在续行，属性可能被拆开，本工具不判")`；
2. 中：把续行内容并入**判定**但**不并入 evidence**（证据仍取可搜的首行），判定用合并值——要在文档写明"判定用合并值、证据用原文首行"；
3. 重：真正按 RFC 7230 §3.2.4 把 obs-fold 折成 SP 再解析，同时在 notes 里记"已折叠还原"。

### 6-3 降级分支不会静默跳过，但白名单下会（推测）

`emit` 不定位就 `skip(...)` 再 `return`，`skip` 会把 `(rule, reason)` 记进 `skipped`——正常路径没有静默丢。**但** `skip` 开头 `if rule_id not in self.enabled and rule_id not in META_RULE_IDS: return`：用 `--rules` 白名单时，被排除规则的"证据不可定位"既不报也不记。**标：推测**（未构造 `--rules` 白名单用例验证是否有人依赖该记录）。

---

## ⑦ 边界输入清单（6 条，均为实测；夹具建在 `tmp/` 并已删）

| # | 构造 | 预期 | 实际分支 | 现有测试 |
|---|---|---|---|---|
| 1 | 同一头两次：`X-Frame-Options: DENY` + `X-Frame-Options: SAMEORIGIN` | 至少提示"值冲突" | `header.missing-frame-options` = **clean**，0 finding（只判"头在不在"，不比值） | `tests/test_analyzer.py`/`test_http_parser.py` 有"重复头"用例，断的是**解析**，不断冲突值 → **缺口** |
| 2 | `Set-Cookie` 折行（见 6-2） | 降级 skip 或合并判定 | 0 cookie、无警告、报 4 条 → **误报** | `test_http_parser.py:418` 只断 parser 不并值，**无下游断言** → 缺口 |
| 3 | 只有请求、无响应 | 明确说"没有响应可判" | `findings=[]`、全部 not-applicable、rc=0；md 结论句写「1 份报文没有发现信号」（文中另有"无响应"字样，但**结论句本身不提示**） | 未见针对"request-only 抓包"的用语断言 → **缺口（措辞层）** |
| 4 | 畸形 Cookie：`Set-Cookie: =novalue` / `Set-Cookie: noequals` | `cookie.parse-error` meta 或 skipped | cookie 族全部 **not-applicable**，**无 parse-error、无 skip、无 notes** → 静默丢弃 | `tests/test_analyzer_blackbox.py` 有 "novalue" 字样，但那一格断的不是这个形态 → **需复核** |
| 5 | `HTTP/2 200 OK` + `connection` + `keep-alive` | h2 规则命中 | `header.h2-connection-specific` 命中 **2 条**（每头一条）→ H2 里"永远 not-applicable"的候选被排除 | 未见 HTTP/2 响应样本进三批语料 → 建议加 `data/v16-*` 受控样本 |
| 6 | 多事务中 `response=None`（= 第 3 条的变体） | 不崩、不误报 | rc=0，响应类规则 not-applicable，请求类规则照判 | 3 BOT 的测试盘点里可查（我没跑 unittest，按边界） |

---

## ⑧ 最脆弱的三条结论 + 翻盘条件

1. **「`analyze` 是唯一生产入口」**
   翻盘：`src/` 之外任何路径构造 `Finding`/改写 findings（例如 report 层为了排版 `replace(finding, ...)`、或工具层直接 append）。**我这轮只证了 `Finding(` 字面量**，没证 `dataclasses.replace` 以外的变形（如 `copy` + 改属性）。翻盘条件：找到一处 `replace(`/`copy` 作用在 Finding 上。

2. **「evidence 铁律守得住」**
   已被我推翻一半（文件级 ≠ 事务级；折行会误报）。**最后一块**是：44 处 `ctx.emit(` 里是否存在**真实规则**（不是人造调用）从非本事务文本取证据。翻盘条件：逐条看 44 处的 evidence 表达式，找出 `exchange.`/`ctx.exchange`/缓存字段参与拼接的那几处。**这条如果不翻盘，"铁律"可以保住，但必须改写成"文件级子串"。**

3. **「34 条全覆盖 / h2 那条可达」**
   我用一条合成样本证明它可达（命中 2 条）。翻盘条件：若它的门是"版本串必须精确等于某个写法"，换个写法的 HTTP/2（如 `HTTP/2.0`、小写 `h2`）就不命中——那"可达"只是我样本恰好用了它接受的那一种写法。**这条我标"部分验证"**。

---

## 一句话给 V1

本轮真正该动的只有 **6-2（Set-Cookie 折行会报三条不存在的缺陷）**：它是"猜报"，且客户一眼能反驳。其余多数是口径与文档问题（H2/H3/H5），以及"证据铁律的作用域"需要重新表述（H6-1）。H4 的答案不是"Serena 不可信"，而是"**改签名必须用 `rg` 兜底，且要知道漏改会推迟到冷分支**"。
