# PROJECT_BASELINE.md — 项目状态基线（2026-11-06 七 BOT 轮）

锚：`D:/CyberMate-Project/CyberMate` HEAD=`4f3522c`（master，2026-11-05 23:17:32 +0800）
取数时刻：**2026-11-06 18:47–18:59**（此后主树被第三方写入，见 §5）
复核：V2（system-bot-v2）、1 BOT（vibec-1）各自独立现取；三份数字在下表逐项对照。

> **本文件的一切数字只在「18:47–18:59 + 工作区仅 `?? .serena/`」这个条件下成立。**
> 引用前先 `git status --porcelain` 与 `sha256sum src/analyzer.py`。这是 V2 反复强调、也是本轮唯一一条被三方各自踩到的坑。

---

## 1. 六项基线（三方对照）

| # | 项 | V1 实测 | 复核 | 判定 |
|---|---|---|---|---|
| ① | 分支 / HEAD | `master` / `4f3522c` | V2、1 BOT 同值 | ✅ 一致 |
| ② | 工作区 | 仅 `?? .serena/` | V2、1 BOT 同值（18:57–18:59） | ✅ 一致（18:59 之前） |
| ③ | 工作树 | `git worktree list` **37 行**，`.worktrees/` **468 MB** | 1 BOT + V2 更正：**37 = 主树 1 + 附属 36，附属全部 detached** | ⚠️ **V1 口径错，已改**（原文写「37 个全部 detached」） |
| ④ | `.gitignore` | 无 `.serena` 规则 | V2 加查 `.git/info/exclude` 也无 | ✅ 一致 |
| ⑤ | `src/analyzer.py` | 2722 行 / 126,813 字节 / **124 符号**（69 函数 + 49 常量 + 6 类） | V2 走 Python `ast`：**124**（69 + 6 + 49），与 Serena LSP 独立同值 | ✅ 一致，且**双方法交叉验证** |
| ⑥ | 规则 | `_RuleSpec` **34** 条；`8 + 22 + 4 = 34` | V2、1 BOT、2-bot 均复算一致 | ✅ 一致 |

**③ 的更正**：`git worktree list` 第一行是主树本身（`4f3522c [master]`，非 detached）。
写成「37 个全部 detached」会让「可回收工作树」多算一棵。正确表述：**37 = 1 + 36（附属全部 detached）**。

**⑤ 的价值**：这是本轮唯一一个用两条互不相干的路径（LSP 符号树 / Python AST）得出同一结论的数字，
比其它七项都硬。凡引用符号数，以此为准并注明「双方法一致」。

**⑥ 的措辞**：`8+22+4` 必须带前缀，否则会被读成 header 8。实际是 **cookie 8 / header 22 / request 4**。

---

## 2. 规则注册表的双向一致性（比「34 条」更强的证据）

```
_RuleSpec 条目        = 34（id 去重后仍 34）
_COOKIE_RULES         =  8    （src/analyzer.py:710，干净锚）
_RESPONSE_HEADER_RULES= 22    （:1022）
_REQUEST_RULES        =  4    （:2269）
                        ----
                8+22+4 = 34   == _RuleSpec 34
游离（注册但不在任何分组）= []
幽灵（分组里有但注册表没有）= []
组间重叠                = []
```

- **游离 0**：不存在「注册了却永远没人判定」的规则（否则覆盖率表里会白占一格 `not-applicable`）。
- **幽灵 0**：不存在会让 `RULE_SPECS[rule_id]` 抛 `KeyError` 的 id。
- 交叉验证：`category` 直方图 = cookie 8 / response-header 22 / request 4，与三组条目数逐一相等。

**但这不等于「每条都被判过」**（4-bot 的 H2 已推翻措辞）：

| rule_id | 在五批语料上的 coverage 状态 |
|---|---|
| `header.h2-connection-specific` | **只有 not-applicable**（从没 clean 过） |
| `header.hsts-short-max-age` | clean / not-applicable / skipped |
| `header.cors-null-origin` | clean / not-applicable |
| `request.get-with-body` | clean |
| `request.duplicate-param` | clean |

4-bot 用 `HTTP/2 200 OK` + `connection: keep-alive` 实测命中 2 条 → `h2-connection-specific` **可达，不是死规则**，
只是三批对外语料里没有 HTTP/2 响应。正确表述是「**34 条分区完整；其中 5 条在对外语料上零触发**」。

### 2.1 分布（1 BOT 用 AST 现算）

| 维度 | 分布 |
|---|---|
| severity | `low 11 / medium 10 / info 11 / high 2` |
| category | `cookie 8 / response-header 22 / request 4` |

---

## 3. 代码规模

| 项 | 值 | 取证 |
|---|---|---|
| `.py` 文件（排除 `.worktrees`） | **131** | `find . -name '*.py' -not -path './.worktrees/*' -not -path '*/__pycache__/*' \| wc -l` |
| `src/` | 9 个模块 | `ls src/*.py` |
| `tests/` | 76 个文件，`def test_` 2109 个，`TestCase` 207 个 | 3bot 统计 |
| `tools/` | 34 个 `.py`（含 12 个 `probe_*.py`） | `ls tools/*.py` |
| `docs/` | 136 个条目 | `ls docs \| wc -l` |
| `data/real` | 25 份（raw 12 + curl 9 + har 4） | 3bot 实测 |

模块符号数（Serena `get_symbols_overview`，干净锚）：

| 模块 | 符号数 | 构成 |
|---|---|---|
| `src/analyzer.py` | 124 | 6 类 / 49 常量 / 69 函数 |
| `src/report.py` | 90 | 4 / 27 / 59 |
| `src/loader.py` | 75 | 7 / 22 / 46 |
| `src/http_parser.py` | 61 | 9 / 21 / 31 |
| `src/ingest.py` | 40 | 1 / 15 / 24 |
| `src/actions.py` | 46 | 1 / 24 / 21 |
| `src/diff.py` | 7 | 0 / 1 / 6 |

---

## 4. `.serena/` 与 `.gitignore`

现状（V2 复核）：

```
project.yml        12 K   机器无关（无绝对路径/凭据）→ 可入版本
cache/             11 M   已被 .serena/.gitignore 忽略（/cache）
logs/              16 K   ✗ 未忽略 —— git check-ignore 无输出
project.local.yml   1 K   已被 .serena/.gitignore 忽略
memories/            0
```

**最小追加方案（未执行，待批）**：根 `.gitignore` 追加一行

```
/.serena/logs/
```

理由：嵌套 `.serena/.gitignore` 已覆盖 `cache/` 与 `project.local.yml`，唯一漏网是 `logs/`。
若要保留 `project.yml` 入版本，**必须先 `git add .serena/.gitignore`**——嵌套规则只有在目录被跟踪后才生效，
顺序错了容易把 11 M cache 一起提交。入库前验一句：`git status --short .serena/` 只应出现 `project.yml` 与 `.gitignore`。

---

## 5. 本轮事件：主树在分析期间被写入（19:01–19:26）—— **已结案：作者是用户本人**

> **结案（19:26 补记）**：`git log` 作者为 `Stefarosco`。所谓"第三方"是用户本人在并行做 v1.6 收尾，
> 三笔提交已落地：`2776b1a fix(1.6): P0-1/P1-4/P1-5/P1-6/P2-7/P2-8/P2-9 七项` → `20308c7 chore(1.6): 渲染基线 55→56` → `9e26480 docs(样例): 按 20308c7 重出四份对外产物`。
> **19:26 起工作树对源码是干净的**（`git status` 只剩 7 份新 docs + `.serena/`）。
> 因此下文的"归属 unknown"已作废；**保留原始时间线，因为它解释了为什么六个 BOT 拿到三个不同的行数**。

这不是误报。四个 BOT 独立发现并各自阻断。

```
18:47–18:59  V1/1 BOT/V2 三方基线：?? .serena/ 唯一
19:01:21     ?? tools/probe_160_p_items.py 出现（215 行 / 9,999 字节，无 GATE_LABEL）
19:02:56     M src/actions.py
19:03:25     M src/analyzer.py（vibec-1 快照 2806 行 / 131,976 字节 / sha256 17c055bd…）
19:10:53     M src/analyzer.py 再次变化
19:10:54     M src/loader.py
19:11:10     2-bot 现场：M actions / M analyzer / M loader + ?? .serena / ?? probe_160_p_items / ?? test_v16_p0p2_closure.py
```

改动性质（读 diff + 提案文件头）：**v1.6 的 P2 收尾**——`_URL_CREDENTIAL_PARAMS` / `_URL_SHORT_LIVED_PARAMS` /
`url_param_tier()`（P2-8 URL 参数分档）、`impact` 文案从完成态断言改成带前提、`loader` 保留 `raw_header_lines`
（P2-9② 折行导致 evidence 搜不到）。

**归属：已确认——用户本人并行做 v1.6 收尾**（见上方结案）。六个 BOT 的日志里全是只读命令（`sed` / `rg` / `ast` / `git status`），无人执行写操作；
`src/` 的 mtime 落在我们的回合窗口内，因此**存在第七个执行者**（另一个 Hermes 会话或用户在编辑器里手工改）。
此项标 **unknown**，不做推断。

**"我对本轮的处置（V1 裁决）"（采纳 V2 的 C 案，拒绝 A/B）**

| 选项 | 未采用的原因 |
|---|---|
| A 提交这两处改动、换新锚 | 改动在 19:10:53 仍在写（analyzer 与 loader 相隔 1 秒落盘），提交会把半成品固化 |
| B `git stash` 挪走、回到干净锚 | 会打断正在写的人，且 stash 是隐藏状态，比"脏"更难被发现 |
| **C 宣布锚漂移、一切数字带时刻** | 已采纳。本轮所有结论固定在 `4f3522c` 的 18:47–18:59 快照上，工作树另有在飞改动，两者不混用 |

---

## 6. 测试状态（3bot 实跑一次，原文）

```
$ cd D:/CyberMate-Project/CyberMate && python -m unittest discover -s tests -q
Ran 2110 tests in 472.472s
FAILED (failures=4)
```

**这不是回归红。** 4 条失败同源于上述在飞改动：`url_param_tier('token')` 返回 `'plain'`，
`_rule_sensitive_param()` 遇 plain 直接 `continue`，于是 `data/real` 里 3 条证据为 `token=…` 的 finding 不再产生，
计数从 `total 190 / should-fix 84` 变成 `187 / 81`，两处测试期望与两处渲染断言随之报警。

判读：**在干净锚 `4f3522c` 上「全绿」这句话本轮无人证明过**（3bot 只被授权跑一次）。
任何引用「2110 条」的地方都必须带 `+dirty` 标记。

---

## 7. 未知事项

1. ~~第三方改动的作者~~ → **已结案：用户本人，已提交为 `2776b1a` / `20308c7` / `9e26480`**（见 §5）。
   **仍未解决的是口径**：本轮所有数字对应 `4f3522c`，而当前 HEAD 已是 `9e26480`，两套行号/符号数不可混用；
   下一轮必须以 `9e26480` 重测基线，不能用本文的数字。
2. 干净锚 `4f3522c` 上的全量用例数 → **未验证**（历史文档写 1970，本轮实测环境是 2110，差异来自新增用例，未逐条核对）。
3. `.serena/project.yml` 是否含本机绝对路径 → 1 BOT 未读内容；V2 用 grep 查 `D:/`、`C:/`、`\Users`、`token`、`secret`、`password` 全未命中 → **大概率干净，未逐字复核**。
4. `1.6.0` 是否已发布：`src/version.py:8 __version__="1.5.0"`、`RULESET_VERSION="2026.12"`，仓库内无任何文件声明 1.6.0 已发布 → **判不出**，需一句裁决。

---

## 8. 建议

1. 把 §6 的「工作区」写成**带时刻**的形态（`锚 + 取数时刻`），并在规格里加一句：引用基线数字前必须先 `git status` 对齐。
2. 先把在飞的 P2 收尾定去留（提交 / 回退），再谈「全绿」。
3. `.gitignore` 补 `/.serena/logs/`（一行），`project.yml` 是否入库由用户决定。
4. 36 棵附属工作树占 468 MB，全部 detached 且多数对应已合并的旧分支 → 建议单独一次 `git worktree prune` + 逐棵确认（**本轮不做**，属写操作）。

---

## 9. 冻结锚（V2 终审后补测，2026-11-06 19:47–19:55）

本节数字**不由 V1 或任何执行 BOT 提供**，是 V2 在提交后的干净树上现跑一次得到的，
用途是替换 §1 的 `4f3522c` 快照——**引用基线一律以本节为准，§1 只作历史对照**。

```
冻结锚        HEAD = a43f629
指纹          sha256(src/analyzer.py) 前 16 位 = 9d3c2a2155a55683
工作区        脏 = 0（`.serena/` 未跟踪，已声明为唯一例外）
测得时刻      19:47:27 起跑 → 19:55:00 结束
```

| 项 | 值 | 命令 |
|---|---|---|
| 全量用例 | **Ran 2148 tests in 443.835s / OK** | `python -m unittest discover -s tests -q` |
| 门禁 | **全部通过（9 项）** | `python tools/check_all.py --skip-slow` |
| 规则注册表 | 34 = 8 + 22 + 4，双向无孤鬼（§2 已证，本节未变） | 同 §2 |
| 对外产物 | 内容与当前代码**逐字节同步**，仅出处行差 2 行 | 见下 |

### 9.1 对外产物：内容同步，出处行过期（不是缺陷）

```
现跑 样例报告.md 与 docs/样例报告.md（LF 归一后）比对：
  实质差异 = 2 行，且只有一处字段：
    现算：- 工具版本：1.5.0（规则集 2026.12，提交 a43f629）
    产物：- 工具版本：1.5.0（规则集 2026.12，提交 20308c7）
```

结论：本轮两笔修复（`ba8be86` 混档排序、`5a270e3` 折行降级）**没有改变任何产物内容**——
因为语料 107 份里 obs-fold = 0 处，且没有触发混档同条数的排序分支。
出处行落后属正常（产物在 `9e26480` 生成后又有四笔提交），重出一次即可清掉。

### 9.2 本节仍未关闭的四项（不假装已解决）

> **2026-11-06 20:5x 更新：以下四项 1–4 已全部关闭，见 §10。**
> 保留原文是为了留下「当时确实没做」的记录。

1. **版本号未 bump**：`src/version.py:8 __version__="1.5.0"`、`RULESET_VERSION="2026.12"`。
   本轮改了规则语义（折行降级、混档排序），按 `version.py` 自身的注释要求，两处必须一起动。
   **属发布笔的活，没做。**
2. **代码层文档漂移 8 处仍在**：`grep -cE "23 条|十一条|11 条）"` → `analyzer.py` 6 处、`actions.py` 2 处。
   实际规则数 34 / 响应头 22，注释仍写 23 / 十一条。
3. **文档层漂移 23 个文件**：`docs/2.3–3.0` 各期快照 + `README.md:108` 把 2.3 时期口径介绍成现状。
4. **`.serena/` 卫生**：`.gitignore` 里 serena 规则 0 条；`.serena/.gitignore` 只忽略 `/cache` 与
   `/project.local.yml`，而 `logs/`、`memories/`、`project.yml` 三件均未跟踪且未忽略。
   现状是"中间态"：谁一次 `git add .serena` 会把约 11 M 缓存与本机日志一起提交。

## 10. 1.6.0 冻结锚（工具实验后补测，2026-11-06 20:20–20:35）

本节替代 §9 作为**当前**锚。§9 记的是 1.5.0 那一刻的证据，不动它。

### 10.1 锚本体

```
被测提交        HEAD = 7ed7dbb（代码同 6ee9dfc，测试收集已修正）
版本            1.6.0（规则集 2026.13）
sha16           src/analyzer.py = 5ad0847e2fb50517
                src/version.py  = c9a319b06afe237e
工作区          脏 0

串行（权威口径） python -m unittest discover -s tests
                Ran 2156 tests in 441.780s / OK
并行（对照）     python tools/run_tests.py --parallel 6
                2156 passed / 0 error / 134.60s
加速            441.780 / 134.60 = 3.28 倍
收集器一致      unittest 2156 ｜ pytest 2156 ｜ 差集双向 0（tools/run_tests.py --agree）
门禁            全部通过（9 项）
```

采样时刻：20:20–20:35，隔离 worktree `.worktrees/sbv2-xdist`，同一棵树同一提交背靠背。

### 10.2 本节关闭的 §9.2 四项

| 原项 | 处置 | 提交 |
|---|---|---|
| 1. 版本号未 bump | 已 bump `1.6.0` / 规则集 `2026.13`，指纹文件同步 | `87107f9` |
| 2. 代码层注释漂移 8 处 | 全清，且改成「不写死条数、以 `RULE_IDS` 为准」+ 守卫 4 条 | `cd823ef` |
| 3. 文档层漂移 23 个文件 | **未做**，只待裁决入口写法（见 10.3） | — |
| 4. `.serena/` 卫生 | 整目录忽略（`check-ignore` 验证命中 `.gitignore:19`） | `f386013` |

### 10.3 仍未关闭

1. ~~文档层 23 个文件的入口~~ —— **已按 A 案完成**（用户 2026-11-06 批准）：
   - `README.md` 新增「版本口径」段：**版本号 = 1.6.0**，并写明
     `docs/2.2–3.1` 是**阶段编号**、不是版本号（工具从 1.0 起步，按 1.0 → 1.6 记版本）；
   - 「文档索引」表前加一行注：表内数字是各期当时口径，现状以本节为准，
     并就地举例（`2.3-规格.md` 的「23 条规则」是 2.3 期口径，现行 34 条）；
   - `README.md` 的「八项验收」改为「九项门禁」（门禁实际 9 项，原文写八）；
   - **没有逐处改那 23 个文件里的数字**——它们是历史记录，改了就变成伪史。
2. **`--version` 不存在** —— 已补（`src/report.py`），输出
   `CyberMate 1.6.0（规则集 2026.13；阶段文档编号 2.2–3.1 不是版本号）`；
   用例 `tests/test_v16_cli_version.py` 4 条，反向锚：整段删掉 → 3 条变红、复原逐字节一致。
   顺带记一个坑：**argparse 默认允许前缀缩写**，所以"把 `--version` 改名"这种变异
   是无效变异（`--version` 仍被前缀匹配兜住，0 条变红），必须整段删才测得出来。
2. **`--format json` 不带 `--redact` 的射程**未声明（1.6 已知局限，不修）。

### 10.4 并行实验的副产物（为什么它值得做）

这次实验本来只想回答「xdist 能不能用」，结果先抓到一个**收集规则不一致**：

```
pytest 收 2155 条 / unittest 收 2152 条，差 3 条全在 test_collection_integrity.py
  test_files()  tests_inside_main_guard(tree)  tests_in_dead_code(tree)
```

三条都是模块级 helper。pytest 的默认 `python_functions="test*"` 把它们当用例收，
后两个因缺 `tree` 参数直接 ERROR；unittest 侧则**安静地不收**。

反过来的方向才是真风险：**模块级含断言的 `def test_xxx()` 会被 unittest 永远跳过**，
没有任何红。所以这条不能只当"并行的小毛病"记下来，必须机械化——
已落地守卫 `tests/test_module_level_helpers_named_test.py`（4 条，反向锚 1 条变红）。

一句总结：**并行不是把串行跑快的开关，它是一次对「什么算一个测试」的交叉审计。**

## 11. 1.6.0 收口锚（2026-11-06 21:03–21:10，干净环境）

本节是**当前**锚；§10 作为历史保留（它对应 `7ed7dbb` 那一刻）。

### 11.1 锚本体

```
被测提交        HEAD = 0726d13
版本            1.6.0（规则集 2026.13）
sha16           src/analyzer.py = d0669178ade2a7db
工作区          脏 0（跑批**前**与跑批**后**各取一次，均为 0 —— 证明跑批期间没改被加载的文件）

串行（权威）    Ran 2167 tests in 456.939s / OK
门禁            全部通过（9 项），8 秒
```

用例数演进：`2156（7ed7dbb）→ 2160（+4 CLI 版本）→ 2167（+7 事务级证据）`。

### 11.2 本次相对 §10 的四笔改动

| 提交 | 内容 | 影响面 |
|---|---|---|
| `195daa4` | 证据定位从「整份文件」收紧到「**本事务**」（4-bot 6-1 收口） | 判据更严，但三批语料条数一条没动（`190 / 418 / 141`）——改前先量过 1021 条 100% 可定位 |
| `4a7efb3` | 门禁「发布件一致性」新增第 4 条判据：**出处不得落后 src/data** | 门禁项数仍 9，该项能力变强；加完当场红在四份产物上（牙口证明） |
| `c20ffb8` | 四份对外产物按 `4a7efb3` 重出 | 出处统一、无 `+dirty`、PDF 920970 字节 / 18 页 |
| `0726d13` | 三条零触发规则写进 `使用手册` §七点一（含三种 0 的区别） | 纯文档；`README` 补指向 |

### 11.3 三条规则结构性触发不了（现算，`data/real` 25 份）

```
请求侧 Cookie 头 0 份  ｜  HTTP/2 响应 0 份  ｜  Origin 请求头 0 份
⇒ request.cookie-over-http / header.h2-connection-specific / header.cors-reflect-origin
   既无 hit 也无 clean —— 不是"检查过没问题"，是"这份语料里这几条没判"
```

处置：写进活文档并区分 `clean` / `not-applicable` / `skipped`，**不补语料**（属 1.7）。

### 11.4 仍未关闭

1. **37 个 worktree / 468M，8 个带未提交改动**（1bot-title、2bot-062/160/991/aef/bbt/rerun、4bot-a6）。
   删除即毁别人的在飞工作，**归 V1 裁决**。不解决则取数持续被污染
   （含 `.worktrees` 时全仓 `.md` 从 151 变 5073，35 倍）。
2. ~~并行耗时未在 2167 上重测~~ —— **已补测**（2026-11-06 21:11–21:13，`1456d55`，脏 0）：

   ```
   unittest 收集 2167 ｜ pytest 收集 2167 ｜ 差集双向 0
   并行 -n 6：2167 passed / 0 error / 127.80s（墙钟 128.38s）
   并行后树脏 0（xdist 六个进程共用工作目录，没留写盘残留）
   串行（同一锚）：Ran 2167 / 456.939s / OK
   加速 456.939 / 127.80 = 3.58 倍
   ```

   三组历史数字各自带锚，**不许混用**：
   `3.28 倍` @ `7ed7dbb`（2156 条）、`2160 == 2160` @ `8eb8680`（只验了同数）、
   `3.58 倍` @ `1456d55`（2167 条，当前锚）。
3. **`--format json` 不带 `--redact` 的射程**：1.6 已知局限，不修；射程已在使用手册写明。
