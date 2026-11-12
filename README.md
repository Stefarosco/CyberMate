# CyberMate

把 HTTP 抓包变成**可复核的安全信号清单**。纯标准库，不联网，不下漏洞结论。

## 它做什么

1. **解析** —— 把报文拆成请求行 / 请求头 / 正文 / 响应头，原始拼写、顺序、重复一律保留；畸形输入报错而不是猜
2. **分析** —— <!-- AUTO:rules -->**34 条规则**：Cookie 属性（8）/ 响应头安全项（22）/ 请求侧信号（4）<!-- /AUTO:rules --> 逐条过一遍
3. **出报告** —— 每条信号带严重度、原因、**证据原文**，证据必须能在输入里逐字找到

## 它不做什么

- 不联网、不扫描、不发请求 —— 你给它什么，它分析什么
- 不宣称"存在漏洞"，只报"这里有信号 + 证据在这一行"
- 不解压 gzip / 不解析 CSP 完整语法 / 不内置公共后缀表（纯标准库约束，见各阶段说明）
- 不替代 Burp / OWASP ZAP，它是下面那层"看得懂、说得清"的解析与规则底座；
  但**可以把它们的 JSON 结果读进来对账**（`--third-party`），只做同主机、同规则的互证

## 支持的输入

| 格式 | 来源 |
|---|---|
| `har` | 浏览器 DevTools / 抓包器导出 |
| `curl` | `curl -v` 输出 |
| `burp` | Burp Suite XML 导出 |
| `raw` | 裸报文（请求/响应直接拼接） |
| `legacy` | 本项目 2.2 起的 `========== REQUEST ==========` 标记格式 |

自动识别，也可 `--format` 强制。

## 用法

```bash
# 单份分析（人读）
python -m src.analyzer data/sample_http.txt

# JSON 输出（含 findings / skipped / counters / coverage / message_warnings）
python -m src.analyzer data/sample_http.txt --json

# 看格式识别结果与适配过程（排查"为什么这个文件认不出来"）
python -m src.loader data/real/py_httpbin_post.raw --info

# 真实样本批量回归
python tools/regress_real.py --json

# 出可交付报告（Markdown / HTML / JSON 由 -o 扩展名决定）
python -m src.report data/real/ -o report.md
python -m src.report data/real/ --format html -o report.html

# 把第三方工具的结论并进来（只读它的结果，不替它扫）
python -m src.ingest humble humble.json --input 抓包/ -o agree.json
python -m src.ingest zap    zap.json    --input 抓包/ -o zap_agree.json
python -m src.report 抓包/ --third-party agree.json -o report.md

# 改完代码先跑这个（门禁，一条命令；项数按档位不同，见下方"门禁"一节）
python tools/check_all.py
```

## 数据模型

```
Finding   rule_id / severity / category / title / evidence / where / header /
          rationale / refs / transaction
Report    findings / skipped / counters / coverage / message_warnings
```

- **evidence 铁律**：必须是输入文本（或规范化文本）的子串，拿不到可复核证据就不报
- **coverage 五态**：`hit` 跑了且命中 / `clean` 跑了且干净 / `not-applicable` 规则的定义域不含这份输入 / `not-triggered` 规则启用但本次输入没触发它的判据（**没机会判 ≠ 没问题**）/ `skipped` 有判断条件但证据不足或前提不可知
- **message_warnings**：正文截断、chunked 不可解、头冲突等取证完整性问题，逐条传播到报告层

**服务说明页（已发布）**：https://stefarosco.github.io/cybermate-site/

## 当前状态

**版本号 = `1.7.4`（规则集 `2026.16`）。** 它出现在报告出处行、JSON 的 `meta.version`，
也可以直接问出来（不需要输入文件）：

```bash
python -m src.report --version
# CyberMate 1.7.4（规则集 2026.16；阶段文档编号 2.2–3.1 不是版本号）
```

> **为什么不是 3.x**：`docs/` 里的 `2.2 / 2.3 / 2.5 / 3.0 / 3.1` 是**开发阶段编号**
> （每期的规格、裁决与结项记录），不是版本号。工具从 `1.0` 起步，版本按 1.0 → 1.6 这条线记，
> 所以当前 = **1.7.4**。两套编号并存是历史原因；**对外只说 1.7.4**，
> 阶段编号只在讨论"哪一期的文档"时才用。

- 用例 **以 `Ran N tests` 末行为准，不写死**（1.7.0 交付时实测 `Ran 2323 / OK`；1.6.0 当时是 `Ran 2156 / OK`，两者属不同提交，不可互相校验）；渲染基线 `--check` = 0
- 规则 **34 条**（Cookie 8 / 响应头 22 / 请求侧 4）；真实语料 **190 条信号 / `failed=0`**
- 三批语料：`data/real` 25 份（真实站点）+ `data/wire` 50 份 + `data/wire-tls` 16 份（受控真实往返）
- 门禁（`python tools/check_all.py`）**分四档，项数按档位不同，一律以命令输出为准**：
  无 flag **<!-- AUTO:gate -->12<!-- /AUTO:gate --> 项** ｜ `--skip-tests` **11 项** ｜ `--skip-slow` **10 项** ｜ 两者同用 **10 项**。产物必须在**干净树**上生成
- 门禁跑法：**迭代加 `--parallel-tests 6`**（全量用例走并行，实测 878s → **211s**，项数不变）；
  **定锚/交付/发版不加**——串行是唯一权威口径
- 双轨跑法：迭代用 `python tools/run_tests.py --parallel 6`（134.60s），
  定锚/交付用 `--serial`（441.780s）——**串行是唯一权威口径**，两个入口必须同数才可引用并行结果
- 第三方接入：humble 与 ZAP 均按**同一主机 + 同一规则**对账（`docs/3.1-ZAP-结项.md`）

**新增的工具与材料（1.7.4）**：

- `tools/unit_audit.py` —— 口径巡检：列出「字符长度 vs 字节量」混用的地方。**不进主门禁**，出清单不出结论。
- `docs/客户交付/授权书模板.md` —— 对外做体检前必须签的授权书（范围、禁止项、数据处理、责任边界）。
- `docs/客户交付/客户版说明.md` —— 给客户的一页纸：检查了什么、**没检查什么**、三种 0 的区别、怎么提供抓包。
- `data/演练-20261112/` —— 3 个真实站点（hetzner / ikea / wordpress.org）的演练语料 + `reports/演练-20261112/` 里的报告与演练记录。

已知边界见 `docs/3.0-结项.md` §五（不联网不扫描、不解压正文、不支持 HTTP/2、无公共后缀表）。
**哪些规则在你的抓包里可能一直是 0**（以及 `clean` / `not-applicable` / `skipped` 三种 0 的区别）
见 `docs/使用手册.md` §七点一——`data/real` 25 份里有 3 条规则结构性触发不了：请求侧 `Cookie` 0 份、
`HTTP/2` 0 份、`Origin` 0 份。
现状数字的权威来源是 `docs/PROJECT_BASELINE.md`（§10 = 1.6.0 冻结锚；§12 = 滚动值，带复核时刻）。
**1.7.0 的变更清单、六类用户可见变化与兼容性说明见 `docs/1.7-发布说明.md`；1.7.3（单位错治理）见 `docs/1.7.3-发布说明.md`。**
- **1.7.1**：截断头块不再按「服务器没发」判（`reports/BATCH17-待办批E-N10-报告-20261108.md`），规则集随之 2026.15
- **1.7.2**：文档数字改由生成器维护（N4，`tools/gen_doc_numbers.py`）、3.0 系 26 份文档加「历史口径」标注（N5）；
  站点把「91 份真实抓包」更正为「25 份真实站点抓包；连同 ZAP 与构造样本，全部语料共 128 份」。**不改分析行为，规则集仍是 2026.15。**
- **1.7.3**：修 4 处「字符长度当字节量」的单位错——截断注记 175 → 88、分块误报 15 → 0、
  9 份正文由 truncated/opaque 转正常、错误文案「剩余 18 字节」不再报成 6 字节。
  **规则集随之 2026.16**（9 份输入原先记 skipped 的正文规则进入实判）。详见 `docs/PROJECT_BASELINE.md` §14。
- **1.7.4**（结档版）：新增口径巡检工具 `tools/unit_audit.py`、客户交付材料 `docs/客户交付/`（授权书模板 + 客户版说明）、3 站点演练语料 `data/演练-20261112/`，并修 `capture_direct.py --proxy` 的解析。**分析行为与规则集（2026.16）零变化。**

## 复检（改完后对比）

```bash
python -m src.report 客户.har --format json -o 改前.json
python -m src.report 客户.har --format json -o 改后.json
python -m src.diff 改前.json 改后.json -o 复检差异.md   # 已修 / 仍差 / 新增
python -m src.diff 改前.json 改后.json --allow-rename    # 文件名变了但是同一批页面
```

## 文档索引

> 下表按**阶段编号**排列（`2.2` → `3.1`），里面的数字是**各期的当时口径**，不代表现状。
> 版本号是 `1.7.4`；现状数字以 `docs/PROJECT_BASELINE.md` 为准。
> 例：`2.3-规格.md` 写的「23 条规则」是 **2.3 期的口径**，现行是 **34 条**。
> **`3.0-*` 系 27 份文档已统一加「历史口径」标注**：每份写明自己的锚定提交（最后一次修改它的那一笔），
> 表示「里面的数字是那一期的快照，不随代码更新」；`git tag v3.0` 是历史线，**不再维护**。

| 文档 | 内容 |
|---|---|
| `docs/给非技术读者看的说明.md` | **不懂技术也能读**：它替谁解决什么问题、输出长什么样、明确不做什么 |
| `docs/服务说明-落地页.html` | 一页服务介绍（给客户看，可直接放静态托管）|
| `docs/商业方向-初稿.md` | 卖什么/不卖什么、三种形态、定价原则、话术、交付流程 |
| `docs/最终交付验收.md` | **每条承诺 + 对应命令 + 期望值**，照着跑一遍就知道做到了什么 |
| `docs/真实站点试跑.md` | 12 个真实站点、145 条信号、4 处证据抽查、方法局限 |
| `docs/操作单-第一次真实运行.md` | 抓包 → 出报告 → 看三个数 → 这份报告能说明什么（10 分钟）|
| `docs/交付包-模板.md` | 报价单 / 邮件正文 / 发前检查清单 / 复检流程（复制即用）|
| `docs/ROADMAP.md` | 阶段规划与"算成功"的验收标准 |
| `docs/2.2-规格.md` / `2.2-实现说明.md` | 解析层：正文定界、多事务、查询串、编码 |
| `docs/2.3-规格.md` / `2.3-裁决.md` / `2.3-结项.md` | 分析层：23 条规则、19 条歧义裁决 |
| `docs/2.5-规格.md` / `2.5.1`–`2.5.10` 裁决 / `2.5-结项.md` | 真实输入接入与十轮整改 |
| `docs/2.5-真实样本.md` | 25 份真实样本来源、三点对照、误报漏报人工复核（计数只数语料文件，不含 `.gitattributes` 等非语料文件） |
| `docs/2.3-审查报告.md` / `2.5-审查报告.md` | 独立黑盒审查（2 BOT） |
| `docs/2.4-规格.md` / `2.4-结项.md` | 报告层：分组 / 聚合 / 折叠 / 退场清单 |
| `docs/2.6-结项.md` / `2.7-结项.md` | CSP 族 + 安全头四规则（含九份裁决修正） |
| `docs/3.0-A-结项.md` | humble 对账（三节同分母 / 按节取 / 整串匹配） |
| `docs/3.0-B-结项.md` | 报告收口（可选加固分组 / 第三方同构 / 字段去重） |
| `docs/3.1-语料扩充.md` | 受控真实往返语料与覆盖状态（`[x]`/`[!]`/`[ ]`） |
| `docs/3.1-ZAP-规格.md` / `3.1-ZAP-真实字段校准.md` / `3.1-ZAP-结项.md` | 接入 ZAP：字段校准与主机口径 |
| `docs/3.0-结项.md` | **八条验收逐条实测 + 这个数测不到什么** |
| `docs/裁决索引.md` | 全部规格与裁决的索引（带 commit 锚，编号大者覆盖小者） |

## 项目里的三个执行体

| 角色 | 职责 |
|---|---|
| System BOT（主管） | 写规格、裁歧义、定验收、终审 |
| 1 BOT | 实现代码与单测 |
| 2 BOT | 只读规格写黑盒测试与审查报告（不看实现） |
| 3BOT | 采真实样本、跑回归、人工复核误报漏报 |
| 4 BOT | 红队：只挑主管的错（阈值武断 / 误报面 / 照做更糟 / 没想到的边界）|

双轨的意义：1 BOT 自测全绿之后，2 BOT 仍在前三轮各抓出 2–3 个真缺陷（带引号 CSP 关键字认不出、多事务只判第一个、`sidebar` 误报、`% ` 进度行污染正文）。自审看不见的东西，黑盒看得见。
