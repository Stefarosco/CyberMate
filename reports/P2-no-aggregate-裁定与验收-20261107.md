# P2 裁定与修复：`--no-aggregate` 对 JSON 无出口

**日期**：2026-11-07 ｜ **裁定**：③ 键恒在、置空、`meta.aggregate=false`（用户批准）
**状态**：实现完成 + 三方验收进行中 ｜ **未提交**（等全量回归 + 用户批准）

---

## 1. 缺陷（第五批登记，未并入）

```
python -m src.report data/real --format json --no-timestamp --https-hint no
  不带 flag：aggregates=True ｜ 56 条 ｜ 431408 字节
  带   flag：aggregates=True ｜ 56 条 ｜ 431408 字节      ← 逐字节相同（死参数）
md / html：有出口（284676→279402、373708→354042）
```
根因：`build_json_text` 的 payload 无条件写 `"aggregates": aggregate_rows(results)`，
`meta["aggregate"]` 只在 md（`:1333/1377/1396`）与 html（`:1745`）被读。
与 4BOT-1 同族（参数被解析但没有出口）。

## 2. 三条候选与取舍

| 方案 | 做法 | 为何取/舍 |
|---|---|---|
| ① JSON 也遵守：删掉 `aggregates` 键 | 语义最干净 | **舍**：破坏 docstring「findings 与 aggregates 都必须有」的契约，老消费者 `d["aggregates"]` KeyError |
| ② 只改 help：明写「只影响 md/html」 | 零风险 | **舍**：留下死参数，正是本次要修的缺陷类型 |
| **③ 键恒在、置空 + `meta.aggregate=false`** | **取** | 契约不破（键永远在），flag 有出口，消费者能区分「按你要的关掉了」与「没算出聚合」 |

## 3. 改动（`src/report.py`，四处 + 一条用例）

```
2309  build_json_text(results, meta, *, redact=False, aggregate=True)
2445  "aggregates": aggregate_rows(results) if aggregate else [],
2410  meta 子集键列表加入 "aggregate"（恒在，true/false 布尔）
2565  --no-aggregate 的 help 补「三格式一致：md/html 去掉聚合节，JSON 置 [] 且 meta.aggregate 写 false」
2673  调用点传 aggregate=aggregate
tests/test_v17_cli_parity.py  新增 TestNoAggregateHasExit（独立类，含反向锚断言）
```

## 4. 验收

### 4.1 实现者实测（工作区 `src/report.py` sha16 = 691cb904a3d58bf8，未提交）

```
json      不带 431437 字节 rc=0 ｜ 带 404595 字节 rc=0 ｜ 不同   （修前：逐字节相同）
markdown  不带 284682 ｜ 带 279408 ｜ 不同（行为未变，与修前一致）
html      不带 373714 ｜ 带 354048 ｜ 不同（行为未变，与修前一致）
json 带 flag：aggregates 56→0 ｜ meta.aggregate True→False ｜ findings 190→190（明细未被吞）
```

**反向锚**：把 `if aggregate else []` 去掉 → 新用例报
`AssertionError: [{'rule_id': 'cookie.missing-httponly', ...}, ...] != []`；恢复后 30 tests OK。

### 4.2 3-BOT 独立验收（只读，`python -B`，产物落 `%TEMP%`）

```
锚：开工 21:51:13 / 收工 21:52:39 ｜ HEAD 2a37847→c4d9709（期间前进两笔，report.py 工作区字节未变）
    src/tests 新 pyc = 0
```

**① findings / severity：带 vs 不带完全一致 ✓**
```
real 190 (0/23/91/76) ｜ wire 418 (0/97/113/208) ｜ wire-tls 141 (0/36/39/66)
```

**② 五态：完全一致 ✓**
```
real 157/296/36/135/226=850 ｜ wire 418/264/104/178/736=1700 ｜ wire-tls 141/83/32/54/234=544
```

**③ md/html 行数方向不一致 —— 3-BOT 推翻了我的预期（详见 §5）**

**④ json：与声明的形状完全一致 ✓**
```
不带：aggregates 键在、list、56/28/21 条 ｜ meta.aggregate = True
带  ：aggregates 键仍在、list、长度 0     ｜ meta.aggregate = False
findings 190/418/141 不变（明细一条没被吞）
```

**⑤ 结论句与节头没有漂 ✓**
```
md 结论句逐字相同（三批全 True，完整行比）
html 结论句逐字相同（三批全 True）
带 flag 的产物里「聚合」出现 0 次 ⇒ 无悬挂引用
带 flag 后仍有「逐条见 --json」（real 2 处、wire 1 处），经查在「本表只列前 10 条」句内，
  与聚合无关，属正确保留
```

### 4.3 实现者复算 3-BOT 的数字（不采信单方）

```
real      md 3105 → 3224 ｜ +119
wire      md 6560 → 6524 ｜ −36      （3-BOT 报 −35，差 1 行：整行剔除口径不同）
wire-tls  md 2321 → 2293 ｜ −28

real 明细块（`- where：` 计数）：177 → 190
real 聚合压条行（`共 N 条，逐条见 --json`）：48 → 0
```
⇒ 3-BOT 的 +119 与 177→190 复现成立。

## 5. 记录一次错误预期（我自己写错、被实测推翻）

我派工令里写：

> ③ md/html 行数 … **带 flag 时 md/html 应当变少**（聚合节消失）

**在 `real` 上是反的（+119）。** 原因不是 bug：

```
real 是唯一有「聚合压条」的批：13 条信号被折进聚合表（177/190）
关掉聚合后那 13 条展开成逐条明细（190/190），净 +119 行
wire / wire-tls 本来没有压条（418=418、141=141），关聚合只减不增（−36 / −28）
```

准确表述（替换原句）：

> **关闭聚合后 md 明细覆盖率从 177/190 升到 190/190；行数变化取决于该批有无压条**
> （real +119、wire −36、wire-tls −28）。

**教训**：行数不是行为判据。我拿"行数变少"当预期，等于用产物体积当语义代理——
这与本项目多次踩过的「段 vs 条」「字符 vs 字节」同族。

## 6. 新登记（本批不做）

| 项 | 级别 | 说明 |
|---|---|---|
| md 明细块 177 vs JSON findings 190 | P3 | 3-BOT：不带 flag 时 real 的 md 明细只列 177 条，差额靠聚合表「共 N 条」披露。**有披露、非静默吞**，但读 md 数明细的人会数出 177，与 JSON 的 190 是两个同层数 |

## 6.2 2-BOT 独立黑盒（四项全过）+ 三处口径提醒

```
锚 HEAD 2a37847（探针启动时现取）｜ 脏 2 ｜ 冻结校验 src/report.py sha16 = 691cb904a3d58bf8
git 只 --no-optional-locks rev-parse/status ｜ python 全 -B ｜ 产物全在 C: scratch/batch6/
```

**① 三格式 × 加/不加：三者都「不同」✓**
```
json      不带 431471 B ｜ 带 404629 B ｜ 相同=False
markdown  不带 284682 B ｜ 带 279408 B ｜ 相同=False
html      不带 373714 B ｜ 带 354048 B ｜ 相同=False
```
**② JSON 契约：键恒在 ✓ ｜ 值为 `[]` ✓ ｜ 是布尔 False 而非字符串 ✓ ｜ findings 190 不变 ✓**
**③ 组合边界 `--format json --no-aggregate --redact`：聚合仍置空 ✓、Cookie 侧遮罩仍成立 ✓**
（URL 查询参数仍出现 3 次 —— 符合已批准决策②「不遮，是证据主体」，但见 §6.3 的 P3）
**④ 明细不被吞 ✓ ｜ 「聚合」关键字 md 2→0、html 2→0 ✓**

### 6.3 它报的 `+34` 字节差：不是 unknown，是真缺陷（本会话隔离出根因）

```
python -m src.report data/real                                   → 431437 字节
python -m src.report "D:/CyberMate-Project/CyberMate/data/real"   → 431471 字节（+34）
差异键 = skipped_files.items[0].path
  相对 → "data\real\.gitattributes"
  绝对 → "D:\CyberMate-Project\CyberMate\data\real\.gitattributes"
```
⇒ **同一语料、同一棵树、同一份代码，只改参数的写法，产物字节就不同。**

这直接破坏 `--no-timestamp` 存在的理由（让报告可字节级 diff）。与「提交戳 +dirty」同族：
**产物里混进了"怎么跑的"信息，而不是"跑了什么"的结果。**

登记（本批不做，待裁）：① `skipped_files[].path` 写相对语料根路径（推荐）；② 全写绝对路径（跨机器不可比，不可取）。

### 6.4 它报的两条口径提醒（采为硬规则）

1. **stdout 与 `-o` 的字节差 = 行数**（`
`→`

`）：实测同一份 JSON 两次运行 sha16 相同，
   但字节差 6989 = 该产物行数。⇒ **报产物大小必须声明「-o 落盘(LF)」还是「stdout 捕获(CRLF)」**。
2. **URL 查询参数在 `--redact` 后仍明文**，符合决策②；但**JSON 侧没有等价字段说明这条边界**，
   只读 JSON 的下游不会知道。登记 P3（与「遮罩契约必须机器可读」同源）。

## 7. 回归与门禁（22:08 全绿）

```
独立全量：Ran 2294 tests in 541.180s ｜ OK (skipped=1)      ← 2294 = 原 2293 + 新增 TestNoAggregateHasExit
全量门禁：全部通过（11 项）
  [PASS] 内联项形态自检    [PASS] 全量用例        [PASS] 渲染基线 --check
  [PASS] 四节守恒探针      [PASS] 结论与聚合探针  [PASS] 发布件一致性
  [PASS] PDF 可导出        [PASS] 独立验收探针    [PASS] 真实语料 failed==0
  [PASS] ZAP 跨视角(wire)  [PASS] ZAP 无交集(real)
```

## 7.5 验收补充（提交后收到，补记）

### 4-BOT：行数与字节**方向相反**（比"行数变多"更狠）
```
--format markdown 不带：3116 行 ｜ 285,501 字节
--format markdown 带  ：3235 行 ｜ 280,227 字节
差                    ：+119 行 ｜ −5,274 字节
原因：整节「聚合视图」表被移除（长行、列宽重复），逐条明细展开成更多短行
```
⇒ 用行数看是"产物变多"，用字节看是"产物变少"，**两个都"看起来对"**。
正确判据只能是**结构键 / 段落存在性**（`aggregates` 键、`## 聚合视图` 节），或"段数 + 字节"双栏。

### 2-BOT：空输入与部分失败（我批准补测的两格）
```
A. 空输入   不带 rc=2 ｜ aggregates 键在 / 值 [] ｜ meta.aggregate=True  ｜ findings 0 ｜ 无 exit_gate
            带   rc=2 ｜ aggregates 键在 / 值 [] ｜ meta.aggregate=False ｜ findings 0 ｜ 无 exit_gate
            stderr 两档相同：「错误：没有可判定的输入（0 份报文），这不是「通过」」
   ⇒ 空输入时 aggregates 恒为 []（本来就没有聚合行），flag 只把 meta.aggregate 从 True 翻成 False；
     字节差 1（true/false 长度），无其它变化。
B. 部分失败 不带 rc=1 ｜ findings=2 ｜ aggregates=2 条 ｜ meta.aggregate=True  ｜ inputs ok=1/2
            带   rc=1 ｜ findings=2 ｜ aggregates=[]   ｜ meta.aggregate=False ｜ inputs ok=1/2
   ⇒ findings 未被吞（2=2）。
```

### 3-BOT：一处归属纠正（记在本会话错账上）
`grep -c $''` 是本会话的错法，**不是** 3-BOT 的写法——它从头用的是 `tr -cd '' | wc -c`。
且该错法在本机直接给 **0**（不是差一点，是看起来像没有 CR）。

## 8. 四方验收汇总

| 方 | 结果 | 关键证据 |
|---|---|---|
| 实现者 | 三格式 × 加/不加 + 反向锚 | json 431437→404595；回退修复后新用例红 |
| 3-BOT | findings/五态/结论句全一致 | 190/418/141、850/1700/544、结论句逐字相同；**推翻我"行数应变少"的预期** |
| 4-BOT | 8/8 PASS，死参数 0 | 反向锚用 `-c` 注入摘 argv（不碰主树）：模拟无出口 → 与不带逐字节相同 |
| 2-BOT | 四项全过 | 键恒在 + `[]` + 布尔 False；`--redact` 叠加成立；**隔离出 +34 字节的真缺陷** |

## 9. 待用户批准提交

```
将提交：src/report.py（+19/−5）、tests/test_v17_cli_parity.py（+33）、
        两份报告（P2 裁定与验收、事故记录 §14 证据等级升级）
```
