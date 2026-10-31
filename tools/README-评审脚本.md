# 报告层评审脚本（2.4 阶段产出，3.0 起复用）

命令式评审工具。**判据的版本号 = 头部注释里的裁决编号**（比 commit 号更能说明验的是哪一版语义）。裁决更新后这些脚本必须同步改版，并在 `docs/2.4-可读性评审.md` 记一句「本版判据对应裁决 X」。

## 五个脚本

| 脚本 | 验什么 | 判据版本 |
|---|---|---|
| `check_review.py` | **可行动性**：每条 finding 是否带 Q1 是什么 / Q2 要不要改 / Q3 怎么改。按「共 N 条」折算权重，分母恒为 finding 数 | 2.4.1-M9-4 + 2.4.7-X1 |
| `exc_check.py` | **行动正确性**：例外清单 E1–E8（CSRF 不得建议加 HttpOnly、gzip 不得建议改正文、身份类不得判可忽略、理由必须与规则/目标一致…）。每类同时报「语料触发数」，触发 0 标 `VACUOUS` | 2.4.6 + 2.4.7 + 2.4.8 |
| `selftest_exceptions.py` | 给 `exc_check.py` 做**双向自检**：每类误判都有「该判命中」与「该判不命中」两条对照 | 同上 |
| `m94_check.py` | 7 项机器门槛：CORS 分层 / severity 图例 / 清单 ≤10 且仅 must|should / 一句话结论 / 数字自洽（含 ⑤b 结论分项）/ CSRF 提醒 / CSRF 族清单 | 2.4.1 + 2.4.4 + 2.4.6-W1 + 2.4.7-X1 + 2.4.8-Y1 |
| `x1_check.py` | X1 四项：findings 不合并 / aggregates 合成 1 行且 count 对齐 / 展示表「共 N 条，逐条见 --json」/ 计数守恒 | 2.4.7-X1 |

## 跑法

```bash
python -m src.report data/real/ --no-timestamp          > /tmp/r.md
python -m src.report data/real/ --no-timestamp --json   > /tmp/r.json

python tools/selftest_exceptions.py                     # 出数前先跑：自检 12/12
python tools/check_review.py /tmp/r.md                  # 可行动性
python tools/exc_check.py    /tmp/r.md                  # 行动正确性 + 空过判定
python tools/m94_check.py    /tmp/r.md                  # 7 项门槛
python tools/x1_check.py     /tmp/r.json /tmp/r.md      # X1 四项
```

## 三条使用纪律（都是踩过的坑）

1. **出数前先跑自检**。只有「该命中」一条对照的检查项，在断言语义宽松时会全绿，等于没有检验力。
2. **`VACUOUS` 不是 PASS**。语料里没触发的类别（如本批 `X-XSS-Protection` 工具根本没规则）标空过，报数写「真触发 N 类 / 空过 M 类」，不写「全绿」。
3. **判据要依赖实现「公布的值」，不要复刻实现内部名单**。曾因自己维护一份「什么算分析类 cookie」的名单，实现一扩名单就一边假红（count 0）一边假绿（解析不到合成标签）。计数类判据应改用展示表标注的 `共 N 条` 或 `--json` 的 `aggregates`。

## 已知边界

- `exc_check.py` 的触发数依赖报告里的**排版**（节标题、块标题）。报告改版后先对比上一版输出，看有没有哪一类从 `PASS` 静默变 `VACUOUS`——这是发现判据过期最有效的方法。
- `check_review.py` 的 Q1/Q2/Q3 是关键词+结构判据，不是语义理解；它能量出「有没有说清」，量不出「说得对不对」。后者是 `exc_check.py` 的活。
