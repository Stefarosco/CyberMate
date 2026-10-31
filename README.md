# CyberMate

把 HTTP 抓包变成**可复核的安全信号清单**。纯标准库，不联网，不下漏洞结论。

## 它做什么

1. **解析** —— 把报文拆成请求行 / 请求头 / 正文 / 响应头，原始拼写、顺序、重复一律保留；畸形输入报错而不是猜
2. **分析** —— 23 条规则过一遍：Cookie 属性、响应头安全项、请求侧信号
3. **出报告** —— 每条信号带严重度、原因、**证据原文**，证据必须能在输入里逐字找到

## 它不做什么

- 不联网、不扫描、不发请求 —— 你给它什么，它分析什么
- 不宣称"存在漏洞"，只报"这里有信号 + 证据在这一行"
- 不解压 gzip / 不解析 CSP 完整语法 / 不内置公共后缀表（纯标准库约束，见各阶段说明）
- 不替代 Burp / OWASP ZAP，它是下面那层"看得懂、说得清"的解析与规则底座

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
```

## 数据模型

```
Finding   rule_id / severity / category / title / evidence / where / header /
          rationale / refs / transaction
Report    findings / skipped / counters / coverage / message_warnings
```

- **evidence 铁律**：必须是输入文本（或规范化文本）的子串，拿不到可复核证据就不报
- **coverage 四态**：`hit` 跑了且命中 / `clean` 跑了且干净 / `not-applicable` 规则不适用 / `skipped` 适用但条件不足
- **message_warnings**：正文截断、chunked 不可解、头冲突等取证完整性问题，逐条传播到报告层

## 当前状态

阶段 2.5 已结项（commit `a08fb60`）：

- 用例 **1076+**，解析器 228 条冻结未动
- 真实抓包 **24/24** 全部可分析，0 崩溃
- 零假降级、零静默丢数据、零 evidence 违规
- `body_kind` 分布：content-length 11 / truncated 3（HEAD，符合 RFC 9110 §9.3.2）/ chunked 3 / opaque 0

下一阶段：2.4 报告层（Markdown / 单文件 HTML / 批量 / CI 门禁）。见 `docs/ROADMAP.md`。

## 文档索引

| 文档 | 内容 |
|---|---|
| `docs/ROADMAP.md` | 阶段规划与"算成功"的验收标准 |
| `docs/2.2-规格.md` / `2.2-实现说明.md` | 解析层：正文定界、多事务、查询串、编码 |
| `docs/2.3-规格.md` / `2.3-裁决.md` / `2.3-结项.md` | 分析层：23 条规则、19 条歧义裁决 |
| `docs/2.5-规格.md` / `2.5.1`–`2.5.10` 裁决 / `2.5-结项.md` | 真实输入接入与十轮整改 |
| `docs/2.5-真实样本.md` | 24 份真实样本来源、三点对照、误报漏报人工复核 |
| `docs/2.3-审查报告.md` / `2.5-审查报告.md` | 独立黑盒审查（2 BOT） |
| `docs/2.4-规格.md` | 报告层规格（进行中） |

## 项目里的三个执行体

| 角色 | 职责 |
|---|---|
| System BOT（主管） | 写规格、裁歧义、定验收、终审 |
| 1 BOT | 实现代码与单测 |
| 2 BOT | 只读规格写黑盒测试与审查报告（不看实现） |
| 3BOT | 采真实样本、跑回归、人工复核误报漏报 |

双轨的意义：1 BOT 自测全绿之后，2 BOT 仍在前三轮各抓出 2–3 个真缺陷（带引号 CSP 关键字认不出、多事务只判第一个、`sidebar` 误报、`% ` 进度行污染正文）。自审看不见的东西，黑盒看得见。
