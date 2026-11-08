# 判据边界夹具（供 `tools/ruleset_criteria.py` 的行为指纹使用）

## 为什么单独一批

`data/real/` 是 25 份真实站点抓包，覆盖的是**正常路径**。实测（2026-11-08，N3）：

> 用 `87107f9`（声明 2026.13 的那次提交）的代码 与 现在的代码，在同一批语料上对比——
> `data/real` 25/25 份结果不同，但**判据边界那一类变化（`hit → skipped`）一份都没显形**，
> 因为真实站点里没有"畸形 Cookie 属性"这种畸形报文。

所以边界必须有合成夹具。这批文件是**判据的探针**，不是样本量的补充。

## 每个夹具钉的是什么

| 文件 | 钉住的判据 | 期望行为 |
|---|---|---|
| `c01_cookie_malformed_attr.raw` | 2BOT-2：`=HttpOnly` 这类畸形属性 | `cookie.missing-httponly` 记 **`skipped`**，且**不产生 finding** |
| `c02_cookie_quoted_attr.raw` | 2BOT-2 第二形态：`="HttpOnly Secure"` | `missing-httponly` / `missing-secure` 都记 `skipped` |
| `c03_cookie_folded.raw` | 折行 Set-Cookie（obs-fold） | 不因折行误判缺属性 |
| `c04_request_only.raw` | 只有请求、没有响应 | 响应头规则全部 `not-triggered`，且**零 finding** |
| `c05_cookie_plain.raw` | 对照：正常 Cookie 缺属性 | 判据成立 → 正常 `hit`（防止"一律 skipped"式的假修复） |
| `c06_two_transactions.raw` | 跨事务：证据定位不能跨事务借用 | 各事务独立判定 |
| `c07_gzip_sensitive.raw` | gzip 正文解压后查敏感字面量 | `cache-on-sensitive` 路径可选执行 |
| `c08_csp_html.raw` | CSP 缺 `frame-ancestors`（仅 HTML 有意义） | `not-applicable` 与 `hit` 的边界 |
| `c09_truncated_headers.raw` | **N10**：头块没有终止空行（抓包在头部截断） | `header.*` / `cookie.*` 整族记 `skipped`，**不许判 hit** |
| `c10_headers_without_terminator.raw` | **N10 的边界**：有头、但没有终止空行（很多工具会裁掉尾部空行） | **仍按正常判定**（不许整族 skipped）——否则正常抓包会集体失明 |

## 纪律

- **只加不改**：这些文件是行为指纹的输入。改了它们，指纹就变，等于改了判据基线——
  必须走 bump 流程（`src/version.py` 的 `RULESET_VERSION` + `tools/ruleset_criteria.py --write`）。
- **每个文件对应一条已知判据**，不要塞"随便造的报文"。加新文件时同步更新上表。
- 计数口径：只认 `.raw` / `.curl` / `.har` 三种后缀（`tools/ruleset_criteria.py:CORPUS_SUFFIXES`）。
  本 README 不会被算进去。同目录不要放"看起来像语料但解析不了"的文件——它们会被计进指纹并让工具失败。
