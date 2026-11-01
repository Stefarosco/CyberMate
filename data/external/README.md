# data/external/：第三方工具的样例输出

这些文件是**第三方工具的输出**（humble），用来验证 `src/ingest.py` 的解析与对账。

## 脱敏说明

- `humble_example.json`：真实跑出来的输出，来自一份公开站点的响应（`example.com` 为占位，实际是公开页面）。
  - Cookie 值已替换为 `REDACTED`（名字保留）
  - `Input` 字段只保留文件名（去掉仓库内相对路径）
  - 不含任何 token / Authorization / 密钥；`grep -i "authorization|bearer|token|api-key|password"` → 0 命中
- `humble_third_party_only.json`：**自造样本**，用来覆盖「第三方报了、我们没报」这个分支
  （真实语料上该分支为 0 条，只能合成验证）

## 重新生成

```bash
humble -i <抓包> -o out.json          # 第三方工具
python -m src.ingest humble out.json  # 我们的读取与对账
```
