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

## zap_example.json

- 来源：**我们自己的受控服务**（`cache/scratch/srv.py`，端口 18080），不是外部站点
- 生成：`zap-baseline.py -t http://host.docker.internal:18080/cookie-session -J zap2.json`（**被动扫描，无攻击载荷**）
- 内容：6 条 alert，覆盖"头缺失 / Cookie 属性缺失 / Server 版本泄露 / 可缓存"四类
- 用途：校准 `docs/3.1-ZAP-真实字段校准.md`；字段实测结论见该文
- 脱敏：`uri` 里是 `host.docker.internal:18080`（本机容器网络），无凭据、无外部域名
