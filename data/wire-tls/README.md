# data/wire：受控生成的**真实 HTTP 往返**

由 Docker 容器内的 `srv.py` 提供响应，用原始 socket 抓完整字节写成 `.raw`（请求头 + 响应字节）。

- 48 份 HTTP：`python -m src.report data/wire`
- 配套 HTTPS 语料在 `../wire-tls/`：`python -m src.report data/wire-tls --https-hint yes`

**用途**：覆盖真实站点语料（`data/real`）触达不到的分支（两条 CSP 头、`ALLOW-FROM`、
公共后缀 Cookie、真实 gzip、`max-age=0` 等）。生成脚本见 `docs/3.1-语料扩充.md`。

语料里没有凭据：`Set-Cookie` 的值都是 `abc` / `GA1.2.3` 这类占位。
