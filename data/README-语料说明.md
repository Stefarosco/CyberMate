# 真实抓包语料说明

本目录下的真实站点语料用于回归与覆盖验证。**每一条都是真发出去的请求、真收到的响应**，
没有合成、没有补写、没有手改字节。

## 目录与路线

| 目录 | 路线 | 抓取方式 | 证据强度 |
|---|---|---|---|
| `real/` | 历史基线 25 份 | 早期人工抓取（12 `.raw` + 9 `.curl` + 4 `.har`） | 冻结锚，**一个字节不动**，20+ 守卫写死其数字 |
| `real-20261109-direct/` | `direct-tun` | python `socket`/`ssl` 直连 | 站点原始证书 |
| `real-20261109-burp/` | `burp-proxy-openssl` | `openssl s_client -proxy 127.0.0.1:8080` 经 Burp | 证书由 PortSwigger CA 签发 |
| `real-20261109-zap/` | `zap-api` | ZAP 2.17.0 `core/action/accessUrl` | manifest 带 `zap_message_id`，可回溯 |
| `real-20261109b-{direct,burp,zap}/` | 同上 | 第二批（133 个端点） | 同上 |

**三条线不能互相冒充。** 同一目标在三条线各有一份时，响应可能不同（限速、反爬、
CDN 命中），这是真实现象，不要挑一条写成"唯一正确"。

## manifest.jsonl 字段

每条抓包在所属目录的 `manifest.jsonl` 里有一行：

```json
{"name": "...", "url": "...", "method": "GET",
 "capture_route": "burp-proxy-openssl", "proxy": "127.0.0.1:8080",
 "http_status": "HTTP/1.1 200 OK", "response_bytes": 6826, "total_bytes": 7021,
 "annotated": true, "truncated": false,
 "wire_request_sha256": "…", "sha256_of_whole_file": "…",
 "finished_at_utc": "2026-11-09T11:36:42Z",
 "error": null}
```

- `error` 非空的条目**没有对应的 `.raw` 文件**——抓不到就是抓不到，不补。
- `truncated: true` 表示响应超过 256 KB 上限被截断（直连/Burp/ZAP 三条线口径一致）。
- `sha256_of_whole_file` 是落盘文件的哈希，可逐份校验（`python -B tools/verify_capture_authenticity.py`）。

## 文件格式

```
# curl_url: https://example.com/path      ← 元数据行，只存在于文件里，不上线
GET /path HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: text/html

<body>
```

`# curl_url:` 是 `loader.detect_scheme` 的三种证据之一。没有它、`Host` 又不带端口时，
`scheme` 判不出来，`header.missing-hsts` / `header.missing-corp` 整族会被 skipped——
这正是 2026-11-08 那批 112 份抓包"全部不判"的原因。**不要删这一行。**

## 隐私与使用限制

- 语料是**第三方站点的真实响应原文**，可能包含 `Set-Cookie`、跟踪参数、内嵌凭据等。
- 仓库为 **private**，语料只用于本项目回归。
- **对外交付/公开分享前必须脱敏**（抓取器支持 `--redact`），并且脱敏后的副本不能覆盖本目录，
  否则证据与原始字节不再一致。
- 不要把本目录内容贴到公开 issue / PR / 截图里。

## 已知未覆盖

| 缺口 | 原因 |
|---|---|
| HTTP/2 响应 | 工具与规则只支持 HTTP/1.1；Burp MCP 的 `send_http1_request` 对面协商到 h2，`HTTP/2 200` 不能入语料 |
| ZAP 线的 POST/PUT/PATCH/DELETE | `core/action/accessUrl` 只能发 GET；这 8 条只有直连与 Burp 有样本 |
| 需要登录的页面 | 未使用任何账号凭据 |
| WebSocket / 上传 | 未涉及 |

## 复现

三个抓取器已入库（`tools/`），都是独立脚本、不依赖仓库内部模块：

```bash
# 直连（含 3.0s 退避重试；也可 --proxy 127.0.0.1:8080 走代理）
python -B tools/capture_direct.py --direct --attempts 2 --delay 1.2 \
  --targets data/capture-targets-20261109b.txt --out data/real-20261109b-direct

# Burp（需 Burp 在 127.0.0.1:8080 监听；用 openssl 当传输层，原因见文件头）
python -B tools/capture_burp.py \
  --targets data/capture-targets-20261109b.txt --out data/real-20261109b-burp

# ZAP（需容器 API 在 8090）
python -B tools/capture_zap.py \
  --targets data/capture-targets-20261109b.txt --out data/real-20261109b-zap --body-cap 262144
```

**与 `tools/capture_real.py` 的关系**：那是直连线的早期版本（含 `--resume` / `--dry-run` /
完整性判定），`tests/test_capture_real.py` 依赖它。`capture_direct.py` 是后来的补强版
（加了退避重试与 POST 正文支持）。两者输出格式一致，**都不要删**；新区块用哪个都行，
但同一目录不要混用两条线，否则 manifest 字段会对不上。

三个脚本的冒烟用例在 `tests/test_capture_tools.py`（不联网）。


## 第三批（2026-11-09）· 为「空真」补的可判输入

上一批的探针把 4 条规则标成**空真**（clean 是空真 = 一次都没被考，不是"看过没中"）。
这批专门喂它们，语料本身仍是真实站点、真实响应，没有一处手写报文。

| 目录 | 路线 | 份数 | 补的是什么 |
|---|---|---|---|
| `real-20261109c-direct` | 自建 TLS 直连 | 25 | 带 `Origin` 的 CORS 请求、带请求 `Cookie`、查询串敏感参数、GET 带正文、POST/PUT/PATCH/DELETE |
| `real-20261109c-h2` | **本机 Chrome 录 HAR** | 5 | 真实的 HTTP/2 与 HTTP/3 响应（自建 socket 路线构造上只能是 HTTP/1.1） |

**两条必须写明的口径**

1. `real-20261109c-h2` 是**浏览器录的 HAR**，不是代理抓的原始流：
   * 用 `tools/capture_h2_har.py`，`--chrome` 指定本机安装版 Chrome（不是 Playwright 自带 Chromium）；
   * 必须带 `--no-proxy-server`：本机开着系统代理 `127.0.0.1:7890`，经代理时 Chrome 只走 HTTP/1.1，
     第一轮 164 条条目的 `httpVersion` 全是 `HTTP/1.1`——那是**代理降级**，不是"站点不支持 h2"；
   * `--content omit`（默认）：HAR 里不内嵌响应正文。这批只判响应头，内嵌第三方 JS/图片
     会让体积从 436 KB 涨到 8.1 MB，且不该把别人的静态资源提交进库。

2. 目标文件新增第 6 字段：`Name: value;;Name: value`（自定义请求头）。
   见 `data/capture-targets-20261109c.txt` 头部注释。不发 `Origin` / `Cookie`，对应规则永远是空真。

**实测效果**（`tools/probe_corpus_value.py`）

```
改前：data/real 与三线 1109b 都有 4 条空真
      cors-null-origin / cors-reflect-origin / h2-connection-specific / cookie-over-http
改后：c-direct 只剩 h2-connection-specific；c-h2 只剩 get-with-body（在 c-direct 里已喂到）
⇒ 4 条全部拿到可判输入；且规则真的判出结论，不是"跑过就算"：
      cors-reflect-origin          high    （ACAO 回显 Origin + 允许凭据）
      cors-null-origin             high    （ACAO: null + 允许凭据）
      cors-wildcard-with-credentials medium（ACAO: * + 允许凭据）
      request.get-with-body        info    （GET 带正文）
```

## 拼接件夹具（`data/formats/splice/`）

`N17` 三档"形态描述"的价值场景（一份文件里拼了两份材料）在真实抓包里 0 次触发
（4 BOT 扫 691 份确认）。为了让这件事以后有回归锤，把三种**形状**固化成夹具：

```
raw_then_burp.txt         有 CL 的抓包 + Burp 导出   → 1 笔 + 「形态像另一份 XML」
burp_then_raw.txt         Burp 导出 + 抓包           → 「两份材料被拼进同一个文件」
raw_nocl_then_burp.txt    无 CL 的抓包 + Burp 导出   → 正文第 N 行出现 <?xml 声明（带字节偏移）
```

夹具是**合成**的，只为钉住形状；真实语料不受影响。

---

## 已知语料缺陷（采集侧，非解析器问题）

| 文件 | 现象 | 判定 |
|---|---|---|
| `real-20261109b-zap/static-png.raw` | 正文字节为 `ÂPNG`，另两条线（burp / direct）为 `PNG` | ZAP 导出时对二进制做了 UTF-8 双重编码。三份源文件字节数也不同（8588 / 8607 / 12664）。loader 忠实还原（解析出的 `body_bytes` 原样出现在源文件里），问题在采集工具。 |

**为什么不建断言**：三条线用不同采集器（Burp / curl 直连 / ZAP），头部与编码本来就可能不同，
"同目标三线字节必须相同"会产生假失败。如需对账，应按**正文字节**在各自文件内做自洽校验，
而不是跨线比较。

