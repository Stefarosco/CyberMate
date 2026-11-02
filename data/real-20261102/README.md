# 2026-11-02 真实站点试跑（3 站，只取响应头）

目的：v1.5 这一轮改了 `severity` 档位、HAR `postData`、连接专属头、通道判定，需要在一批
**不是我们造的**报文上再跑一遍，看有没有新误报/漏报。

## 抓法（可复现）

```bash
cd D:/CyberMate-Project/CyberMate
C=/c/Windows/System32/curl.exe        # 本机 /mingw64/bin/curl 与 git 一样会 Permission denied
for u in https://www.wikipedia.org https://www.cloudflare.com https://httpbin.org/get; do
  n=$(echo "$u" | sed 's|https://||; s|[/.]|_|g')
  "$C" -sS -m 20 -A "CyberMate-realsite/1.0" -D "data/real-20261102/${n}.raw" -o /dev/null "$u"
  # 关键：curl -D 只写响应头，协议前缀不进文件 → 通道判不出来、HSTS 全 skipped。
  # 追加一行显式元数据，loader 只认这种行，不猜文件名。
  printf '# curl_url: %s\n' "$u" >> "data/real-20261102/${n}.raw"
done
python -m src.report data/real-20261102 --format markdown
```

## 结果（现算）

```text
输入   3 项（成功 3 / 失败 0）
信号   31 条：should-fix 17 / optional 9 / ignore 5（本批 0 条 must-fix）
通道   3/3 判为 https（靠 # curl_url 那行）
```

规则分布（前六）：`cookie.expires-too-long` 5、`cookie.missing-httponly` 4、
`cookie.missing-samesite` 4、`header.missing-frame-options` 2、`header.missing-coop` 2、
`header.missing-coep` 2。

## 这一批说明了什么

1. **不追加 `# curl_url` 时，3 份全部「通道未判定」**，HSTS 类规则一律 skipped——
   这就是 91 份语料里 78 份判不出通道的同一种成因（`curl -D` 只留响应头）。
   加一行元数据后 3/3 判出 https，信号从 30 条变 31 条（多的那条正是 HSTS 类）。
2. `header.h2-connection-specific` **0 命中**：这 3 站走 HTTP/2（curl 的 `--http2` 在
   本机系统 curl 上不可用，实际按 HTTP/1.1 抓），而且真实站点本来就不会发连接专属头——
   这条规则仍只有构造样本覆盖，与 `docs/1.5-发布说明.md` 的记载一致。
3. `request.get-with-body` **0 命中**：本批没有带正文的 GET。

## 不做什么

- 不改基线：`data/real`（25）/ `data/wire`（50）/ `data/wire-tls`（16）是回归基线，
  这一批单独放目录，避免"加了新样本 → 全站数字全变"。
- 不对外发请求做探测：这里只有 3 个 GET，拿响应头。
