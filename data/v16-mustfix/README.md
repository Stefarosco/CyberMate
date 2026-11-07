# data/v16-mustfix —— must-fix 档的可达性样本

四份**受控构造**，不是真实站点抓包，所以放独立目录、不进 `data/real`
（那三批是对外样例与站点数字的来源，改动会牵动报告/交付件/站点三处）。

| 文件 | 触发规则 |
|---|---|
| `cors_reflect_with_credentials.raw` | `header.cors-reflect-origin`（ACAO 回显 Origin + ACAC: true） |
| `cookie_over_plain_http.raw` | `request.cookie-over-http`（明文 HTTP 上带 Cookie） |
| `samesite_none_without_secure.raw` | `cookie.samesite-none-without-secure` |
| `secure_prefix_without_secure.raw` | `cookie.prefix-violation`（`__Secure-` 前缀但没 Secure） |

用途：这四条是 34 条规则里**仅有的**静态 `must-fix` 规则，而三批语料对它们零命中。
没有实例，`must-fix` 这一档就是一个永远显示 0 的计数器，
「must-fix 只在 E1/E2 成立」也就成了空过。

`tests/test_v16_mustfix_reachable.py` 用它们同时证明：
1. must-fix 档**确实可达**（四条规则各自都能被触发）；
2. 产生 must-fix 的证据是 **E1**（逐字可在输入文件里搜到）。

注意：首行只能是 `# curl_url:` 这类元数据行。写自由格式的中文注释会让
`detect_format` 认不出格式，四份输入全部"读取失败"（踩过一次）。
