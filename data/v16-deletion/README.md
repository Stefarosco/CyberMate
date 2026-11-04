# data/v16-deletion —— 删除型 Cookie 的受控样本

`logout_clears_session.raw`：`Set-Cookie: sid=; Max-Age=0; Expires=1970-01-01`，值的部分为空。

用途：这条是**删除指令**，浏览器据此把同名 Cookie 删掉，没有可保护的对象。
对一条不会被存下来的 Cookie 报「缺 HttpOnly / 缺 Secure / 缺 SameSite / 可能被缓存留存」
全是误报。三批语料里 0 条删除型 Cookie，所以修复必须配样本，否则等于空过。

期望：`cookie.missing-httponly`、`cookie.missing-secure`、`cookie.missing-samesite`、
`header.cache-on-sensitive` 四条覆盖率都是 **not-applicable**（不是 clean —— clean 会被读成
"这枚 Cookie 合规"，而它根本不会被存）。
