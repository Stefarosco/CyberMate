# data/v16-deletion —— 删除型 Cookie 的受控样本

`logout_clears_session.raw`：`Set-Cookie: sid=; Max-Age=0; Expires=1970-01-01`，值的部分为空。

用途：这条是**删除指令**，浏览器据此把同名 Cookie 删掉，没有可保护的对象。
对一条不会被存下来的 Cookie 报「缺 HttpOnly / 缺 Secure / 缺 SameSite / 可能被缓存留存」
全是误报。三批语料里 0 条删除型 Cookie，所以修复必须配样本，否则等于空过。

期望：`cookie.missing-httponly`、`cookie.missing-secure`、`cookie.missing-samesite`、
`header.cache-on-sensitive` 四条覆盖率都是 **not-applicable**（不是 clean —— clean 会被读成
"这枚 Cookie 合规"，而它根本不会被存）。

## Max-Age 优先（RFC 6265 §5.3）

> If a cookie has both the Max-Age and the Expires attribute, the Max-Age attribute
> has precedence and controls the expiration date of the cookie.

所以判定是**互斥**的，不是"或"：

```
有 Max-Age（且是整数） → 只看它：<=0 是删除指令；>0 不是（哪怕 Expires 是 1970）
无 Max-Age（或不是整数）→ 看 Expires：可解析且早于基准 → 删除指令
```

反例必须在：`Set-Cookie: sid=abc; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT`
这枚 cookie **还活 1 小时**，四条 finding 必须照报。按"或"关系判会把它误当删除指令、
四条一起消失——这个洞用 `tests/test_v16_deletion_cookie.py::TestMaxAgeTakesPrecedence` 钉住。
