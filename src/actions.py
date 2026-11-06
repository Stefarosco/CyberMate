"""行动建议层（阶段 2.4.1-M2）：把每条规则翻译成「谁改什么、怎么验证、不改会怎样」。

设计原则：

* **不改分析层**：本模块只读 `analyzer.RULE_SPECS` 的 rule_id 做对账，规则一条不许缺（条数以 RULE_IDS 为准）
  （缺了就由测试拦下）。verdict / who / how / verify / impact 全部在这里维护。
* `how` 必须具体到**头名或属性名 + 目标值**，不许写"建议加固"这类空话；
* `verify` 必须**可直接照抄执行**（curl / grep 之类），不是"检查一下"；
* `impact` 说**会怎样**，不写"存在风险"这种可以塞进任何一条的句子。
* `verdict` 四态：`must-fix`（现在就要动手）/ `should-fix`（尽快）/ `optional`（有空再说）/
  `ignore`（多数场景可忽略）。M1 的"现在就要动手"= must-fix + should-fix。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

try:                                          # 包内 / 脚本直跑双模式
    from . import analyzer as az
except ImportError:                           # pragma: no cover
    import analyzer as az                     # type: ignore[no-redef]

VERDICTS = ("must-fix", "should-fix", "optional", "ignore")
# 3.0-B（B1）：这些规则**无论 severity 一律归入「可选加固」分组**（只影响展示，
# 不改 verdict / severity / JSON 字段）。名单是常量表，黑盒可直接 import。
OPTIONAL_HARDENING_RULES = frozenset({
    # C2（3.0-B.1）：missing-coop / referrer-policy-unsafe 有可被利用的路径
    # （window.opener、URL 里的 token），属 should-fix，**不许**搬进可选加固
    # C1（3.0-B.1）：missing-coep 的 verdict 是 should-fix，不满足准入条件 → 不在表内
    "header.missing-corp",
    # 3.0-C：COEP 降档后进可选加固（依据见 ACTIONS 里 missing-coep 的注释）
    "header.missing-coep",
    "header.cross-domain-policies-not-none",
    "header.missing-permissions-policy",
    "header.missing-referrer-policy",
    "header.x-xss-protection-legacy",
})


def optional_admitted(rule_id: str) -> bool:
    """C1：进「可选加固」的前提——verdict 必须是 optional，severity 只能是 info/low。

    这条件写死在代码里，并由测试逐条守（不靠人记）。
    """
    action = ACTIONS.get(rule_id)
    if rule_id not in OPTIONAL_HARDENING_RULES or action is None:
        return False
    return action.verdict == "optional"


def is_optional_hardening(finding) -> bool:
    """该 finding 是否属于「可选加固」展示分组。

    C1/C3：除了名单，还要过两道动态门——
    - verdict 必须是 optional（should-fix 一律留在「动手」）
    - severity 只能是 info/low（COEP 生效时 missing-coop 会升 medium → 自动出表）
    """
    rule_id = getattr(finding, "rule_id", None)
    if not optional_admitted(rule_id):
        return False
    # 4 BOT：这里原来只看 severity，等于拿**静态默认档**冒充"这一条的档位"。
    # COEP: require-corp 生效时 missing-corp 已被就地升到 should-fix，
    # 可它照样进了「可选加固」——同一份报告里摘要写"尽快修"、那一行躺在"可选"。
    action = effective_action(finding)
    verdict = action.verdict if action is not None else "optional"
    if verdict != "optional":
        return False
    return getattr(finding, "severity", "") in {"info", "low"}


VERDICT_DISPLAY = {
    "must-fix": "现在就要动手",
    "should-fix": "尽快修",
    "optional": "有空再修",
    "ignore": "多数场景可忽略",
}
# 影响排序权重（M1 要求"按影响排序，不是按 rule_id 字母序"）
VERDICT_WEIGHT = {"must-fix": 3, "should-fix": 2, "optional": 1, "ignore": 0}
SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
WHO_ORDER = ("安全", "后端", "运维", "前端", "产品或运营")


@dataclass(frozen=True)
class Action:
    """一条规则的处置建议。字段含义见模块 docstring。"""

    verdict: str
    who: str
    how: str
    verify: str
    impact: str

    def __post_init__(self):
        if self.verdict not in VERDICTS:
            raise ValueError(f"未知 verdict {self.verdict!r}")
        if not self.how.strip() or not self.verify.strip() or not self.impact.strip():
            raise ValueError("how / verify / impact 都不能为空")


ACTIONS = {
    # ---------------- cookie（8 条） ----------------
    "cookie.missing-httponly": Action(
        verdict="should-fix", who="后端",
        how="在 Set-Cookie 里补 HttpOnly 属性，例如 "
            "`Set-Cookie: sid=...; HttpOnly; Secure; SameSite=Lax`",
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i httponly",
        impact="若本站存在可被利用的注入点（XSS）或第三方脚本，脚本可读到这枚 Cookie，进而带走登录态；抓包本身证不出是否存在这类注入点。",
    ),
    "cookie.missing-secure": Action(
        # 1.6.0：这条规则**不逐条判两维**，而是把整条规则的最高档位定死在 should-fix。
        # 理由：must-fix 需 ①暴露面由证据确证 + ②受影响对象已确证；而本工具对缺 Secure
        # 的 Cookie 拿不到 ② 的独立证据（是不是登录态只能靠名字推断，E0），① 也常常只有
        # 一半（不知道站点是否还有明文入口）。没有逐条分支不是因为懒，是因为**没有可算的
        # 第二维**：写成 `if 名字像会话: must-fix` 就是把 E0 当证据，正是要清理的东西。
        # 哪天有了第二维证据（例如抓到该 Cookie 参与登录响应），再改成逐条判。
        verdict="should-fix", who="后端",
        how=("第一步：先把站点切到 HTTPS 并下发 HSTS——否则这条改不了："
             "Strict Secure Cookies 下，非安全源上带 Secure 的 Cookie 会被浏览器拒绝，"
             "照做会直接丢登录态；第二步：切到 HTTPS 之后再加 Secure 属性，"
             "例如 Set-Cookie: sid=...; Secure; HttpOnly; SameSite=Lax"),
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i secure",
        impact="若站点仍存在明文入口：这枚 Cookie 会随明文请求发出，同网段可旁听；"
               "若它承载登录态，后果等同泄露会话。本工具不验证这两件事是否成立。",
    ),
    "cookie.missing-samesite": Action(
        verdict="should-fix", who="后端",
        how="在 Set-Cookie 里补 `SameSite=Lax`（需要跨站携带时用 `SameSite=None; Secure`）",
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i samesite",
        impact=("未声明 SameSite 时浏览器按各自的默认值处理：若浏览器按现代默认"
                "（Chrome 80+ / Safari 13.1+ / Firefox 96+ 均为 Lax）处理，"
                "跨站顶层 GET 导航仍会带上这枚 Cookie（取决于浏览器基线），但跨站的子请求"
                "（表单 POST、img/script/fetch）不会带；"
                "若内核较旧或未更新、按「不设」处理，则可能随任意跨站请求发出。"
                "实际影响取决于你的浏览器基线与该接口是否只接受跨站顶层跳转。"),
    ),
    "cookie.samesite-none-without-secure": Action(
        verdict="must-fix", who="后端",
        how="把同一处 Set-Cookie 改成 `SameSite=None; Secure` 两属性并存",
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i 'samesite=none'",
        impact="Chrome 等浏览器会直接丢弃这枚 Cookie，登录态时有时无。",
    ),
    "cookie.domain-too-wide": Action(
        verdict="optional", who="后端",
        how=("把 Domain 改成站点自己的具体域（如 example.com）或整条去掉 Domain 属性；"
             "公共后缀（.com / .co.uk 这类）浏览器会直接丢弃该 Cookie"),
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i domain",
        impact=("这枚 Cookie 的 Domain 是公共后缀，浏览器会直接丢弃它，登录态根本不会保存——"
                "这是配置错误，不是安全风险。"),
    ),
    "cookie.expires-too-long": Action(
        verdict="optional", who="后端",
        how="把 Max-Age 缩到 30 天以内，或在 Set-Cookie 里改用会话 Cookie（不写 Max-Age/Expires）",
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -iE 'max-age|expires'",
        impact="一枚被盗的 Cookie 能用很久，事后很难靠过期止损。",
    ),
    "cookie.prefix-violation": Action(
        verdict="must-fix", who="后端",
        how="名字以 `__Secure-` 开头就必须带 Secure；以 `__Host-` 开头必须带 Secure、`Path=/`、"
            "且不带 Domain（三条缺一不可）；或在两端都改名去掉前缀",
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -E '__Secure-|__Host-'",
        impact="浏览器会拒收这枚 Cookie，功能直接失效（不会静默降级）。",
    ),
    "cookie.session-cookie-on-auth": Action(
        verdict="optional", who="后端",
        how="按需补 `Max-Age=86400`（要持久登录）或明确保持会话 Cookie；"
            "关键操作要求二次验证",
        verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -iE 'max-age|expires'",
        impact="关掉浏览器就要重新登录；若被他人拿到这枚 Cookie，在有效期内可直接冒用。",
    ),
    # ---------------- response header ----------------
    "header.missing-hsts": Action(
        verdict="should-fix", who="运维",
        how="HTTPS 响应加 `Strict-Transport-Security: max-age=31536000`"
            "（确认全站 HTTPS 后再加 `; includeSubDomains`）",
        verify="curl -sI https://<域名>/ | grep -i strict-transport-security",
        impact="首次访问仍可能被降到明文 HTTP，之后每次请求都可能被中间人劫持。",
    ),
    "header.hsts-short-max-age": Action(
        verdict="optional", who="运维",
        how="把 `Strict-Transport-Security` 的 max-age 提到 31536000（一年）以上",
        verify="curl -sI https://<域名>/ | grep -i strict-transport-security",
        impact="HSTS 保护窗口太短，频繁回落到不强制 HTTPS 的状态。",
    ),
    "header.missing-nosniff": Action(
        verdict="should-fix", who="后端",
        how="响应加 `X-Content-Type-Options: nosniff`",
        verify="curl -sI https://<域名>/ | grep -i x-content-type-options",
        impact="浏览器可能把上传的文本文件当脚本执行，上传功能等于半个 XSS 入口。",
    ),
    "header.missing-frame-options": Action(
        verdict="should-fix", who="后端",
        how="响应加 `X-Frame-Options: DENY`（或 CSP `frame-ancestors 'none'`）",
        verify="curl -sI https://<域名>/ | grep -iE 'x-frame-options|frame-ancestors'",
        impact="任何站点都能把这页嵌进 iframe，诱导已登录用户点击（点击劫持）。",
    ),
    "header.weak-csp": Action(
        verdict="should-fix", who="后端",
        how="把 CSP 里的 `'unsafe-inline'` 换成 nonce/hash（如 `script-src 'nonce-<随机串>'`），"
            "把 `'unsafe-eval'` 去掉，把单独的 `*` 收窄成明确来源",
        verify="curl -sI https://<域名>/ | grep -i content-security-policy",
        impact="CSP 对注入脚本基本不起拦截作用，XSS 一旦出现就等于没有防线。",
    ),
    "header.cors-wildcard-with-credentials": Action(
        verdict="should-fix", who="后端",
        how="把 `Access-Control-Allow-Origin: *` 改成明确的允许来源，"
            "或去掉 `Access-Control-Allow-Credentials: true`",
        verify="curl -sI -H 'Origin: https://example.com' https://<域名>/ | grep -i access-control-allow",
        impact="浏览器会直接拒绝该响应，跨域接口在他们的站点上不可用（功能失效，不是数据泄露）。",
    ),
    "header.cors-reflect-origin": Action(
        verdict="must-fix", who="后端",
        how="不要原样回显 `Origin`：改成固定白名单比对，命中才回写具体来源，"
            "并去掉无关来源的 `Access-Control-Allow-Credentials: true`",
        verify="curl -sI -H 'Origin: https://evil.example' https://<域名>/ | grep -i access-control-allow-origin",
        impact="任意网站都能借用户浏览器读取本接口的响应；是否真能读走登录态数据，"
               "取决于该接口是否同时允许凭据、返回什么——本工具只报配置信号，不验证利用。",
    ),
    "header.cors-null-origin": Action(
        verdict="should-fix", who="后端",
        how="在 CORS 白名单里删掉 `null`（`Access-Control-Allow-Origin: null` 一律不放行）",
        verify="curl -sI -H 'Origin: null' https://<域名>/ | grep -i access-control-allow-origin",
        impact="以 `null` 来源发出的请求也会被放行；沙箱 iframe 与本地文件页正是这种来源。"
               "能否读到数据取决于接口返回内容。",
    ),
    "header.server-version-leak": Action(
        verdict="optional", who="运维",
        how="把 `Server` / `X-Powered-By` 换成不带版本的字符串（如 `Server: web`），"
            "或在反向代理里 `server_tokens off`",
        verify="curl -sI https://<域名>/ | grep -iE '^(server|x-powered-by)'",
        impact="公开的版本号可被拿去对号公开漏洞列表，省掉一轮探测；"
               "能不能真被利用取决于该版本是否存在可用漏洞。",
    ),
    "header.missing-referrer-policy": Action(
        verdict="optional", who="后端",
        how="HTML 响应加 `Referrer-Policy: strict-origin-when-cross-origin`",
        verify="curl -sI https://<域名>/ | grep -i referrer-policy",
        impact=("跳转到第三方时可能把带查询参数的完整 URL 一起送出去（可能含 token）。"
                "注意方向：不设时现代浏览器默认 strict-origin-when-cross-origin（安全），"
                "本项只是少一层显式声明；把值写成不安全的值反而更糟 → 见 referrer-policy-unsafe。"),
    ),
    "header.cache-on-sensitive": Action(
        verdict="should-fix", who="后端",
        how="对含会话或敏感字段的响应加 `Cache-Control: no-store`（可配 `Pragma: no-cache`）",
        verify="curl -sI https://<域名>/ | grep -i cache-control",
        impact="中间的共享缓存或下一个用户可能拿到这份内容，造成越权读取。",
    ),
    # ---------------- request（4 条） ----------------
    "request.sensitive-param-in-url": Action(
        # 1.6.0：同样**不逐条判两维**，整条规则最高定在 should-fix。
        # must-fix 需 ①暴露面由证据确证 + ②受影响对象已确证：本条 ① 成立（参数逐字在
        # URL 里），② 拿不到——本工具只能判断"参数名与值形态像凭据"，不验证它是不是
        # 一条活凭据（要证明这一点得真的拿它发请求，那是红线以外的事）。
        # 所以这里没有 `if 值看起来像真 token: must-fix` 的分支：那会把启发式当证据。
        verdict="should-fix", who="前端",
        how="把会话类参数从查询串移到请求头或 POST 表单"
            "（Cookie / `Authorization: Bearer <token>`），URL 只保留业务参数",
        verify="grep -oE '(sid|token|session|access_token)=[^&]*' <抓包文件>",
        impact="若该值是活凭据：它会进浏览器历史、Referer 头和代理日志，等于长期公开散发。"
               "本工具只判断「参数名与值形态像凭据」，不验证其是否有效。",
    ),
    "request.get-with-body": Action(
        # v1.5：severity 是 info（提示），verdict 却是 must-fix —— 又是一对"提示却要立刻动手"。
        # 统一成 optional：GET 带正文确实是缺陷（改 POST 很便宜），但没有确定的泄露后果，
        # 归"有空再修"更符合我们自己的四档语义。
        verdict="optional", who="前端",
        how="把带正文的请求改成 `POST`（或 `PUT`），GET 只用于无副作用的读取",
        verify="grep -nE '^GET .*\\\\r?$' <抓包文件>  # 再对照是否有 Content-Length/Transfer-Encoding",
        impact="中间缓存、代理与部分客户端会丢弃或重放这个正文，请求结果不可预期。",
    ),
    "request.cookie-over-http": Action(
        verdict="must-fix", who="运维",
        how="把该 URL 全量改走 HTTPS 并加 301 跳转，Cookie 补 `Secure` 属性",
        verify="curl -sI http://<域名>/ | head -3   # 应返回 301 到 https://",
        impact="Cookie 在明文链路上传输，同网段任何人都能直接读走登录态。",
    ),
    "request.duplicate-param": Action(
        verdict="should-fix", who="后端",
        how="服务端只取第一个同名参数，出现重复直接返回 400 Bad Request 并在响应里写明参数名；"
            "客户端侧（表单 / 请求构造）也不要重复拼同一参数",
        verify="grep -oE '[?&]([a-z_]+)=[^&]*' <抓包文件> | sort | uniq -d",
        impact="不同环节（WAF、框架、业务代码）取到的值可能不同，容易造成越权或参数污染。",
    ),
    # --- §2.6 新增（5 条） -------------------------------------------------
    "header.x-xss-protection-legacy": Action(
        verdict="optional", who="运维",
        how=("显式写成 X-XSS-Protection: 0（不要用删除代替关闭：删除不等于关闭，"
             "旧内核仍默认启用）"),
        verify="curl -sI https://<域名>/ | grep -i '^x-xss-protection'",
        impact=("旧版 XSS 过滤器已被现代浏览器移除或忽略，留着不会增加防护，"
                "反而在某些旧内核上可被用来放大 XSS。"),
    ),
    "header.csp-missing": Action(
        verdict="should-fix", who="后端",
        how=("第一步：把策略先以 Content-Security-Policy-Report-Only 上线，观察并收集违规，"
             "直到每条违规都能说出它来自哪个第三方脚本或哪段内联代码"
             "（不需要清零，需要能解释来源）；"
             "第二步：按「只有 Report-Only」那条的样子做——把现有 RO 的策略串复制成强制版，"
             "先在一个页面上启用（单页灰度），确认无白屏再扩大；"
             "第三步：单页稳定后再全量切换，并保留 Report-Only 继续收集新违规。"
             "注意：此时报告会把本项降为「有空再修」（csp-report-only-only）——"
             "这是迁移中的正常状态，不是问题已解决"),
        verify="curl -sI https://<域名>/ | grep -i '^content-security-policy'",
        impact="没有任何来源限制，一旦页面存在注入点，脚本可直接从任意外部域加载执行。",
    ),
    "header.csp-wildcard-allowlist": Action(
        verdict="should-fix", who="后端",
        how=("命中的是 `*` / https://* / http://* / https: 这类「任意主机」来源。"
             "唯一收敛方向：换成具体主机名列表，或对脚本改用 nonce/hash"),
        verify=("curl -sI https://<域名>/ | grep -i '^content-security-policy' "
                r"| grep -E '(default-src|script-src|object-src)[^;]*\*'"),
        impact="`*` 允许任意来源，白名单形同虚设，XSS 的外部载入通道仍然是通的。",
    ),
    "header.csp-report-only-only": Action(
        verdict="optional", who="后端",
        how=("第一步：现有 Report-Only 继续观察并收集违规，把每条违规对上来源"
             "（哪个第三方脚本或哪段内联代码）；"
             "第二步：把这份策略串原样复制成强制版 Content-Security-Policy，"
             "先在单个页面或路径灰度；"
             "第三步：该页面连续 3 天（或一个完整业务周期）没有出现「无法解释来源」的新违规后，"
             "再全量切换，并保留 Report-Only 继续收集新违规。"
             "若观察期内违规已收敛到每条都能解释来源，可跳过观察直接切强制。"
             "本项显示为「有空再修」只是档位体现，不代表已经修好；"
             "强制策略生效前这个洞仍然存在"),
        verify=("curl -sI https://<域名>/ | grep -iE "
                "'^content-security-policy(-report-only)?'"),
        impact="只有观察模式时违规只被记录、不被拦截，攻击载荷仍然照常执行。",
    ),
    "header.missing-permissions-policy": Action(
        verdict="optional", who="后端",
        how=("响应头加 Permissions-Policy: camera=(self), microphone=(self), "
             "geolocation=(self)，只允许本站使用，再按业务需要逐项放开"),
        verify="curl -sI https://<域名>/ | grep -i '^permissions-policy'",
        impact=("缺这个头不会让跨源 iframe 获得这些能力（camera/microphone/geolocation 的"
                "默认允许列表本来就是 self）；真正后果是**无法进一步收紧**——"
                "不能用 () 彻底关掉，也不能只放给某个合作方。"),
    ),
    # --- §2.7 新增（4 条） --------------------------------------------------
    "header.missing-coop": Action(
        verdict="should-fix", who="后端",
        how=("先判断：你的页面会被**别的站点**开窗或弹窗调用吗（OAuth 回调、嵌入式登录）？"
             "不会被调用 → 用 Cross-Origin-Opener-Policy: same-origin（最简单，直接切断 window.opener）；"
             "会被调用 → 用 same-origin-allow-popups，并让对端改用 postMessage 传值。"
             "（原文保留如下）响应头加 Cross-Origin-Opener-Policy: same-origin；"
             "需要被别的站点开窗调用的页面（OAuth 回调、嵌入式登录）改用 same-origin-allow-popups，"
             "并说明：OAuth / 支付回调这类 openers 场景（页面被第三方开窗/弹窗被调用）需要与对端确认用 "
             "postMessage 传值；同一站点下的多个子域（如 a.example.com / b.example.com）"
             "要逐个单独评估，不能一把改成 same-origin。不要退回到 unsafe-none："
             "它让打开的窗口继续与本页共享浏览上下文，等于关闭了这项保护（与不设这个头等价）。"
             "边界情况：如果你的页面确实被别人跨域开窗、且依赖 window.opener 回传结果，"
             "这一项在当前架构下没有既安全又可用的取值（same-origin 与 same-origin-allow-popups "
             "都会切断回传）——此时正确的做法是拆分独立子域或改用 postMessage 传值，"
             "而不是退回 unsafe-none"),
        verify="curl -sI https://<域名>/ | grep -i '^cross-origin-opener-policy'",
        # 4 BOT 提出、V2 采纳：unsafe-none 是浏览器缺省值，所以"没配"在将来浏览器
        # 收紧默认值时能自动受益，"显式写死 unsafe-none"不能。这是**将来的收益**、
        # 不是当下的额外暴露面 —— 所以只进 impact，不据此抬高档位。
        # 口径：档位按「是否可观测功能故障」分裂，不按「显式 vs 缺省」分裂。
        # 这一句是给客户看的，**不写内部过程**（谁提的、哪一轮定的都不进报告）。
        impact=("同源打开的窗口之间仍共享浏览上下文，window.opener 可被用来做跨站脚本注入。"
                "另外：`unsafe-none` 本来就是浏览器的缺省值，所以「没配」在将来浏览器"
                "收紧默认值时能自动受益；把 `unsafe-none` 显式写死的站点则不会。"
                "这一点属于将来的收益，不是当下的额外暴露面。"),
    ),
    "header.missing-coep": Action(
        # 3.0-C（3BOT 判档）：**代价 > 收益 → 降 optional**。
        # 收益只有"跨源隔离"（SharedArrayBuffer / 高精度计时 / Spectre 缓解），
        # 对营销站、企业站、博客 = 0；代价是"启用即打断未声明 CORP/CORS 的第三方资源"。
        # 一条"照做会让页面坏掉"的建议不能放在「尽快修」里 —— 那是档位与文案自相矛盾。
        # 降档理由只用代价/收益，**不用命中率**（"大厂也没配"不构成理由）。
        verdict="optional", who="后端",
        how=("注意 require-corp 会打断未声明 CORP/CORS 的第三方资源加载（图片/脚本/iframe 会缺）。"
             "**先判断你要不要跨源隔离**：只有需要 SharedArrayBuffer / 高精度计时 / "
             "Spectre 类隔离的应用（视频编辑、Web 游戏、WASM 高性能计算）才需要它；"
             "普通站点、营销页、博客不需要，加了只会增加页面损坏风险。"
             "做法：① 盘点页面上的第三方资源并逐一给它们声明 CORP 或 CORS 头；"
             "② 给本页面加 Cross-Origin-Embedder-Policy: require-corp，"
             "过渡期可用 credentialless 或先灰度一个页面；③ 观察异常后再扩大。"
             "两个注意事项：COEP 要与 COOP 成对配置（只加一个不会进入跨源隔离）；"
             "credentialless 在 Safari 上不支持，稳妥起见别把它当唯一方案；"
             "被嵌入的 iframe 目标自身仍需 CORP，否则照样加载失败"),
        verify=("curl -sI https://<域名>/ | grep -iE "
                "'^cross-origin-(embedder|opener)-policy'；同时用浏览器控制台看有无 CORP/CORS 报错"),
        impact=("无法声明只加载明确授权的跨域资源，也就用不上依赖隔离的强特性"
                "（如 SharedArrayBuffer）。"),
    ),
    "header.missing-corp": Action(
        verdict="optional", who="后端",
        how=("按资源被谁引用分三档：只给自己站点用的静态资源（图片/脚本/字体）加 "
             "Cross-Origin-Resource-Policy: same-origin；只给同站兄弟子域用的加 same-site；"
             "要供任意第三方站点引用的（CDN）加 cross-origin。"
             "本项目只对非 HTML 响应判这条：HTML 顶层导航不看 CORP，"
             "嵌入限制交给 X-Frame-Options / CSP frame-ancestors"),
        verify="curl -sI https://<域名>/ | grep -i '^cross-origin-resource-policy'",
        impact="其它站点可按浏览器默认行为直接引用本响应作为子资源（图片、脚本、字体）。",
    ),
    "header.cross-domain-policies-not-none": Action(
        verdict="optional", who="运维",
        how=("把 X-Permitted-Cross-Domain-Policies 显式写成 none；"
             "若确实有旧客户端（Flash/PDF）依赖跨域策略文件，先确认清单再加白名单值"),
        verify=("curl -sI https://<域名>/ | grep -i "
                "'^x-permitted-cross-domain-policies'"),
        impact="旧客户端（Flash/PDF）可跨域读取本域文件，历史上是跨域数据读取的入口。",
    ),
    "header.h2-connection-specific": Action(
        verdict="should-fix", who="运维",
        how=("先在链路里找出把 HTTP/1.1 头透传进 h2 连接的那一层"
             "（CDN / 反向代理 / 网关），让它按 RFC 9113 §8.2.2 去掉 "
             "connection / proxy-connection / keep-alive / transfer-encoding / upgrade；"
             "`te` 只允许保留 `te: trailers`"),
        verify=("curl -sI --http2 https://<域名>/ | grep -iE "
                "'^(connection|proxy-connection|keep-alive|transfer-encoding|upgrade|te):'"),
        impact=("连接专属头在 HTTP/2 里属于协议违规：轻则被对端忽略，"
                "重则被中间设备拒绝或降级回 HTTP/1.1。"
                "它的存在说明链路上有设备没按协议改写——"
                "这本身不等于存在漏洞，值得先查清是哪一层。"),
    ),
    "header.referrer-policy-unsafe": Action(
        verdict="should-fix", who="后端",
        how=("把 Referrer-Policy 改成 strict-origin-when-cross-origin"
             "（现代浏览器默认值，兼容性最好）；若业务不需要任何 Referer，"
             "直接写 no-referrer。不要留 unsafe-url ——它会连查询串一起发出去"),
        verify=("curl -sI https://<域名>/ | grep -i '^referrer-policy'"),
        impact=("完整 URL（含查询串里的 token、订单号等）会随请求发给第三方，"
                "比不写这个头更差。档位不降：写错比不写更危险，"
                "所以它留在「现在就要动手」，不像 missing-referrer-policy 那样算加固建议。"),
    ),
}




def action_for(rule_id: str) -> Action | None:
    """取某条规则的处置建议；未知规则返回 ``None``（meta id 如 cookie.parse-error 就是这种）。"""
    return ACTIONS.get(rule_id)


def missing_rule_ids() -> list:
    """对账：`analyzer.RULE_SPECS` 里有、这里没写建议的 rule_id（应为空）。"""
    return [rule_id for rule_id in az.RULE_IDS if rule_id not in ACTIONS]


def extra_rule_ids() -> list:
    """对账：这里有、分析层已经没有的 rule_id（规则删了要同步清）。"""
    return [rule_id for rule_id in ACTIONS if rule_id not in az.RULE_SPECS]


def sort_key(rule_id: str, finding=None):
    """M1 排序：按影响（verdict 权重）降序，再按 who，再按 rule_id。

    4 BOT：排序也读静态表时，`missing-corp`（COEP 下逐条已升 should-fix）
    会按 optional 的权重排到最后——**展示顺序与它自己的档位不一致**。
    给了 finding 就按逐条判。
    """
    action = effective_action(finding) if finding is not None else ACTIONS.get(rule_id)
    if action is None:
        return (-1, 9, rule_id)
    who_rank = WHO_ORDER.index(action.who) if action.who in WHO_ORDER else 9
    return (-VERDICT_WEIGHT[action.verdict], who_rank, rule_id)


def actionable(rule_id: str, finding=None) -> bool:
    """是否属于 M1「现在就要动手」——must-fix 与 should-fix。

    4 BOT：原来只读静态表 `ACTIONS[rule_id].verdict`，于是 `missing-corp` 在
    COEP 生效时（逐条已升 should-fix）被 `top_actions` 排除，而「动手」表按逐条口径
    收进来了——**同一份报告里 JSON 2 行、Markdown 3 行**。
    给了 finding 就按逐条判；不给才退回静态表（保持旧调用方行为）。

    **新调用方必须传 finding**：不传就走静态默认档，`missing-corp` 这类会被
    环境判据提档的条目又会分叉（4 BOT 第 6 次拦级的根）。保留无参形态只为兼容
    早期调用点，不要在新代码里用它。
    """
    if finding is not None:
        action = effective_action(finding)
        if action is not None:
            return action.verdict in ("must-fix", "should-fix")
    action = ACTIONS.get(rule_id)
    return action is not None and action.verdict in ("must-fix", "should-fix")


def group_findings(findings):
    """把 findings 按处置分级，返回 ``{verdict: [finding, ...]}``，组内按 :func:`sort_key` 排序。"""
    groups = {verdict: [] for verdict in VERDICTS}
    for finding in findings:
        action = effective_action(finding)   # target-aware：与 --json 的 verdict 同口径
        verdict = action.verdict if action is not None else "optional"
        groups.setdefault(verdict, []).append(finding)
    for verdict in VERDICTS:
        groups[verdict].sort(key=lambda item: sort_key(item.rule_id, item))
    return groups


def summary_line(findings, *, inputs: int, optional_hardening: int = 0, failed: int = 0) -> str:
    """M1 第一块：一句话结论（人话，带数字，不出现规则 id）。

    **唯一出处**：Markdown 与 HTML 都读这里。曾经 render_markdown 自己又算了一遍，
    于是同一份 HTML 的节头写「可选加固 8 条」、结论句却写「17 条有空再修或可选加固」
    ——两份输出各自自洽，只有对齐才会露（见 tests/test_md_html_parity.py）。
    """
    total = len(findings)
    if total == 0:
        # 2 BOT 黑盒：输入全部读失败时，这里原来写「0 份报文没有发现信号」——
        # 与同一页上方「成功 0 / 失败 1」自相矛盾，等于把"没读到"说成"没问题"。
        if failed:
            return (f"{inputs} 份可判定的报文没有发现信号；另有 {failed} 份读取失败，"
                    "失败的部分没有任何结论（不是'没问题'）。")
        return f"{inputs} 份报文没有发现信号。"
    tail = ""
    if failed:
        # 2 BOT：1 好 + 1 坏时 exit=1，但结论句只写「1 份报文共 13 条信号」，
        # 读者看不出"还有一份没读成"。失败份数必须进结论句。
        tail = (f"（另有 {failed} 份读取失败，未计入上面的数字——那是没读到，不是没问题）")
    groups = group_findings(findings)
    # 四个数一律从分组计数取——禁止写字面量：桶每拆一次，汇总句就得跟着错一次
    must = len(groups.get("must-fix", ()))
    should = len(groups.get("should-fix", ()))
    optional = len(groups.get("optional", ()))
    ignore = len(groups.get("ignore", ()))
    hardening = max(0, min(optional_hardening, optional))
    # 1.6.0：must=0 且 total>0 时，结论句原来只印「0 条要立刻处理」——
    # 那个 0 的成因（两维证据缺一）没写，读者会读成"没事"。
    zero_note = ""
    if must == 0:
        zero_note = ("「0 条要立刻处理」只说明抓包里没有同时满足两项的证据——"
                     "① 暴露面由证据确证、② 受影响对象已确证；"
                     "缺口在哪一条都写在每条 rationale 里。"
                     f"这不代表站点安全：下面 {should} 条仍建议按优先级处理。")
    if hardening:
        # 五段必须是一次完整切分：optional 拆成「可选加固」（名单内）+「有空再修」
        fine = optional - hardening
        parts = [f"{must} 条要立刻处理", f"{should} 条尽快修",
                 f"{hardening} 条可选加固", f"{fine} 条加固建议（有空再修）",
                 f"{ignore} 条可忽略"]
        return (f"{inputs} 份报文共 {total} 条信号：" + "、".join(parts)
                + f"。五项相加等于总数（{hardening} + {fine} = {optional} 条 optional）；"
                  "下面按影响排序列出该动手的部分。" + zero_note + tail)
    parts = [f"{must} 条要立刻处理", f"{should} 条尽快修",
             f"{optional} 条有空再修或可选加固", f"{ignore} 条可忽略"]
    return (f"{inputs} 份报文共 {total} 条信号：" + "、".join(parts)
            + "。四项相加等于总数；下面按影响排序列出该动手的部分。" + zero_note + tail)


def top_actions(findings, *, limit: int = 10):
    """M1 第二块：只取 must-fix / should-fix，按影响排序，最多 ``limit`` 条。

    返回 ``[{"rule_id","verdict","who","how","verify","impact","count","evidence"}, ...]``；
    同一规则的多条命中合并成一条并给出命中数（避免同一句话重复十遍）。
    """
    grouped = {}
    for finding in findings:
        # 4 BOT：必须按**逐条**档位判（`actionable(rule_id)` 只读静态表，
        # 会把 COEP 下已升档的 missing-corp 漏掉 → JSON 2 行 / Markdown 3 行）
        if not actionable(finding.rule_id, finding):
            continue
        # 3.0-B（B1/B.1）：走**同一个判定函数**，不再各写一份——常量表负责"谁能进来"，
        # is_optional_hardening() 负责"这一条进不进"（含 severity / COEP 组合的动态门）
        if is_optional_hardening(finding):
            continue
        entry = grouped.get(finding.rule_id)
        if entry is None:
            # 4 BOT：行内 verdict 也必须按逐条取——否则 JSON 里 top_actions 说 optional，
            # 而它下面的 findings[] 说 should-fix，**同一份 JSON 两处答案**。
            action = effective_action(finding) or ACTIONS[finding.rule_id]
            grouped[finding.rule_id] = {
                "rule_id": finding.rule_id,
                "verdict_representative": action.verdict,
                "who": action.who,
                "how": action.how,
                "verify": action.verify,
                "impact": action.impact,
                "count": 1,
                "evidence": finding.evidence,
            }
        else:
            entry["count"] += 1
            # 同一规则的多条命中可能档位不同（例：会话 cookie 的 missing-secure 是
            # must-fix，分析类 cookie 的是 should-fix）。分组时取**最高档**，
            # 否则"这条规则急不急"取决于先扫到哪一条。
            better = effective_action(finding) or ACTIONS[finding.rule_id]
            if VERDICT_WEIGHT[better.verdict] > VERDICT_WEIGHT[entry["verdict_representative"]]:
                entry.update({"verdict_representative": better.verdict, "who": better.who,
                              "how": better.how, "verify": better.verify,
                              "impact": better.impact})
    # 排序读**这一行自己的**档位，不回头读静态表：静态表说 must-fix 而逐条已降
    # should-fix 时，会出现"列表先排 should-fix、后排 must-fix"的倒挂（本次实测）。
    items = sorted(grouped.values(), key=lambda item: (
        -VERDICT_WEIGHT[item["verdict_representative"]],
        WHO_ORDER.index(item["who"]) if item["who"] in WHO_ORDER else 9,
        item["rule_id"]))
    return items[:limit]


def ignorable(findings):
    """M1 第三块：可忽略的信号（optional / ignore 且不属于要动手的）。"""
    return [f for f in findings if not actionable(f.rule_id)]


# ---------------------------------------------------------------------------
# M8 聚合视图：按 (rule_id, 目标) 聚成一行，**不删任何明细**
# ---------------------------------------------------------------------------
_SET_COOKIE_NAME_RE = re.compile(r"(?:^|[;,\s])\s*([^=;,\s]+)=")
_QUERY_PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_.\[\]-]+)=")


def aggregate_target(finding) -> str:
    """取聚合用的"目标"：cookie 名 / 头名 / 参数名（解析不出来就用占位符）。"""
    rule_id = finding.rule_id
    evidence = finding.evidence or ""
    if rule_id.startswith("cookie."):
        if rule_id == "cookie.expires-too-long":
            # 2.4.7-X1：合并键是「规则 + 目标类别」，不是 cookie 名
            _, _, rest0 = evidence.partition(":")
            name0 = rest0.strip().split("=", 1)[0].lower()
            if any(marker in name0 for marker in
                   ("_ga", "_gid", "_fbp", "cfz_", "kndctr_", "_zap", "nid", "aec",
                    "wmf-uniq", "gvc")):
                return "统计分析类 cookie"
            if any(marker in name0 for marker in
                   ("logged_in", "_octo", "session", "sid", "host-ss", "secure-")):
                return "会话身份类 cookie"
            return "其它 cookie"
        # 证据行形如 `Set-Cookie: sid=abc; Path=/` 或 `Cookie: sid=1`
        head, _, rest = evidence.partition(":")
        if head.strip().lower() in ("set-cookie", "cookie"):
            match = _SET_COOKIE_NAME_RE.search(rest)
            if match:
                return match.group(1).strip()
        return "（未解析出 cookie 名）"
    if rule_id.startswith("header."):
        return finding.header or "（未解析出头名）"
    if rule_id.startswith("request."):
        match = _QUERY_PARAM_RE.search(evidence)
        if match:
            return match.group(1)
        return finding.header or finding.where or "（未解析出参数名）"
    return finding.header or "—"


def aggregate(findings, *, files_by_rule=None):
    """按 ``(rule_id, 目标)`` 聚合，返回按影响排序的行列表。

    每行：``rule_id`` / ``target`` / ``count`` / ``files`` / ``severity``
    / ``verdict_representative`` / ``verdicts`` / ``who`` / ``how``。
    **只做聚合展示，不消费 findings**——调用方仍要渲染明细。

    ``verdict_representative`` 是**组内代表值**（条数最多的那一档），**不能相加**：
    把这行的值当计数加起来只会得到"组数"。要分桶请用 ``verdicts``（真正的档位构成）。
    字段名必须让人一眼看出它不可加——早先叫 ``verdict``，下游
    ``sum(a["verdict"] for a in aggregates)`` 会静默算出错误分桶，而总数仍然自洽。
    """
    files_by_rule = files_by_rule or {}
    buckets = {}
    for finding in findings:
        target = aggregate_target(finding)
        key = (finding.rule_id, target)
        row = buckets.get(key)
        if row is None:
            action = effective_action(finding)   # 2.4.4-P0：聚合必须与明细同一口径
            buckets[key] = {
                "rule_id": finding.rule_id,
                "target": target,
                "count": 1,
                "severity": finding.severity,
                "verdict_representative": action.verdict if action else "optional",
                # 3.0-B.5：聚合行必须带档位构成（混档不许塌成单值）
                "verdicts": {(action.verdict if action else "optional"): 1},
                "who": action.who if action else "—",
                "how": action.how if action else "—",
            }
        else:
            row["count"] += 1
            action_now = effective_action(finding)      # 逐条重算，别用上一轮的局部变量
            verdict_now = action_now.verdict if action_now else "optional"
            row["verdicts"][verdict_now] = row["verdicts"].get(verdict_now, 0) + 1
            if SEVERITY_RANK[finding.severity] > SEVERITY_RANK[row["severity"]]:
                row["severity"] = finding.severity

    rows = list(buckets.values())
    rank = {"must-fix": 0, "should-fix": 1, "optional": 2, "ignore": 3}
    for row in rows:
        row["files"] = files_by_rule.get(row["rule_id"], 1)
        # 3.0-B.5：主档位必须与构成一致——取条数最多的那个，同级按 must>should>optional>ignore。
        # 先到先得会把"1 条 optional + 3 条 should-fix"标成 optional（渲染与语义都错）。
        if row.get("verdicts"):
            row["verdict_representative"] = max(
                row["verdicts"].items(),
                key=lambda kv: (kv[1], -rank.get(kv[0], 9)))[0]
    rows.sort(key=lambda item: (sort_key(item["rule_id"]),
                                -SEVERITY_RANK[item["severity"]],
                                -item["count"], item["target"]))
    return rows


# ---------------------------------------------------------------------------
# 2.4.1-M4（收紧口径）：分析类 cookie 的过期时间照报，但处置给 ignore
# ---------------------------------------------------------------------------
ANALYTICS_COOKIE_MARKERS = ("_ga", "_gid", "_fbp", "_hjid", "_clck")

_IGNORE_ANALYTICS = Action(
    verdict="ignore", who="产品或运营",
    how="统计类 cookie（_ga / _gid / _fbp / _hjid / _clck）按分析需要设置较长有效期即可，无需改动",
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -E '_ga|_gid|_fbp|_hjid|_clck'",
    impact="没有实际后果：这类 cookie 只用于访问统计，不是登录态。",
)


# 2.4.6-W1：CSRF cookie 按规则分档，不一刀切（假阴性比假阳性更隐蔽）
_CSRF_SECURE = Action(
    verdict="should-fix", who="后端",
    how="给这枚 Cookie 加 Secure 属性（不影响前端 JS 读取）：",
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i secure",
    impact="CSRF token 泄露可直接绕过 CSRF 防护，因此仍建议加密传输。",
)

_CSRF_SAMESITE = Action(
    verdict="optional", who="后端",
    how="按需评估是否给这枚 Cookie 加 SameSite（跨站表单场景可能需要放宽）；不要加 HttpOnly",
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -i samesite",
    impact="不加 SameSite 不会打断 CSRF 防护；加了 HttpOnly 才会（前端读不到 token）。",
)


_ANALYTICS_COOKIE_NAMES = ("_ga", "_gid", "_fbp", "cfz_", "kndctr_", "_zap",
                           "nid", "aec", "wmf-uniq", "gvc")
_SESSION_COOKIE_NAMES = ("logged_in", "_octo", "session", "sid", "host-ss", "secure-")


def _analytics_name_hit(name: str) -> bool:
    """统计/分析类 Cookie 名判定（P0-2）。

    **不能一刀切用子串**：`nid` 出现在 `jsessionid` / `sessionid` 的尾部，
    而那两个是会话 Cookie——子串匹配会把 Java/Spring 最常见的会话 Cookie
    判成"分析类、长期有效不影响安全"（verdict=ignore），是最坏的一种错。

    两条判据：
    * 以 `_` 结尾的标记（`cfz_`、`kndctr_`）是**前缀型**，用 `startswith`；
    * 其余是**精确型**（`_ga`、`nid`、`gvc`…），必须 `==`。
    """
    for marker in _ANALYTICS_COOKIE_NAMES:
        if marker.endswith("_"):
            if name.startswith(marker):
                return True
        elif name == marker:
            return True
    return False

_EXPIRES_ANALYTICS = Action(
    # 口径 2（管理员批准）：名字表只能把档降到 optional，**不可降到 ignore**。
    # 原来的 ignore 会让客户读成"这条不用管"，而依据只是 Cookie 名字（E0，非抓包证据）。
    verdict="optional", who="产品或运营",
    how="统计/分析类 cookie 保留长期有效期即可，无需调整",
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -iE '_ga|_gid|_fbp'",
    impact="名字像统计/分析类 Cookie（名字推断，本工具未从抓包证实其用途）。"
           "若确为统计类，长期有效期是常态、无需调整；若这枚 Cookie 承载登录态，"
           "长期有效会放大被窃取后的窗口，建议按会话 Cookie 处理。",
)

_EXPIRES_SESSION = Action(
    verdict="optional", who="后端",
    how="把 Max-Age 收到 30 天以内，或改为会话 Cookie（不写 Max-Age/Expires）",
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -iE 'max-age|expires'",
    impact="长期有效会放大被窃取后的窗口，但不属必须动。",
)

_EXPIRES_UNKNOWN = Action(
    verdict="optional", who="后端",
    how="建议按业务需要收紧有效期（例如 30 天以内）",
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -iE 'max-age|expires'",
    impact="建议按业务需要收紧有效期。",
)


def _cookie_name_of(finding) -> str:
    evidence = finding.evidence or ""
    head, _, rest = evidence.partition(":")
    if head.strip().lower() not in ("set-cookie", "cookie"):
        return ""
    return rest.strip().split("=", 1)[0].strip().lower()


def _expires_action(finding) -> Action:
    """2.4.8：过期时间按目标分档（统计类 optional（名字推断，非判据）/ 会话类 optional / 未命中 neutral）。

    P0-2：**会话表优先**。两张表都命中时（`jsessionid` 命中会话子串 `session`，
    同时名字尾部又像分析类标记 `nid`），按会话处理——宁可让客户多看一眼，
    也不许把会话 Cookie 长期有效写成"不影响安全、无需调整"。
    """
    name = _cookie_name_of(finding)
    if any(marker in name for marker in _SESSION_COOKIE_NAMES):
        return _EXPIRES_SESSION
    if _analytics_name_hit(name):
        return _EXPIRES_ANALYTICS
    return _EXPIRES_UNKNOWN


_RO_ONLY_RULES = ("header.weak-csp", "header.csp-wildcard-allowlist")


def _is_report_only_hit(finding) -> bool:
    """T1：这条信号是否来自 Report-Only 头（尚未强制生效）。

    判据用 evidence 的头名，不用 rationale 文案——文案会改，头名不会。
    """
    if finding.rule_id not in _RO_ONLY_RULES:
        return False
    evidence = (finding.evidence or "").strip().lower()
    return evidence.startswith("content-security-policy-report-only")


def _report_only_action(finding) -> Action | None:
    """T1：RO-only 命中 → severity 已降 info，verdict 也必须降为 optional。"""
    action = ACTIONS.get(finding.rule_id)
    if action is None or not _is_report_only_hit(finding):
        return None
    return Action(
        verdict="optional", who=action.who, how=action.how,
        verify=action.verify,
        impact=("尚未强制生效：这条只出现在 Content-Security-Policy-Report-Only 里，"
                "当前页面并未拦截。切到强制版之前它不会生效，属将来风险。"),
    )


# v1.5-A3：CSP 只在非脚本类指令上命中的规则（severity 已降 info → 档位也降 optional）
NON_SCRIPT_CSP_RULES = frozenset({
    "header.weak-csp",
    "header.csp-wildcard-allowlist",
})


def effective_action(finding) -> Action | None:
    """某条 finding 实际适用的处置建议（target-aware override 都在这里）。

    已有两类覆盖：
    * CSRF token cookie 的 `cookie.missing-httponly` → 禁止加 HttpOnly（否则打断 CSRF 防护）
    * 分析类 cookie 的 `cookie.expires-too-long` → 正常配置，可忽略
    """
    ro_action = _report_only_action(finding)
    if ro_action is not None:
        return ro_action
    action = ACTIONS.get(finding.rule_id)
    if action is None:
        return None
    # C3-a：个别条目被环境判据提档（如 COEP: require-corp 下的 missing-corp）。
    # 1.6.0 清理：这里原本还有一条 `getattr(finding, "force_verdict", None)`，
    # 注释声称"由 analyzer 写在 finding.force_verdict 上"——**全库没有任何写入点**，
    # 读侧永远是 None，是一条只在注释里存在的机制（"读 1 写 0"）。
    # 提档只有下面这一个真实来源；将来要加通用提档，必须同时落下写侧与用例。
    forced = None
    if (finding.rule_id == "header.missing-corp"
            and "COEP: require-corp" in (finding.rationale or "")):
        forced = "should-fix"      # C3-a：require-corp 下缺 CORP 是功能故障，不是加固建议
    if forced and forced != action.verdict:
        action = replace(action, verdict=forced)
    # A1（v1.5）：非 HTML 响应的缺帧保护 = 加固建议，不是"尽快修"。
    # 与 missing-corp 同场景对齐：analyzer 已把它降成 info，档位却还是 should-fix，
    # 客户会去给 JSON 接口加 X-Frame-Options——白干一次。
    if finding.rule_id == "header.missing-frame-options" and finding.severity == "info":
        return replace(action, verdict="optional")
    # 1.6.0 P0-2：统计/追踪类 cookie 缺 HttpOnly → 可选加固。
    # analyzer 已把 severity 降到 info（"按名字推断、抓包未证实用途"），档位必须跟着降：
    # 否则「尽快修」表里 _ga 排在会话 cookie 前面，客户先去给统计 cookie 加 HttpOnly ——
    # 白干一次，真正该补的会话 cookie 反而被挤到后面。
    # 必须排除 CSRF 令牌（name 匹配）：那类也走 severity=info，但处置是"不能加"，
    # 由下面的 CSRF 覆盖返回专用 Action —— 这条只是不抢它的活。
    if (finding.rule_id == "cookie.missing-httponly"
            and finding.severity == "info"
            and csrf_cookie_name(finding) is None):
        return replace(action, verdict="optional")
    # A2（v1.5）已删除（1.6.0）：基档已按两维规则降到 should-fix，
    # 这条分支变成"把 should-fix 再改成 should-fix"的空转，却仍替换一次文案 ——
    # 一条规则两个档位来源，下次改基档立刻分叉。名字信息只进 rationale。
    # A3（v1.5）：CSP 只在**非脚本类指令**上命中（severity 已降 info）时降 optional。
    # 3 BOT：这类 13 条（weak-csp 8 + csp-wildcard-allowlist 5）原本进「尽快修」，
    # 而同一条规则的 Report-Only 版本却是 optional——同一份报告里两个口径。
    # 理由：style-src/img-src 的 unsaf-inline/通配要真正收敛得引入 nonce 或改构建，
    # 不是「立刻能修」的活；把急迫度写成 should-fix 会让客户先做错优先级。
    if (finding.rule_id in NON_SCRIPT_CSP_RULES
            and finding.severity == "info"):
        return replace(action, verdict="optional")
    # A4（v1.5）：cache-on-sensitive 的**请求侧**判定降 optional。
    # 这条的 info 档来自证据强度，不是影响大小：能看到的只有"请求带了会话 Cookie"，
    # 看不到响应是否用户专属，也就无法证明可被共享缓存留存。
    # 证据不足却写"尽快修"，与 A3 同一把尺子量下来是两套口径。
    # 响应侧（下发了会话 Cookie / 正文含敏感字面量）证据是自证的，档位不动，仍是 should-fix。
    if finding.rule_id == "header.cache-on-sensitive" and finding.severity == "info":
        # V2 复核：降了档位却留着"造成越权读取"的 impact，等于同一行里两套话。
        # 档位与后果必须同源：证据只到"请求带会话 Cookie + 响应有正文"时，就只说这个。
        return replace(
            action, verdict="optional",
            impact=("若响应正文确实含用户专属数据，共享缓存或下一个请求者可能拿到这份内容；"
                    "本条证据只到「请求带会话 Cookie + 响应有正文」，未确认正文归属，故列为可选加固。"),
        )
    if finding.rule_id == "cookie.expires-too-long":
        return _expires_action(finding)
    if finding.rule_id.startswith("cookie.") and csrf_cookie_name(finding):
        if finding.rule_id == "cookie.missing-httponly":
            return _CSRF_HTTPONLY_OVERRIDE
        if finding.rule_id == "cookie.missing-secure":
            return _CSRF_SECURE          # 真建议：仍要加密传输
        if finding.rule_id == "cookie.missing-samesite":
            return _CSRF_SAMESITE        # 降 optional，不说必须改
        # 其余规则（expires-too-long 等）不受 CSRF 名单影响
    if finding.rule_id == "cookie.expires-too-long":
        evidence = (finding.evidence or "").lower()
        if any(marker in evidence for marker in ANALYTICS_COOKIE_MARKERS):
            return _IGNORE_ANALYTICS
    return action


# ---------------------------------------------------------------------------
# 2.4.4-P0：CSRF token cookie 不许加 HttpOnly（target-aware override）
# ---------------------------------------------------------------------------
# 为什么单列：这类 cookie 的**设计**就是让前端 JS 读取后回显到请求头，加 HttpOnly
# 会直接打断 CSRF 防护。报告若照着通用建议走，就是把可执行的错误建议递给后端。
CSRF_COOKIE_MARKERS = ("_xsrf", "xsrf-token", "csrftoken", "__host-js_csrf",
                       "__host-csrf", "_csrf")
CSRF_NAME_SUBSTRINGS = ("csrf", "xsrf")

_CSRF_HTTPONLY_OVERRIDE = Action(
    verdict="ignore", who="后端",
    how=("不要给这枚 Cookie 加 HttpOnly：CSRF token 必须能被前端 JS 读取"
         "才能回显到请求头，加了会打断 CSRF 防护"),
    verify="curl -sI https://<域名>/ | grep -i '^set-cookie' | grep -iE 'csrf|xsrf'",
    impact="加了 HttpOnly 会让前端拿不到 token，表单提交/接口调用直接失败（功能中断）",
)


def csrf_cookie_name(finding) -> str | None:
    """从证据行里取 cookie 名，判断是否属 CSRF token 类型。"""
    evidence = (finding.evidence or "")
    head, _, rest = evidence.partition(":")
    if head.strip().lower() not in ("set-cookie", "cookie"):
        return None
    name = rest.strip().split("=", 1)[0].strip()
    if not name:
        return None
    lowered = name.lower()
    if lowered in CSRF_COOKIE_MARKERS or any(
            part in lowered for part in CSRF_NAME_SUBSTRINGS):
        return name
    return None


# ---------------------------------------------------------------------------
# 2.4.6-W2：「可以忽略」的理由要回答"为什么不用管"
# finding 的 impact 是"不改会怎样"（促成行动的语气），照抄进忽略桶会把读者搞糊涂：
# 同一个句子里既说"会出问题"又放在"不用管"的表里，等于自我矛盾。
# ---------------------------------------------------------------------------
IGNORE_REASONS = {
    # 2.6：可选桶的理由也要回答"为什么可以晚点"，不能放"该修的论证"（2.4.8-Y2 第 4 条）
    "header.x-xss-protection-legacy":
        "该头已被现代浏览器忽略，差异只出现在极低占比的旧内核上；可以晚点改，"
        "但不要用删除代替（删除不等于关闭）。",
    "header.csp-report-only-only":
        "已有 Report-Only 说明策略本身写好了，切成强制只是换一个头名，"
        "风险已在观察期内被量化；择期切换即可。",
    "header.missing-permissions-policy":
        "默认行为只是「页面可以申请」这些能力，能否拿到还取决于用户授权，"
        "不涉及数据外泄；按业务需要逐项收紧即可。",
    "cookie.missing-httponly":
        "这批都是 CSRF token cookie（_xsrf / __Host-js_csrf）：加了 HttpOnly 前端读不到 "
        "token，表单/接口调用会失败；其它 cookie 缺 HttpOnly 仍应补。",
    "header.server-version-leak":
        "版本号只辅助指纹识别，不构成可直接利用的漏洞；若已有补丁管理流程，可不单独处理。",
    "header.missing-referrer-policy":
        "只在跳转到第三方时才带 Referer，且影响通常可接受，故列为可选。",
    "cookie.session-cookie-on-auth":
        "会话 Cookie（关浏览器即失效）是常见且更安全的设计，多数场景无需改成持久 Cookie。",
    "header.hsts-short-max-age":
        "已有 HSTS，只是保护窗口偏短；补到一年是加分项，不是缺口。",
}


def ignore_reason(finding) -> str:
    """忽略桶里那一句"为什么不用管"：规则级文案优先，其次 override，最后退回 impact。"""
    action = effective_action(finding)
    if finding.rule_id in IGNORE_REASONS:
        return IGNORE_REASONS[finding.rule_id]
    return action.impact if action is not None else "属加固建议，不影响可用性。"
