
"""CyberMate 分析层（阶段 2.3）：Cookie 属性 / 响应头安全项 / 请求侧信号。

定位声明（重要，先读再改）：
* 本模块**只产出信号**（:class:`Finding`），不下"该站存在 XX 漏洞"的结论。
  每条信号都必须能被人工复核：``evidence`` 是输入文本的**逐字子串**。
* 证据拿不到就进 :attr:`AnalysisReport.skipped`，**不报**。宁可漏报，不许凭猜报。
* 本层只吃 2.2 解析出来的结构（``HttpExchange`` / ``HttpMessage`` /
  ``HeaderMap`` / ``RequestTarget``），不重新解析报文、不联网、不装依赖。

边界声明：
* 「缺失类」信号（缺 HSTS / 缺 nosniff / 缺 Referrer-Policy 等）没有可引用的
  头行，证据取**该报文起始行原文**（``HTTP/1.1 200 OK``），理由写在 rationale 里：
  证据指向"我们在哪个报文的头块里没找到它"。这是唯一既能定位又可复核的选择。
* 判据严格按 `docs/2.3-规格.md` §3/§4，第一版 23 条规则，不自行扩张。
* 排序稳定：severity 降序 → rule_id 升序 → 生成顺序。同一输入两次分析结果完全相同
  （``now`` 只影响 ``Expires`` 判定，且只平移阈值，不进产物）。

模块入口：
    analyze(exchange, *, rules=None, https_hint=None) -> AnalysisReport
    python -m src.analyzer <file> [--json] [--min-severity ...] [--rules ...] [--https ...]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

try:                                    # 作为包导入：python -m src.analyzer
    from . import http_parser as hp
except ImportError:                     # 作为顶层模块导入：测试里 sys.path 注入 src/
    import http_parser as hp


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
# 严重度排序权重：high 最高，info 最低（排序与 --min-severity 都用它）
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}

# 导出/展示顺序：从高到低
SEVERITY_DISPLAY = ("high", "medium", "low", "info")

# §3.1 会话名判据：大小写不敏感，完整 cookie 名里的**子串**匹配
SESSION_NAME_TOKENS = ("sess", "sid", "token", "auth", "jwt", "login", "csrf")

# §3.2 HSTS 最短可接受 max-age：180 天
HSTS_MIN_MAX_AGE = 15552000

# §3.1 Cookie 有效期上限：1 年（秒）与 400 天
MAX_AGE_LIMIT = 31536000
EXPIRES_LIMIT = timedelta(days=400)

# 版本号模式（Server / X-Powered-By 泄露）
_VERSION_RE = re.compile(r"\d+\.\d+")

# HSTS 的 max-age 提取（允许引号）
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*\"?(\d+)", re.IGNORECASE)

# Cookie 名前缀（大小写敏感，RFC 6265bis §4.1.3）
SECURE_PREFIX = "__Secure-"
HOST_PREFIX = "__Host-"


# ---------------------------------------------------------------------------
# 数据模型（字段名与规格 §2 完全一致，两个 BOT 共用这份接口）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    """一条可复核的信号。``evidence`` 必须是输入文本的子串（铁律 §6）。"""

    rule_id: str
    severity: str
    category: str
    title: str
    evidence: str
    where: str
    header: str | None
    rationale: str
    refs: tuple[str, ...] = ()


@dataclass
class AnalysisReport:
    """一次分析的产物：信号 + 跳过项 + 计数。"""

    findings: list[Finding] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)

    # -- 导出 ---------------------------------------------------------------
    def to_dict(self) -> dict:
        """导出为可 JSON 序列化的 dict。

        ``skipped`` 保持 ``[(rule_id, 原因), ...]`` 形状（JSON 里即二元数组），
        ``counters`` 恒含四个 severity 键（没有时为 0），方便下游直接取键。
        """
        return {
            "findings": [
                {
                    "rule_id": finding.rule_id,
                    "severity": finding.severity,
                    "category": finding.category,
                    "title": finding.title,
                    "evidence": finding.evidence,
                    "where": finding.where,
                    "header": finding.header,
                    "rationale": finding.rationale,
                    "refs": list(finding.refs),
                }
                for finding in self.findings
            ],
            "skipped": [[rule_id, reason] for rule_id, reason in self.skipped],
            "counters": dict(self.counters),
        }

    def to_markdown(self) -> str:
        """人读摘要：计数 + 按严重度分组的信号 + 跳过清单。"""
        lines = ["# CyberMate 分析报告", ""]
        total = len(self.findings)
        summary = " / ".join(
            f"{severity} {self.counters.get(severity, 0)}"
            for severity in SEVERITY_DISPLAY
        )
        lines.append(f"- 信号总数：{total}（{summary}）")
        lines.append(f"- 跳过项：{len(self.skipped)}")
        lines.append("")
        lines.append("> 本报告只列信号，不下漏洞结论；每条 evidence 均可回到原始报文复核。")
        lines.append("")

        if not self.findings:
            lines.append("（无信号）")
            lines.append("")

        for severity in SEVERITY_DISPLAY:
            group = [f for f in self.findings if f.severity == severity]
            if not group:
                continue
            lines.append(f"## {severity}（{len(group)}）")
            lines.append("")
            for finding in group:
                lines.append(f"### `{finding.rule_id}` {finding.title}")
                lines.append(f"- where: {finding.where}")
                header_text = finding.header if finding.header is not None else "—"
                lines.append(f"- header: {header_text}")
                lines.append(f"- evidence: `{finding.evidence}`")
                lines.append(f"- 依据：{finding.rationale}")
                if finding.refs:
                    lines.append(f"- 参考：{', '.join(finding.refs)}")
                lines.append("")

        if self.skipped:
            lines.append("## 跳过项")
            lines.append("")
            for rule_id, reason in self.skipped:
                lines.append(f"- `{rule_id}`：{reason}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# 规则元数据（第一版 23 条，id → 元信息）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _RuleSpec:
    rule_id: str
    severity: str          # 默认严重度；动态规则在 emit 时覆盖
    category: str
    title: str
    refs: tuple[str, ...]


_RULE_SPECS = (
    # --- §3.1 Cookie（8 条） ------------------------------------------------
    _RuleSpec(
        "cookie.missing-httponly", "low", "cookie",
        "Set-Cookie 缺少 HttpOnly 属性",
        ("RFC 6265bis §4.1.3", "CWE-1004"),
    ),
    _RuleSpec(
        "cookie.missing-secure", "low", "cookie",
        "Set-Cookie 缺少 Secure 属性",
        ("RFC 6265bis §4.1.3", "CWE-614"),
    ),
    _RuleSpec(
        "cookie.missing-samesite", "low", "cookie",
        "Set-Cookie 缺少 SameSite 属性",
        ("RFC 6265bis §4.1.4", "CWE-1275"),
    ),
    _RuleSpec(
        "cookie.samesite-none-without-secure", "medium", "cookie",
        "SameSite=None 但缺少 Secure",
        ("RFC 6265bis §4.1.4", "CWE-1275"),
    ),
    _RuleSpec(
        "cookie.domain-too-wide", "high", "cookie",
        "Cookie Domain 过宽（单标签域）",
        ("RFC 6265bis §4.1.2.3", "CWE-1275"),
    ),
    _RuleSpec(
        "cookie.expires-too-long", "low", "cookie",
        "Cookie 有效期过长",
        ("RFC 6265bis §4.1.2.2", "OWASP WSTG-SESS-02"),
    ),
    _RuleSpec(
        "cookie.prefix-violation", "medium", "cookie",
        "Cookie 名称前缀约束被违反",
        ("RFC 6265bis §4.1.3", "CWE-1004"),
    ),
    _RuleSpec(
        "cookie.session-cookie-on-auth", "info", "cookie",
        "鉴权相关 Cookie 无持久化属性（会话 Cookie）",
        ("RFC 6265bis §4.1.2",),
    ),
    # --- §3.2 响应头安全项（11 条） -----------------------------------------
    _RuleSpec(
        "header.missing-hsts", "low", "response-header",
        "HTTPS 响应缺少 Strict-Transport-Security",
        ("RFC 6797 §6.1", "OWASP Secure Headers"),
    ),
    _RuleSpec(
        "header.hsts-short-max-age", "info", "response-header",
        "HSTS max-age 短于 180 天",
        ("RFC 6797 §6.1.1",),
    ),
    _RuleSpec(
        "header.missing-nosniff", "low", "response-header",
        "缺少 X-Content-Type-Options: nosniff",
        ("OWASP Secure Headers", "CWE-436"),
    ),
    _RuleSpec(
        "header.missing-frame-options", "medium", "response-header",
        "缺少有效帧保护（X-Frame-Options / CSP frame-ancestors）",
        ("OWASP Secure Headers", "CWE-1021"),
    ),
    _RuleSpec(
        "header.weak-csp", "medium", "response-header",
        "CSP 含弱指令（unsafe-inline / unsafe-eval / 单独 *）",
        ("CSP Level 3 §6.1", "CWE-79"),
    ),
    _RuleSpec(
        "header.cors-wildcard-with-credentials", "high", "response-header",
        "CORS 通配来源与凭据同时出现",
        ("Fetch Standard §3.2", "CWE-942"),
    ),
    _RuleSpec(
        "header.cors-reflect-origin", "high", "response-header",
        "CORS 反射请求 Origin 并放行凭据",
        ("Fetch Standard §3.2", "CWE-942"),
    ),
    _RuleSpec(
        "header.cors-null-origin", "medium", "response-header",
        "CORS 允许 null 来源",
        ("Fetch Standard §3.2", "CWE-942"),
    ),
    _RuleSpec(
        "header.server-version-leak", "info", "response-header",
        "Server / X-Powered-By 泄露版本号",
        ("OWASP WSTG-INFO-02",),
    ),
    _RuleSpec(
        "header.missing-referrer-policy", "info", "response-header",
        "缺少 Referrer-Policy",
        ("OWASP Secure Headers",),
    ),
    _RuleSpec(
        "header.cache-on-sensitive", "low", "response-header",
        "敏感响应缺少 Cache-Control: no-store",
        ("OWASP WSTG-ATHN-06", "CWE-525"),
    ),
    # --- §3.3 请求侧（4 条） -------------------------------------------------
    _RuleSpec(
        "request.sensitive-param-in-url", "medium", "request",
        "查询串携带会话类参数",
        ("OWASP WSTG-ATHN-05", "CWE-598"),
    ),
    _RuleSpec(
        "request.get-with-body", "info", "request",
        "GET/HEAD 请求带正文",
        ("RFC 9110 §9.3.1",),
    ),
    _RuleSpec(
        "request.cookie-over-http", "info", "request",
        "明文 HTTP 上传输 Cookie",
        ("OWASP WSTG-SESS-02", "CWE-319"),
    ),
    _RuleSpec(
        "request.duplicate-param", "info", "request",
        "同名查询参数重复且值不同",
        ("OWASP WSTG-INPV-04", "CWE-235"),
    ),
)

# rule_id -> spec；顺序即注册顺序（决定同严重度同规则内的生成顺序）
RULE_SPECS = {spec.rule_id: spec for spec in _RULE_SPECS}
RULE_IDS = tuple(spec.rule_id for spec in _RULE_SPECS)


# ---------------------------------------------------------------------------
# Cookie 解析（§4.4）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Cookie:
    """一条 Set-Cookie 的结构化视图（证据仍保留整行 ``raw_line``）。"""

    name: str
    value: str
    attributes: tuple[tuple[str, str | None], ...]   # 属性名小写；None = 裸属性
    raw_line: str
    malformed: bool = False

    def has(self, attribute: str) -> bool:
        """是否出现某属性（属性名大小写不敏感，调用方传小写）。"""
        return any(name == attribute for name, _ in self.attributes)

    def get(self, attribute: str):
        """取某属性的值（不带 ``=`` 的裸属性返回 None；未出现也返回 None）。"""
        for name, value in self.attributes:
            if name == attribute:
                return value
        return None


def parse_set_cookie(raw_name: str, raw_value: str) -> Cookie:
    """按 §4.4 解析一条 ``Set-Cookie``，返回 :class:`Cookie`。

    * 只按 ``;`` 切属性；第一个 ``;`` 之前是 ``name=value``；
    * 属性名后允许 ``=值``，也允许裸属性（``HttpOnly``）；
    * ``name=value`` 里缺 ``=``、或 cookie 名为空 → ``malformed=True``，
      调用方据此进 ``skipped``，**不猜**。

    ``raw_line`` 是 ``原始名:原始值`` 拼回的一行，直接用作业证据。
    """
    raw_line = f"{raw_name}:{raw_value}"
    segments = raw_value.split(";")
    first = segments[0].strip()
    if "=" not in first:
        return Cookie("", first, (), raw_line, malformed=True)

    name, _, value = first.partition("=")
    name = name.strip()
    if not name:
        return Cookie("", value.strip(), (), raw_line, malformed=True)

    attributes = []
    for segment in segments[1:]:
        segment = segment.strip()
        if not segment:
            continue
        attribute_name, has_value, attribute_value = segment.partition("=")
        attribute_name = attribute_name.strip().lower()
        if not attribute_name:
            continue
        attributes.append(
            (attribute_name, attribute_value.strip() if has_value else None)
        )
    return Cookie(name, value.strip(), tuple(attributes), raw_line)


def is_session_name(name: str) -> bool:
    """§3.1 会话名判据：大小写不敏感的子串匹配。"""
    lowered = name.lower()
    return any(token in lowered for token in SESSION_NAME_TOKENS)


# ---------------------------------------------------------------------------
# 分析上下文：规则实现全部通过它产出信号（证据校验也在这里）
# ---------------------------------------------------------------------------
class _Context:
    """承载一次分析的输入、开关与产出。"""

    def __init__(self, exchange, https_hint, enabled, now):
        self.exchange = exchange
        self.request = exchange.request
        self.response = exchange.response
        self.https_hint = https_hint
        self.enabled = enabled
        self.now = now

        self._records = []      # (seq, Finding)
        self.skipped = []
        self._skipped_seen = set()
        self._seq = 0

        raw = getattr(exchange, "data", b"") or b""
        encoding = getattr(exchange, "encoding", "latin-1")
        text = raw.decode(encoding, errors="surrogateescape")
        self.text = text
        # BOM 在解析层被剥掉了；证据比对时两份都认
        self.text_alt = text[1:] if text.startswith("\ufeff") else text

    # -- 产出 ---------------------------------------------------------------
    def _locatable(self, evidence) -> bool:
        """证据是否能在这份输入文本里逐字找到（§6 铁律）。"""
        if not evidence:
            return False
        return evidence in self.text or evidence in self.text_alt

    def emit(self, rule_id, *, evidence, where, header=None, rationale,
             severity=None, title=None):
        """产出一条信号；证据不可复核时自动降级为 skipped。"""
        if rule_id not in self.enabled:
            return
        if not self._locatable(evidence):
            self.skip(rule_id, "证据无法在输入文本中定位")
            return
        spec = RULE_SPECS[rule_id]
        finding = Finding(
            rule_id=rule_id,
            severity=severity or spec.severity,
            category=spec.category,
            title=title or spec.title,
            evidence=evidence,
            where=where,
            header=header,
            rationale=rationale,
            refs=spec.refs,
        )
        self._records.append((self._seq, finding))
        self._seq += 1

    def skip(self, rule_id, reason):
        """登记一条跳过（同一 (规则, 原因) 只记一次，避免刷屏）。"""
        if rule_id not in self.enabled:
            return
        key = (rule_id, reason)
        if key in self._skipped_seen:
            return
        self._skipped_seen.add(key)
        self.skipped.append(key)

    # -- 证据工具 -----------------------------------------------------------
    @staticmethod
    def line_of(headers, raw_name, raw_value) -> str:
        """把 ``(原始名, 原始值)`` 拼回一行的原文（即 evidence 首选形式）。"""
        return f"{raw_name}:{raw_value}"

    def first_value(self, headers, name, rule_id):
        """取某头的第一个值；重复时按 §4.1 记 ``重复头只判第一条``。

        返回 ``(值, 原始名, 整行原文)``；头不存在返回 ``None``。
        """
        pairs = headers.get_all_raw(name)
        if not pairs:
            return None
        if len(pairs) > 1:
            self.skip(rule_id, "重复头只判第一条")
        raw_name, raw_value = pairs[0]
        return raw_value.strip(), raw_name, self.line_of(headers, raw_name, raw_value)

    def sorted_findings(self) -> list[Finding]:
        """稳定排序：severity 降序 → rule_id 升序 → 生成顺序。"""
        ordered = sorted(
            self._records,
            key=lambda item: (
                -SEVERITY_ORDER[item[1].severity],
                item[1].rule_id,
                item[0],
            ),
        )
        return [finding for _, finding in ordered]


# ---------------------------------------------------------------------------
# 规则实现：§3.1 Cookie
# ---------------------------------------------------------------------------
def _cookies_of(ctx):
    """取响应侧全部 Set-Cookie（保序、保重复），并逐条解析。"""
    if ctx.response is None:
        return None
    cookies = []
    for raw_name, raw_value in ctx.response.headers.get_all_raw("Set-Cookie"):
        cookies.append(parse_set_cookie(raw_name, raw_value))
    return cookies


def _rule_cookies(ctx):
    """§3.1 八条 Cookie 规则：逐条独立判定，多值不合并。"""
    cookie_rules = (
        "cookie.missing-httponly",
        "cookie.missing-secure",
        "cookie.missing-samesite",
        "cookie.samesite-none-without-secure",
        "cookie.domain-too-wide",
        "cookie.expires-too-long",
        "cookie.prefix-violation",
        "cookie.session-cookie-on-auth",
    )
    cookies = _cookies_of(ctx)
    if cookies is None:
        for rule_id in cookie_rules:
            ctx.skip(rule_id, "无响应报文，无法判定 Set-Cookie")
        return
    if not cookies:
        for rule_id in cookie_rules:
            ctx.skip(rule_id, "响应没有 Set-Cookie")
        return

    for cookie in cookies:
        if cookie.malformed:
            for rule_id in cookie_rules:
                ctx.skip(rule_id, "Set-Cookie 缺少 name=value，不猜")
            continue
        _judge_cookie(ctx, cookie)


def _judge_cookie(ctx, cookie: Cookie):
    """对一条 Set-Cookie 跑完全部 8 条判据。"""
    session = is_session_name(cookie.name)
    severity = "medium" if session else "low"
    who = "会话类 Cookie" if session else "普通 Cookie"
    evidence = cookie.raw_line
    header = "Set-Cookie"

    # cookie.missing-httponly
    if not cookie.has("httponly"):
        ctx.emit(
            "cookie.missing-httponly", evidence=evidence, where="response",
            header=header, severity=severity,
            rationale=(
                f"{who}「{cookie.name}」没有 HttpOnly 属性，脚本可读；"
                + ("名字命中会话判据，一旦被脚本读取影响更大。" if session
                   else "名字未命中会话判据，影响相对较低。")
            ),
        )

    # cookie.missing-secure
    if not cookie.has("secure"):
        ctx.emit(
            "cookie.missing-secure", evidence=evidence, where="response",
            header=header, severity=severity,
            rationale=(
                f"{who}「{cookie.name}」没有 Secure 属性，在明文信道上可能被发出。"
            ),
        )

    # cookie.missing-samesite
    if not cookie.has("samesite"):
        ctx.emit(
            "cookie.missing-samesite", evidence=evidence, where="response",
            header=header,
            rationale=(
                f"「{cookie.name}」没有 SameSite 属性，跨站请求可能带上它"
                "（浏览器默认策略因版本而异，不能当作已设置）。"
            ),
        )

    # cookie.samesite-none-without-secure
    same_site = cookie.get("samesite")
    if same_site is not None and same_site.strip().lower() == "none" \
            and not cookie.has("secure"):
        ctx.emit(
            "cookie.samesite-none-without-secure", evidence=evidence,
            where="response", header=header,
            rationale=(
                f"「{cookie.name}」声明 SameSite=None 却没有 Secure："
                "现代浏览器会直接丢弃该 Cookie，行为与预期不一致。"
            ),
        )

    _judge_cookie_domain(ctx, cookie, evidence)
    _judge_cookie_expiry(ctx, cookie, evidence)
    _judge_cookie_prefix(ctx, cookie, evidence)

    # cookie.session-cookie-on-auth
    if session and not cookie.has("max-age") and not cookie.has("expires"):
        ctx.emit(
            "cookie.session-cookie-on-auth", evidence=evidence,
            where="response", header=header,
            rationale=(
                f"鉴权相关 Cookie「{cookie.name}」既无 Max-Age 也无 Expires："
                "关闭浏览器即失效，可能是有意设计，仅作提示。"
            ),
        )


def _judge_cookie_domain(ctx, cookie: Cookie, evidence: str):
    """§3.1 注：Domain 去前导点后只剩一段 → 过宽；``localhost`` 单独跳过。"""
    domain = cookie.get("domain")
    if domain is None:
        return
    value = domain.strip()
    if not value:
        ctx.skip("cookie.domain-too-wide", "Domain 值为空，无法判定")
        return
    normalized = value[1:] if value.startswith(".") else value
    if normalized.lower() == "localhost":
        ctx.skip("cookie.domain-too-wide", "Domain=localhost 本地场景不判定")
        return
    if "." in normalized:
        return
    ctx.emit(
        "cookie.domain-too-wide", evidence=evidence, where="response",
        header="Set-Cookie",
        rationale=(
            f"「{cookie.name}」的 Domain={value} 去掉前导点后只剩一段"
            f"「{normalized}」，会下发给整个顶级标签；"
            "公共后缀表未内置（无网无依赖），因此只按标签数量判据。"
        ),
    )


def _judge_cookie_expiry(ctx, cookie: Cookie, evidence: str):
    """§3.1：Max-Age > 1 年，或 Expires 晚于 400 天。"""
    max_age = cookie.get("max-age")
    expires = cookie.get("expires")
    if max_age is None and expires is None:
        return

    if max_age is not None:
        try:
            seconds = int(max_age.strip())
        except (TypeError, ValueError):
            ctx.skip("cookie.expires-too-long", "Max-Age 不是整数，不判定")
            seconds = None
        if seconds is not None and seconds > MAX_AGE_LIMIT:
            ctx.emit(
                "cookie.expires-too-long", evidence=evidence, where="response",
                header="Set-Cookie",
                rationale=(
                    f"「{cookie.name}」的 Max-Age={seconds} 秒超过 1 年，"
                    "持久化时间偏长，泄露窗口随之变长。"
                ),
            )
            return

    if expires is not None:
        try:
            moment = parsedate_to_datetime(expires.strip())
        except (TypeError, ValueError, IndexError):
            ctx.skip("cookie.expires-too-long", "Expires 无法解析，不判定")
            return
        if moment is None:
            ctx.skip("cookie.expires-too-long", "Expires 无法解析，不判定")
            return
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        if moment - ctx.now > EXPIRES_LIMIT:
            ctx.emit(
                "cookie.expires-too-long", evidence=evidence, where="response",
                header="Set-Cookie",
                rationale=(
                    f"「{cookie.name}」的 Expires={expires.strip()} 距分析时刻超过"
                    " 400 天（阈值判定，不联网校时）。"
                ),
            )


def _judge_cookie_prefix(ctx, cookie: Cookie, evidence: str):
    """§3.1：``__Secure-`` / ``__Host-`` 前缀约束（前缀大小写敏感）。"""
    problems = []
    satisfied_secure = cookie.has("secure")
    path = cookie.get("path")

    if cookie.name.startswith(SECURE_PREFIX):
        if not satisfied_secure:
            problems.append("__Secure- 前缀要求 Secure")
    elif cookie.name.startswith(HOST_PREFIX):
        if not satisfied_secure:
            problems.append("__Host- 前缀要求 Secure")
        if path is None or path.strip() != "/":
            problems.append("__Host- 前缀要求 Path=/")
        if cookie.has("domain"):
            problems.append("__Host- 前缀禁止 Domain")
    if not problems:
        return
    ctx.emit(
        "cookie.prefix-violation", evidence=evidence, where="response",
        header="Set-Cookie",
        rationale=(
            f"「{cookie.name}」使用了受约束的名字前缀，但违反：" + "；".join(problems)
            + "。浏览器可能拒绝该 Cookie。"
        ),
    )


# ---------------------------------------------------------------------------
# 规则实现：§3.2 响应头安全项
# ---------------------------------------------------------------------------
_RESPONSE_HEADER_RULES = (
    "header.missing-hsts",
    "header.hsts-short-max-age",
    "header.missing-nosniff",
    "header.missing-frame-options",
    "header.weak-csp",
    "header.cors-wildcard-with-credentials",
    "header.cors-reflect-origin",
    "header.cors-null-origin",
    "header.server-version-leak",
    "header.missing-referrer-policy",
    "header.cache-on-sensitive",
)


def _rule_response_headers(ctx):
    """§3.2 十一条响应头规则。响应缺失时逐条记 skipped。"""
    if ctx.response is None:
        for rule_id in _RESPONSE_HEADER_RULES:
            ctx.skip(rule_id, "无响应报文，无法判定")
        return
    _rule_hsts(ctx)
    _rule_nosniff(ctx)
    _rule_frame_options(ctx)
    _rule_csp(ctx)
    _rule_cors(ctx)
    _rule_server_version(ctx)
    _rule_referrer_policy(ctx)
    _rule_cache_on_sensitive(ctx)


def _rule_hsts(ctx):
    """header.missing-hsts / header.hsts-short-max-age。"""
    response = ctx.response
    found = ctx.first_value(response.headers, "Strict-Transport-Security",
                            "header.missing-hsts")
    if found is None:
        if ctx.https_hint is True:
            ctx.emit(
                "header.missing-hsts", evidence=response.start_line,
                where="response",
                rationale=(
                    "已知是 HTTPS 响应，头块里没有 Strict-Transport-Security："
                    "无法告诉浏览器后续强制走 HTTPS。证据指向本响应起始行。"
                ),
            )
        elif ctx.https_hint is False:
            ctx.skip("header.missing-hsts", "明文 HTTP，HSTS 不适用")
        else:
            ctx.skip("header.missing-hsts", "未知是否 HTTPS")
        return

    value, raw_name, line = found
    match = _HSTS_MAX_AGE_RE.search(value)
    if not match:
        ctx.skip("header.hsts-short-max-age", "HSTS 缺少可解析的 max-age")
        return
    max_age = int(match.group(1))
    if max_age < HSTS_MIN_MAX_AGE:
        ctx.emit(
            "header.hsts-short-max-age", evidence=line, where="response",
            header=raw_name,
            rationale=(
                f"max-age={max_age} 秒（约 {max_age // 86400} 天）短于 180 天，"
                "强制 HTTPS 的窗口偏短。"
            ),
        )


def _rule_nosniff(ctx):
    """header.missing-nosniff：缺失或值不含 nosniff 都算。"""
    response = ctx.response
    found = ctx.first_value(response.headers, "X-Content-Type-Options",
                            "header.missing-nosniff")
    if found is None:
        ctx.emit(
            "header.missing-nosniff", evidence=response.start_line, where="response",
            rationale=(
                "响应头块没有 X-Content-Type-Options: nosniff，浏览器可能自行嗅探"
                "类型。证据指向本响应起始行。"
            ),
        )
        return
    value, raw_name, line = found
    tokens = [token.strip().lower() for token in value.split(",") if token.strip()]
    if "nosniff" not in tokens:
        ctx.emit(
            "header.missing-nosniff", evidence=line, where="response",
            header=raw_name,
            rationale=(
                f"X-Content-Type-Options 存在但值是 {value!r}，不是 nosniff，"
                "等效于未启用类型嗅探保护。"
            ),
        )


def _csp_has_frame_ancestors(values) -> bool:
    """CSP 里是否出现 ``frame-ancestors`` 指令名（只按指令名匹配）。"""
    for value in values:
        for directive in value.split(";"):
            tokens = directive.strip().split()
            if tokens and tokens[0].lower() == "frame-ancestors":
                return True
    return False


def _rule_frame_options(ctx):
    """header.missing-frame-options：缺失、或存在但值为空（§4.3）。"""
    response = ctx.response
    xsfo_found = ctx.first_value(response.headers, "X-Frame-Options",
                                 "header.missing-frame-options")
    csp_values = response.headers.get_all("Content-Security-Policy")
    has_frame_ancestors = _csp_has_frame_ancestors(csp_values)

    if xsfo_found is None:
        if has_frame_ancestors:
            return
        ctx.emit(
            "header.missing-frame-options", evidence=response.start_line,
            where="response",
            rationale=(
                "响应头块既没有 X-Frame-Options，CSP 里也没有 frame-ancestors："
                "缺少帧嵌入限制信号。证据指向本响应起始行。"
            ),
        )
        return

    value, raw_name, line = xsfo_found
    if not value.strip():
        ctx.emit(
            "header.missing-frame-options", evidence=line, where="response",
            header=raw_name,
            rationale=(
                "X-Frame-Options 头存在但值为空（§4.3 视为存在但无效），"
                "等效于没有帧保护。"
            ),
        )


def _rule_csp(ctx):
    """header.weak-csp：unsafe-inline / unsafe-eval / 单独的 ``*``。"""
    response = ctx.response
    found = ctx.first_value(response.headers, "Content-Security-Policy",
                            "header.weak-csp")
    if found is None:
        ctx.skip("header.weak-csp", "响应没有 Content-Security-Policy")
        return
    value, raw_name, line = found
    # CSP 来源表达式带引号（'unsafe-inline'），比对前先剥引号；
    # 只按 token 匹配，不做完整 CSP 语法解析（见实现说明局限）。
    tokens = [
        token.strip().strip("'\"")
        for directive in value.split(";")
        for token in directive.split()
    ]
    weak = []
    if any(token.lower() == "unsafe-inline" for token in tokens):
        weak.append("unsafe-inline")
    if any(token.lower() == "unsafe-eval" for token in tokens):
        weak.append("unsafe-eval")
    if any(token == "*" for token in tokens):
        weak.append("单独的 *")
    if not weak:
        return
    ctx.emit(
        "header.weak-csp", evidence=line, where="response", header=raw_name,
        rationale=(
            "CSP 含弱来源/指令：" + "、".join(weak)
            + "。只按指令名与来源标记匹配，未做完整 CSP 语法解析（见实现说明局限）。"
        ),
    )


def _rule_cors(ctx):
    """header.cors-* 三条：通配+凭据、反射 Origin、null 来源。"""
    response = ctx.response
    acao_found = ctx.first_value(response.headers, "Access-Control-Allow-Origin",
                                 "header.cors-wildcard-with-credentials")
    if acao_found is None:
        for rule_id in ("header.cors-wildcard-with-credentials",
                        "header.cors-reflect-origin",
                        "header.cors-null-origin"):
            ctx.skip(rule_id, "响应没有 Access-Control-Allow-Origin")
        return

    acao, acao_name, acao_line = acao_found
    credentials_found = ctx.first_value(
        response.headers, "Access-Control-Allow-Credentials",
        "header.cors-wildcard-with-credentials",
    )
    credentials = "" if credentials_found is None else credentials_found[0]
    allows_credentials = credentials.strip().lower() == "true"

    if acao.strip() == "*" and allows_credentials:
        ctx.emit(
            "header.cors-wildcard-with-credentials", evidence=acao_line,
            where="response", header=acao_name,
            rationale=(
                "Access-Control-Allow-Origin: * 与 "
                "Access-Control-Allow-Credentials: true 同时出现，"
                "浏览器会拒绝该组合，说明跨域凭据策略配置存在矛盾（信号）。"
            ),
        )

    if acao.strip() == "null":
        ctx.emit(
            "header.cors-null-origin", evidence=acao_line, where="response",
            header=acao_name,
            rationale=(
                "Access-Control-Allow-Origin: null 会放行 sandbox iframe / "
                "本地文件等 null 来源。"
            ),
        )

    # 反射判定需要请求侧 Origin 作对照
    origin_found = None
    if ctx.request is not None:
        origin_found = ctx.first_value(ctx.request.headers, "Origin",
                                       "header.cors-reflect-origin")
    if origin_found is None:
        ctx.skip("header.cors-reflect-origin", "请求无 Origin 头，无法判定反射")
        return
    origin = origin_found[0].strip()
    if acao.strip() == origin and allows_credentials:
        ctx.emit(
            "header.cors-reflect-origin", evidence=acao_line, where="response",
            header=acao_name,
            rationale=(
                f"ACAO 值等于请求 Origin「{origin}」且放行凭据："
                "来源未被固定，任何来源都可能被逐个反射放行。"
            ),
        )


def _rule_server_version(ctx):
    """header.server-version-leak：Server / X-Powered-By 含 x.y 版本号。"""
    response = ctx.response
    for name in ("Server", "X-Powered-By"):
        found = ctx.first_value(response.headers, name, "header.server-version-leak")
        if found is None:
            continue
        value, raw_name, line = found
        match = _VERSION_RE.search(value)
        if not match:
            continue
        ctx.emit(
            "header.server-version-leak", evidence=line, where="response",
            header=raw_name,
            rationale=(
                f"{raw_name} 值中含版本号模式「{match.group(0)}」，"
                "可辅助指纹识别（仅信号，未做版本漏洞比对）。"
            ),
        )


def _rule_referrer_policy(ctx):
    """header.missing-referrer-policy：缺 Referrer-Policy。"""
    response = ctx.response
    found = ctx.first_value(response.headers, "Referrer-Policy",
                            "header.missing-referrer-policy")
    if found is not None:
        return
    ctx.emit(
        "header.missing-referrer-policy", evidence=response.start_line,
        where="response",
        rationale=(
            "响应头块没有 Referrer-Policy，跨站跳转会按浏览器默认策略携带 Referer。"
            "证据指向本响应起始行。"
        ),
    )


def _has_no_store(headers) -> bool:
    """Cache-Control 是否含 no-store（大小写不敏感，按逗号切 token）。"""
    for value in headers.get_all("Cache-Control"):
        tokens = [token.strip().lower() for token in value.split(",")]
        if "no-store" in tokens:
            return True
    return False


def _rule_cache_on_sensitive(ctx):
    """header.cache-on-sensitive：带 Cookie / Set-Cookie 的响应缺 no-store。"""
    response = ctx.response
    set_cookie_pairs = response.headers.get_all_raw("Set-Cookie")
    request_cookie_pairs = []
    if ctx.request is not None:
        request_cookie_pairs = ctx.request.headers.get_all_raw("Cookie")

    is_get = ctx.request is not None and ctx.request.method == "GET"
    if not set_cookie_pairs and not (is_get and request_cookie_pairs):
        ctx.skip("header.cache-on-sensitive", "既无 Set-Cookie，也不是带 Cookie 的 GET")
        return
    if _has_no_store(response.headers):
        return

    if set_cookie_pairs:
        raw_name, raw_value = set_cookie_pairs[0]
        evidence = f"{raw_name}:{raw_value}"
        reason = "响应下发了 Set-Cookie，但 Cache-Control 里没有 no-store。"
        header = raw_name
    else:
        raw_name, raw_value = request_cookie_pairs[0]
        evidence = f"{raw_name}:{raw_value}"
        reason = "带 Cookie 的 GET 响应没有 Cache-Control: no-store，可能被共享缓存留存。"
        header = raw_name
    ctx.emit(
        "header.cache-on-sensitive", evidence=evidence, where="response",
        header=header, rationale=reason,
    )


# ---------------------------------------------------------------------------
# 规则实现：§3.3 请求侧
# ---------------------------------------------------------------------------
_REQUEST_RULES = (
    "request.sensitive-param-in-url",
    "request.get-with-body",
    "request.cookie-over-http",
    "request.duplicate-param",
)


def _rule_request_side(ctx):
    """§3.3 四条请求侧规则。请求缺失时逐条记 skipped。"""
    request = ctx.request
    if request is None:
        for rule_id in _REQUEST_RULES:
            ctx.skip(rule_id, "无请求报文，无法判定")
        return

    target = request.target
    if target is None:
        ctx.skip("request.sensitive-param-in-url", "请求没有可解析的 request-target")
        ctx.skip("request.duplicate-param", "请求没有可解析的 request-target")
    else:
        _rule_sensitive_param(ctx, target)
        _rule_duplicate_param(ctx, target)

    if request.method in ("GET", "HEAD") and request.body_kind != "none":
        ctx.emit(
            "request.get-with-body", evidence=request.start_line, where="request",
            rationale=(
                f"{request.method} 请求带了正文（body_kind={request.body_kind}）："
                "部分中间设备会丢弃或误处理，值得记录。证据指向请求行。"
            ),
        )

    cookie_found = ctx.first_value(request.headers, "Cookie",
                                   "request.cookie-over-http")
    if cookie_found is None:
        ctx.skip("request.cookie-over-http", "请求没有 Cookie 头")
        return
    if ctx.https_hint is None:
        ctx.skip("request.cookie-over-http", "未知是否 HTTPS")
        return
    if ctx.https_hint is False:
        _, raw_name, line = cookie_found
        ctx.emit(
            "request.cookie-over-http", evidence=line, where="request",
            header=raw_name,
            rationale="已知是明文 HTTP，请求仍携带 Cookie，Cookie 在链路上可被旁听。",
        )


def _rule_sensitive_param(ctx, target):
    """request.sensitive-param-in-url：键名命中会话判据且值非空。"""
    for key, value, has_equal in target.query_pairs:
        if not key or not value:
            continue
        if not is_session_name(key):
            continue
        evidence = f"{key}={value}" if has_equal else key
        ctx.emit(
            "request.sensitive-param-in-url", evidence=evidence, where="request",
            rationale=(
                f"查询串键名「{key}」命中会话名判据且值非空："
                "此类值会进浏览器历史、代理日志与 Referer。"
            ),
        )


def _rule_duplicate_param(ctx, target):
    """request.duplicate-param：同名键出现 ≥2 次且值不同。"""
    grouped = {}
    for key, value, _ in target.query_pairs:
        if not key:
            continue
        grouped.setdefault(key, []).append(value)
    for key, values in grouped.items():
        if len(values) < 2:
            continue
        if len(set(values)) < 2:
            continue
        ctx.emit(
            "request.duplicate-param", evidence=target.query, where="request",
            rationale=(
                f"查询参数「{key}」出现 {len(values)} 次且取值不同 {values!r}："
                "前后端取第一个或最后一个的分歧点（参数污染前提）。"
            ),
        )


# 分组实现的注册顺序（_rule_cookies 一次处理 8 条、_rule_response_headers 11 条、
# _rule_request_side 4 条；实际派发见 analyze() 里的 _GROUP_MEMBERS）


# ---------------------------------------------------------------------------
# 规则白名单 / 排除
# ---------------------------------------------------------------------------
def resolve_rules(rules=None) -> frozenset:
    """解析 ``rules`` 参数：``None`` = 全开；``["!x"]`` = 全开但排除 x。

    名单里出现未知 rule_id 直接抛 :class:`ValueError`（参数错要暴露，不能静默）。
    """
    if rules is None:
        return frozenset(RULE_IDS)

    positives = [rule for rule in rules if not rule.startswith("!")]
    negatives = [rule[1:] for rule in rules if rule.startswith("!")]
    unknown = sorted({rule for rule in positives + negatives if rule not in RULE_SPECS})
    if unknown:
        raise ValueError(f"未知规则 ID：{unknown}")

    selected = set(positives) if positives else set(RULE_IDS)
    selected -= set(negatives)
    return frozenset(selected)


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
# 每个分组实现覆盖的规则 id（组内按 enabled 自行过滤，用于「只开一部分」）
_GROUP_MEMBERS = {
    _rule_cookies: (
        "cookie.missing-httponly",
        "cookie.missing-secure",
        "cookie.missing-samesite",
        "cookie.samesite-none-without-secure",
        "cookie.domain-too-wide",
        "cookie.expires-too-long",
        "cookie.prefix-violation",
        "cookie.session-cookie-on-auth",
    ),
    _rule_response_headers: _RESPONSE_HEADER_RULES,
    _rule_request_side: _REQUEST_RULES,
}


def analyze(exchange, *, rules=None, https_hint=None, now=None) -> AnalysisReport:
    """分析一份已解析的报文交换，返回 :class:`AnalysisReport`。

    ``exchange``：``hp.parse_http_bytes(...)`` / ``hp.parse_http_file(...)`` 的返回。
    ``rules``：``None`` = 全开；``list[str]`` = 白名单；``"!前缀"`` = 排除。
    ``https_hint``：``True`` / ``False`` / ``None``（``None`` = 未知，HSTS 进 skipped）。
    ``now``：仅用于 ``Expires`` 阈值判定的参考时刻，默认当前 UTC 时间；
    它不进产物，因此同一输入的两次分析结果完全相同（除非正好跨过 400 天边界）。
    """
    if https_hint not in (True, False, None):
        raise ValueError("https_hint 只能是 True / False / None")
    if not hasattr(exchange, "request") or not hasattr(exchange, "response"):
        raise TypeError(
            "exchange 必须是 http_parser.parse_http_bytes() 的返回（HttpExchange）"
        )

    enabled = resolve_rules(rules)
    reference = now or datetime.now(timezone.utc)
    ctx = _Context(exchange, https_hint, enabled, reference)

    # 三组实现按注册顺序执行；组内只要有一条规则开着就执行，组内自行过滤
    for implementation, members in _GROUP_MEMBERS.items():
        if any(rule_id in enabled for rule_id in members):
            implementation(ctx)

    findings = ctx.sorted_findings()
    return AnalysisReport(
        findings=findings,
        skipped=list(ctx.skipped),
        counters=_counters(findings),
    )


def _counters(findings) -> dict:
    """各 severity 计数；四个键恒在（没有时为 0）。"""
    counters = {severity: 0 for severity in SEVERITY_DISPLAY}
    for finding in findings:
        counters[finding.severity] += 1
    return counters


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    """命令行入口：分析一个报文文本文件。

    退出码：0 = 正常产出报告（**与有没有信号无关**，这不是 CI 门禁）；
    2 = 参数错 / 文件读不了 / 报文解析失败。
    """
    parser = argparse.ArgumentParser(
        prog="python -m src.analyzer",
        description="CyberMate 报文信号分析（只出信号，不下漏洞结论）",
    )
    parser.add_argument("path", type=Path, help="报文文本文件（含 REQUEST/RESPONSE 标记）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument(
        "--min-severity", default="info", choices=SEVERITY_DISPLAY,
        help="只显示不低于该严重度的信号（默认 info）",
    )
    parser.add_argument(
        "--rules", default=None,
        help="逗号分隔的规则 ID 白名单；!取反，如 cookie.missing-secure,!header.missing-hsts",
    )
    parser.add_argument(
        "--https", default="unknown", choices=("yes", "no", "unknown"),
        help="目标是否已知为 HTTPS（默认 unknown，HSTS 将进 skipped）",
    )
    args = parser.parse_args(argv)

    https_hint = {"yes": True, "no": False, "unknown": None}[args.https]
    rules = None
    if args.rules is not None:
        rules = [item.strip() for item in args.rules.split(",") if item.strip()]

    try:
        exchange = hp.parse_http_bytes(args.path.read_bytes(), encoding="latin-1")
    except FileNotFoundError:
        print(f"错误：文件不存在 {args.path}", file=sys.stderr)
        return 2
    except (hp.HttpParseError, UnicodeDecodeError) as exc:
        print(f"错误：报文无法解析：{exc}", file=sys.stderr)
        return 2

    try:
        report = analyze(exchange, rules=rules, https_hint=https_hint)
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.min_severity]
    if threshold > SEVERITY_ORDER["info"]:
        kept = [
            finding for finding in report.findings
            if SEVERITY_ORDER[finding.severity] >= threshold
        ]
        report = AnalysisReport(
            findings=kept, skipped=list(report.skipped), counters=_counters(kept)
        )

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report.to_markdown(), end="")
    return 0


if __name__ == "__main__":                      # pragma: no cover - CLI 入口
    raise SystemExit(main())
