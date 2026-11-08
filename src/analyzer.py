
"""CyberMate 分析层（阶段 2.3，按 `docs/2.3-裁决.md` 整改后的版本）。

定位声明（重要，先读再改）：
* 本模块**只产出信号**（:class:`Finding`），不下"该站存在 XX 漏洞"的结论。
  每条信号都必须能被人工复核：``evidence`` 是输入文本的**逐字子串**。
* 证据拿不到就进 :attr:`AnalysisReport.skipped`，**不报**。宁可漏报，不许凭猜报。
* 本层只吃 2.2 解析出来的结构（``HttpExchange`` / ``HttpMessage`` /
  ``HeaderMap`` / ``RequestTarget``），不重新解析报文、不联网、不装依赖。

裁决后的三条语义纪律：
1. **skipped 只放"证据不足，无法判定"**（未知 HTTPS、畸形 Set-Cookie、重复头只判第一条、
   Domain=localhost、空 XFO 有 CSP 兜底）。"规则不适用"（响应没有 Set-Cookie 之类）
   **不进 skipped 也不进 findings**，只体现在 :attr:`AnalysisReport.coverage`。
2. **逐事务全部分析**：``exchange.transactions`` 里每个事务的请求/响应都判，
   :attr:`Finding.transaction` 标明来自第几个事务（0 起）。
3. **基准时钟固定**：``Expires`` 判定用模块常量 :data:`DEFAULT_AS_OF`（2026-01-01 UTC），
   不用"分析时刻"——同一抓包隔天重跑结论必须一样，否则毁掉可复核性。

边界声明：
* 「缺失类」信号的证据取**该报文起始行**（``HTTP/1.1 200 OK``），rationale 写明
  "该头整行不存在"，``header`` 字段填那个缺失的头名。
* 判据按裁决书，不自行扩张；公共后缀表不内置（无网无依赖）。
* 规则条数**不写死**：以 `RULE_IDS` 为准（守卫：`tests/test_doc_counts_not_hardcoded.py`）。
* 排序稳定：severity 降序 → rule_id 升序 → evidence 在输入文本中的首次偏移 →
  事务序号 → 生成顺序。同一输入两次分析结果完全相同。
* **``where`` 恒等于 ``evidence`` 的来源侧**（裁决 §E-S1），不是"判定对象"的侧。
  例：``header.cache-on-sensitive`` 的判定对象是响应（缺 ``no-store``），但当证据取
  请求的 ``Cookie`` 行时，``where="request"``，判定对象写在 rationale 里。

模块入口：
    analyze(exchange, *, rules=None, https_hint=None, as_of=None) -> AnalysisReport
    python -m src.analyzer <file> [--json] [--min-severity ...] [--rules ...] [--https ...]
"""

from __future__ import annotations

import argparse
import json
import re
import zlib
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

try:                                    # 作为包导入：python -m src.analyzer
    from . import http_parser as hp
    from . import loader as input_loader
except ImportError:                     # 作为顶层模块导入：测试里 sys.path 注入 src/
    import http_parser as hp
    import loader as input_loader


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
# 严重度排序权重：high 最高，info 最低（排序与 --min-severity 都用它）
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}

# 导出/展示顺序：从高到低
SEVERITY_DISPLAY = ("high", "medium", "low", "info")

# 覆盖率状态（裁决 §B-F3）：每条启用的规则恰好落在其中一个值上
COVERAGE_STATES = ("hit", "clean", "skipped", "not-applicable", "not-triggered")

# §B-F1 一级：显式会话名（**精确匹配**，忽略大小写）→ medium
EXPLICIT_SESSION_NAMES = frozenset({
    "phpsessid", "jsessionid", "asp.net_sessionid", "sessionid", "session_id",
    "session", "sess", "sid", "connect.sid", "laravel_session", "ci_session",
    "token", "access_token", "refresh_token", "auth", "jwt", "csrf",
    "csrftoken", "login",
    # 裁决 §E-R4 补充：都是会话凭据，靠段名计数进不了 medium 的补进显式名单
    "auth_token", "session_token", "id_token", "bearer_token", "xsrf-token",
    "session_id2", "sid_token",
})

# §B-F1 二级：段名命中（某段等于名单词或以名单词结尾）→ low
SESSION_NAME_WORDS = ("sess", "sid", "token", "auth", "jwt", "csrf", "login")

# §3.2 HSTS 最短可接受 max-age：180 天
HSTS_MIN_MAX_AGE = 15552000

# §3.1 Cookie 有效期上限：1 年（秒）与 400 天
MAX_AGE_LIMIT = 31536000
EXPIRES_LIMIT_DAYS = 400

# 裁决 §A-6：Expires 的**固定**基准时刻（不许用"分析时刻"，否则隔天结论会变）
DEFAULT_AS_OF = datetime(2026, 1, 1, tzinfo=timezone.utc)

# 哨兵：用来区分「没传 as_of」和「显式传了 None」（裁决 §E-R1 把 None 列为非法类型）
_UNSET = object()

# 版本号模式（Server / X-Powered-By 泄露）
_VERSION_RE = re.compile(r"\d+\.\d+")

# HSTS 的 max-age 提取（允许引号）
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*\"?(\d+)", re.IGNORECASE)

# Cookie 名前缀（大小写敏感，RFC 6265bis §4.1.3）
SECURE_PREFIX = "__Secure-"
HOST_PREFIX = "__Host-"

# §B-F6 CSP 分级：这些指令出现弱来源 → medium，其余指令 → info
HIGH_RISK_CSP_DIRECTIVES = frozenset({
    "script-src", "default-src", "object-src", "base-uri",
})

# §B-F6 弱来源标记（大小写敏感：'UNSAFE-INLINE' 不算）
# §2.6-R3：裸 `*` 已移出本元组，改由 header.csp-wildcard-allowlist 专管
WEAK_CSP_KEYWORDS = ("unsafe-inline", "unsafe-eval")

# §B-F5 判定 HTML 响应用的媒体类型（无 Content-Type 时按 HTML 档处理）
HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})

# §B-F8 响应体敏感字面量（命中即认为响应含敏感内容）
SENSITIVE_BODY_KEYWORDS = ("password", "token", "secret")

# 畸形 Set-Cookie 的统一 skip id（不是规则，只出现在 skipped 里，裁决 §A-8）
PARSE_ERROR_RULE_ID = "cookie.parse-error"

# meta id 集合：只用于 skipped，不属于 `RULE_IDS` 那批规则（因此不受 rules 白名单约束）
META_RULE_IDS = frozenset({PARSE_ERROR_RULE_ID})


# ---------------------------------------------------------------------------
# 数据模型（字段名与规格 §2 一致；transaction 为裁决 §A-18 新增）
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
    transaction: int = 0
    # v1.5-C：这条是工具发现的，还是人工确认过的？默认 tool；
    # 只有 `--confirm` 清单命中的才标 human（判定逻辑在 src/report.py）。
    verified_by: str = "tool"


@dataclass
class AnalysisReport:
    """一次分析的产物：信号 + 跳过项 + 计数 + 覆盖率审计。"""

    findings: list[Finding] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)
    coverage: dict[str, str] = field(default_factory=dict)
    # 裁决 2.5.3-E3：正文降级/编码类警告必须传到报告层——截断的正文与完整的正文在
    # 报告里长得一样，必须能区分。
    # [{"where": "request"|"response", "transaction": int, "warning": str}, ...]
    message_warnings: list[dict] = field(default_factory=list)

    # -- 导出 ---------------------------------------------------------------
    def to_dict(self) -> dict:
        """导出为可 JSON 序列化的 dict。

        ``skipped`` 保持 ``[(rule_id, 原因), ...]`` 形状（JSON 里即二元数组），
        ``counters`` 恒含四个 severity 键，``coverage`` 覆盖每一条启用的规则。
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
                    "transaction": finding.transaction,
                }
                for finding in self.findings
            ],
            "skipped": [[rule_id, reason] for rule_id, reason in self.skipped],
            "counters": dict(self.counters),
            "coverage": dict(self.coverage),
            "message_warnings": [dict(item) for item in self.message_warnings],
        }

    def to_json(self, *, indent: int = 2) -> str:
        """导出 JSON 文本；``coverage`` 压成单行以控制行数（规则条数会随版本变，逐条一行太啰嗦）。"""
        payload = self.to_dict()
        coverage = payload.pop("coverage", {})
        body = json.dumps(payload, ensure_ascii=False, indent=indent)
        compact = json.dumps(coverage, ensure_ascii=False)
        return body[:-1].rstrip() + f',\n{" " * indent}"coverage": {compact}\n}}\n'

    def _integrity_section(self) -> list:
        """证据完整性（E3）：正文降级/编码警告列成人读一节，无警告也要有该节。"""
        lines = ["## 证据完整性", ""]
        if not self.message_warnings:
            lines.append("无证据完整性告警")
            lines.append("")
            return lines
        for item in self.message_warnings:
            lines.append(
                f"- 事务 {item.get('transaction', 0)} · {item.get('where', '?')}："
                f"{item.get('warning', '')}"
            )
        lines.append("")
        return lines

    def to_markdown(self) -> str:
        """人读摘要：计数 + 覆盖率概览 + 按严重度分组的信号 + 跳过清单。"""
        lines = ["# CyberMate 分析报告", ""]
        summary = " / ".join(
            f"{severity} {self.counters.get(severity, 0)}"
            for severity in SEVERITY_DISPLAY
        )
        lines.append(f"- 信号总数：{len(self.findings)}（{summary}）")
        lines.append(f"- 跳过项：{len(self.skipped)}")
        if self.coverage:
            stats = {state: 0 for state in COVERAGE_STATES}
            for state in self.coverage.values():
                stats[state] = stats.get(state, 0) + 1
            detail = " / ".join(
                f"{state} {stats.get(state, 0)}" for state in COVERAGE_STATES
            )
            lines.append(f"- 规则覆盖：{len(self.coverage)} 条（{detail}）")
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
                lines.append(f"- transaction: {finding.transaction}")
                lines.append(f"- evidence: `{finding.evidence}`")
                lines.append(f"- 依据：{finding.rationale}")
                if finding.refs:
                    lines.append(f"- 参考：{', '.join(finding.refs)}")
                lines.append("")

        if self.skipped:
            lines.append("## 跳过项（证据不足，未判定）")
            lines.append("")
            for rule_id, reason in self.skipped:
                lines.append(f"- `{rule_id}`：{reason}")
            lines.append("")
        lines.extend(self._integrity_section())
        return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# 规则元数据（条数以 RULE_IDS 为准，不在这里写死）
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
    _RuleSpec("cookie.missing-httponly", "low", "cookie",
              "Set-Cookie 缺少 HttpOnly 属性",
              ("RFC 6265bis §4.1.3", "CWE-1004")),
    _RuleSpec("cookie.missing-secure", "low", "cookie",
              "Set-Cookie 缺少 Secure 属性",
              ("RFC 6265bis §4.1.3", "CWE-614")),
    _RuleSpec("cookie.missing-samesite", "low", "cookie",
              "Set-Cookie 缺少 SameSite 属性",
              ("RFC 6265bis §4.1.4", "CWE-1275")),
    _RuleSpec("cookie.samesite-none-without-secure", "medium", "cookie",
              "SameSite=None 但缺少 Secure",
              ("RFC 6265bis §4.1.4", "CWE-1275")),
    _RuleSpec("cookie.domain-too-wide", "medium", "cookie",
              "Cookie Domain 过宽（单标签域）",
              ("RFC 6265bis §4.1.2.3", "CWE-1275")),
    _RuleSpec("cookie.expires-too-long", "low", "cookie",
              "Cookie 有效期过长",
              ("RFC 6265bis §4.1.2.2", "OWASP WSTG-SESS-02")),
    _RuleSpec("cookie.prefix-violation", "medium", "cookie",
              "Cookie 名称前缀约束被违反",
              ("RFC 6265bis §4.1.3", "CWE-1004")),
    _RuleSpec("cookie.session-cookie-on-auth", "info", "cookie",
              "鉴权相关 Cookie 无持久化属性（会话 Cookie）",
              ("RFC 6265bis §4.1.2",)),
    # --- §3.2 响应头安全项 -----------------------------------------
    _RuleSpec("header.missing-hsts", "low", "response-header",
              "HSTS 未声明或已失效",
              ("RFC 6797 §6.1", "OWASP Secure Headers")),
    _RuleSpec("header.hsts-short-max-age", "info", "response-header",
              "HSTS max-age 短于 180 天",
              ("RFC 6797 §6.1.1",)),
    _RuleSpec("header.missing-nosniff", "low", "response-header",
              "缺少 X-Content-Type-Options: nosniff",
              ("OWASP Secure Headers", "CWE-436")),
    _RuleSpec("header.missing-frame-options", "medium", "response-header",
              "缺少有效帧保护（X-Frame-Options / CSP frame-ancestors）",
              ("OWASP Secure Headers", "CWE-1021")),
    _RuleSpec("header.weak-csp", "medium", "response-header",
              "CSP 含弱指令（unsafe-inline / unsafe-eval / 单独 *）",
              ("CSP Level 3 §6.1", "CWE-79")),
    _RuleSpec("header.cors-wildcard-with-credentials", "medium", "response-header",
              "CORS 通配来源与凭据同时出现",
              ("Fetch Standard §3.2", "CWE-942")),
    _RuleSpec("header.cors-reflect-origin", "high", "response-header",
              "CORS 反射请求 Origin 并放行凭据",
              ("Fetch Standard §3.2", "CWE-942")),
    _RuleSpec("header.cors-null-origin", "medium", "response-header",
              "CORS 允许 null 来源",
              ("Fetch Standard §3.2", "CWE-942")),
    _RuleSpec("header.server-version-leak", "info", "response-header",
              "Server / X-Powered-By 泄露版本号",
              ("OWASP WSTG-INFO-02",)),
    _RuleSpec("header.missing-referrer-policy", "info", "response-header",
              "缺少 Referrer-Policy",
              ("OWASP Secure Headers",)),
    _RuleSpec("header.cache-on-sensitive", "low", "response-header",
              "敏感响应缺少 Cache-Control: no-store",
              ("OWASP WSTG-ATHN-06", "CWE-525")),
    # --- §3.3 请求侧（4 条） -------------------------------------------------
    _RuleSpec("request.sensitive-param-in-url", "medium", "request",
              "查询串携带会话类参数",
              ("OWASP WSTG-ATHN-05", "CWE-598")),
    _RuleSpec("request.get-with-body", "info", "request",
              "GET/HEAD 请求带正文",
              ("RFC 9110 §9.3.1",)),
    # v1.5：severity 原为 info，与 verdict=must-fix（现在就改）自相矛盾。
    # 这条的后果是确定的——明文链路上 Cookie 等同被读走，所以提 severity 到 high，
    # 而不是把"必须改"降成"有空再改"。
    _RuleSpec("request.cookie-over-http", "high", "request",
              "明文 HTTP 上传输 Cookie",
              ("OWASP WSTG-SESS-02", "CWE-319")),
    _RuleSpec("request.duplicate-param", "info", "request",
              "同名查询参数重复且值不同",
              ("OWASP WSTG-INPV-04", "CWE-235")),
    # --- §2.6 新增（5 条） -------------------------------------------------
    _RuleSpec("header.x-xss-protection-legacy", "info", "response-header",
              "X-XSS-Protection 处于启用态（该头已被现代浏览器废弃）",
              ("OWASP Secure Headers Project: X-XSS-Protection",)),
    _RuleSpec("header.csp-missing", "medium", "response-header",
              "HTML 响应完全没有 CSP",
              ("MDN: Content-Security-Policy",)),
    _RuleSpec("header.csp-wildcard-allowlist", "medium", "response-header",
              "CSP 的关键指令里出现裸 *（无方案限制）",
              ("MDN: CSP source values（* 通配）",)),
    _RuleSpec("header.csp-report-only-only", "low", "response-header",
              "只有 Report-Only，没有强制生效的 CSP",
              ("MDN: Content-Security-Policy-Report-Only",)),
    _RuleSpec("header.missing-permissions-policy", "info", "response-header",
              "HTML 响应缺少 Permissions-Policy",
              ("MDN: Permissions-Policy",)),
    # --- §2.7 新增（4 条，跨域策略） -----------------------------------------
    _RuleSpec("header.missing-coop", "low", "response-header",
              "COOP 缺失或被显式关闭",
              ("MDN: Cross-Origin-Opener-Policy",)),
    _RuleSpec("header.missing-coep", "info", "response-header",
              "COEP 缺失或被显式关闭",
              ("MDN: Cross-Origin-Embedder-Policy",)),
    _RuleSpec("header.missing-corp", "info", "response-header",
              "非 HTML 资源未声明 Cross-Origin-Resource-Policy",
              ("MDN: Cross-Origin-Resource-Policy",)),
    _RuleSpec("header.referrer-policy-unsafe", "low", "response-header",
              "Referrer-Policy 的取值比不写更差（unsafe-url 等）",
              ("MDN: Referrer-Policy", "OWASP Secure Headers Project: Referrer-Policy")),
    _RuleSpec("header.cross-domain-policies-not-none", "info", "response-header",
              "X-Permitted-Cross-Domain-Policies 存在但不是 none",
              ("OWASP Secure Headers Project: X-Permitted-Cross-Domain-Policies",)),
    # v1.5：HTTP/2 协议层可判项——纯文本头就能判，不需要帧层语义
    _RuleSpec("header.h2-connection-specific", "low", "response-header",
              "HTTP/2 响应里出现连接专属头（connection / keep-alive / "
              "transfer-encoding / upgrade / proxy-connection）",
              ("RFC 9113 §8.2.2 Connection-Specific Header Fields",)),
)

RULE_SPECS = {spec.rule_id: spec for spec in _RULE_SPECS}
RULE_IDS = tuple(spec.rule_id for spec in _RULE_SPECS)

# v1.5（H1）：HTTP/2 明确禁止的连接专属头（RFC 9113 §8.2.2）。
# `te` 只允许 "trailers"，由规则函数单独放行。
H2_FORBIDDEN_HEADERS = (
    "connection", "proxy-connection", "keep-alive",
    "transfer-encoding", "upgrade", "te",
)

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
    # 2BOT-2：属性名缺失的段（如 `=HttpOnly`）。原先被静默丢弃，导致
    # 「缺少 HttpOnly」的结论与 evidence 里明明写着的 =HttpOnly 互相矛盾。
    malformed_attributes: tuple[str, ...] = ()

    def has(self, attribute: str) -> bool:
        """是否出现某属性（属性名大小写不敏感，调用方传小写）。"""
        return any(name == attribute for name, _ in self.attributes)

    def get(self, attribute: str):
        """取某属性的值（裸属性返回 None；未出现也返回 None）。"""
        for name, value in self.attributes:
            if name == attribute:
                return value
        return None


def parse_set_cookie(raw_name: str, raw_value: str) -> Cookie:
    """按 §4.4 解析一条 ``Set-Cookie``，返回 :class:`Cookie`。

    * 只按 ``;`` 切属性；第一个 ``;`` 之前是 ``name=value``；
    * 属性名后允许 ``=值``，也允许裸属性（``HttpOnly``）；
    * ``name=value`` 里缺 ``=``、或 cookie 名为空 → ``malformed=True``，
      调用方据此记一条 ``cookie.parse-error``，**不猜**。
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
    malformed_attributes = []
    for segment in segments[1:]:
        segment = segment.strip()
        if not segment:
            continue
        attribute_name, has_value, attribute_value = segment.partition("=")
        attribute_name = attribute_name.strip().lower()
        if not attribute_name:
            # 2BOT-2：不静默丢弃——记下来，交给判定层决定「不猜」。
            malformed_attributes.append(segment)
            continue
        attributes.append(
            (attribute_name, attribute_value.strip() if has_value else None)
        )
    return Cookie(name, value.strip(), tuple(attributes), raw_line,
                  False, tuple(malformed_attributes))


# ---------------------------------------------------------------------------
# 会话名两级判据（裁决 §B-F1）
# ---------------------------------------------------------------------------
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NAME_SEPARATORS_RE = re.compile(r"[_\-.\s]+")


def split_name_segments(name: str) -> tuple[str, ...]:
    """把 cookie/参数名拆成段：按 ``_ - .`` 与 camelCase 边界切，全部小写。

    ``sidebar`` → ``("sidebar",)``；``jwt_helper`` → ``("jwt", "helper")``；
    ``connectDotSid`` → ``("connect", "dot", "sid")``。
    """
    spaced = _CAMEL_BOUNDARY_RE.sub(" ", str(name))
    segments = [segment.lower() for segment in _NAME_SEPARATORS_RE.split(spaced)]
    return tuple(segment for segment in segments if segment)


def matched_session_words(name: str) -> tuple[str, ...]:
    """名字里命中的名单词（去重、按段序）。

    ``auth_token`` → ``("auth", "token")``；``jwt_helper`` → ``("jwt",)``；
    ``session_preference`` → ``()``（``session`` 既不等价也不以 ``sess`` 结尾）。
    """
    hits = []
    for segment in split_name_segments(name):
        for word in SESSION_NAME_WORDS:
            if word in hits:
                continue
            if segment == word or segment.endswith(word):
                hits.append(word)
    return tuple(hits)


def session_name_tier(name: str) -> str:
    """会话名判据三档（裁决 §B-F1 + §E-R4）。

    * ``"explicit"``：**精确**命中 :data:`EXPLICIT_SESSION_NAMES` → medium；
    * ``"multi"``：分段后命中 **≥2 个**名单词 → medium
      （``auth_token`` 命中 ``auth`` + ``token``，与 ``access_token`` 同档）；
    * ``"segment"``：只命中 1 个名单词 → low；
    * ``"plain"``：都不命中 → low。

    这样既掐掉 ``sidebar`` / ``author`` 这类子串误报，又不会让 ``auth_token``
    因为"没被手工塞进名单"就掉到 low。
    """
    lowered = str(name).strip().lower()
    if lowered in EXPLICIT_SESSION_NAMES:
        return "explicit"
    hits = matched_session_words(name)
    if len(hits) >= 2:
        return "multi"
    if len(hits) == 1:
        return "segment"
    return "plain"


# URL 查询串里常见的凭据参数名（P2-8）。
# **不能复用 Cookie 名表**：Cookie 里叫 `session` / `sid` / `csrf`，URL 参数里叫
# `api_key` / `sig` / `password` —— 两个命名空间不同，复用会同时造成
# "该报的不报"（api_key 静默）与"不该报的报"（csrf_token 按长期凭据报 must-fix）。
_URL_CREDENTIAL_PARAMS = frozenset({
    "api_key", "apikey", "api-key", "access_key", "accesskey", "app_key", "access_token",
    "refresh_token", "password", "passwd", "pwd", "secret", "client_secret",
    "authorization", "bearer", "sig", "signature", "ticket", "private_key",
    "auth_token", "session_id", "sessionid", "jsessionid", "phpsessid",
    # 原先经 Cookie 名表命中的那几个（`token` / `auth` / `jwt` …）必须保留：
    # 换表不是"收紧"，换掉会静默丢命中（实测三批各丢 9 / 1 / 1 条）。
    "token", "auth", "jwt", "session", "sid", "login",
})
# 短期、一次性的值：会出现在 URL 里是常态，报出来是噪声（P2-8 明确要求降档）
_URL_SHORT_LIVED_PARAMS = frozenset({"csrf_token", "csrftoken", "xsrf", "xsrf_token", "code"})


def url_param_tier(name: str) -> str:
    """URL 查询串键名的档位：``"credential"`` / ``"short-lived"`` / ``"plain"``。

    与 :func:`session_name_tier` 分开的理由见 :data:`_URL_CREDENTIAL_PARAMS` 上的注释；
    这条判据的适用范围只有 URL，不许拿去判 Cookie 名。
    """
    key = str(name).strip().lower().replace("-", "_")
    if key in _URL_CREDENTIAL_PARAMS:
        return "credential"
    if key in _URL_SHORT_LIVED_PARAMS:
        return "short-lived"
    # 专表没收录时仍按"段名命中"分两档（既有的语义，不能因为换表丢掉）：
    #   `jwt_token` 命中 2 个名单词 → multi（medium）；`token_type` 只命中 1 个 → segment（low）。
    hits = matched_session_words(name)
    if len(hits) >= 2:
        return "multi"
    if len(hits) == 1:
        return "segment"
    return "plain"


def session_name_severity(tier: str) -> str:
    """档位 → 严重度：显式 / 多词 → medium，其余 → low。"""
    return "medium" if tier in ("explicit", "multi") else "low"


def is_explicit_session_name(name: str) -> bool:
    """是否一级（显式名单）会话名。"""
    return session_name_tier(name) == "explicit"


# CSRF 令牌类 cookie 名 / 统计类 cookie 名 —— 词表与 actions 的同名判据**必须一致**，
# 由 tests/test_v16_cookie_name_vocab_agree.py 逐名对账守着（不靠 import 强绑：
# 脚本入口 `python src/report.py` 里 `from src.actions import ...` 会 ModuleNotFoundError）。
CSRF_NAME_MARKERS = ("csrf", "xsrf")
_ANALYTICS_PREFIX_MARKERS = ("cfz_", "kndctr_")
_ANALYTICS_EXACT_NAMES = ("_ga", "_gid", "_fbp", "_zap", "nid", "aec", "wmf-uniq", "gvc")


def _is_csrf_token_cookie_name(name: str) -> bool:
    """CSRF 令牌类 cookie 名（`_xsrf` / `csrftoken` / `__Host-js_csrf`）。

    词表与 `actions.CSRF_NAME_SUBSTRINGS` / `CSRF_COOKIE_MARKERS` **必须一致**，
    由 `tests/test_v16_cookie_name_vocab_agree.py` 逐名对账守着。

    为什么不直接 import actions：`python src/report.py`（脚本入口）里 `sys.path[0]` 是
    `src/`，`from src.actions import ...` 会 ModuleNotFoundError —— 实测 25 份语料里
    13 份解析失败，而 `-m` 方式全绿，**同一个程序两种入口两种结果**。
    所以词表列在这里，靠用例对账，而不是靠 import 强绑。
    """
    lowered = str(name).strip().lower()
    return any(marker in lowered for marker in CSRF_NAME_MARKERS)


def _is_analytics_cookie_name(name: str) -> bool:
    """统计/追踪类 cookie 名判定（前缀型 + 精确型两条判据）。

    精确型**不能退化成子串**：`nid` 是 `jsessionid` 的尾段，子串匹配会把 Java/Spring
    最常见的会话 cookie 判成"分析类、不影响安全" —— 与 `actions._analytics_name_hit`
    同一条判据，同样由上面那个对账用例守着。
    """
    lowered = str(name).strip().lower()
    if any(lowered.startswith(m) for m in _ANALYTICS_PREFIX_MARKERS):
        return True
    return lowered in _ANALYTICS_EXACT_NAMES


def is_session_name(name: str) -> bool:
    """是否任一级命中（保留给旧调用方；一级/二级都算）。"""
    return session_name_tier(name) != "plain"


# ---------------------------------------------------------------------------
# 分析上下文：规则实现全部通过它产出信号（证据校验 + 覆盖率也在这里）
# ---------------------------------------------------------------------------
def _transaction_scope_text(request, response) -> str:
    """本事务的可定位文本：起始行 + 全部头行（含被忽略的续行/尾行/控制字符行）+ 正文。

    为什么不能是整份文件：`_Context._locatable` 原判据是 `evidence in self.text`，
    `self.text` 是**整份输入文件**——这等于把铁律「证据必须是输入子串」放宽成
    「证据在本文件任意位置出现过即可」。若某条规则误用了别的事务的文本，它照样能通过
    定位检查：不崩、不红、安静地错。4-bot 把这个记为 6-1，V2 定性为**潜在风险**。

    2026-11-06 实测（128 份语料 / 1021 条 finding，脚本 audit_tx_scope.py）：
    按本事务判定，**严格通过 1021 条 = 100.00%**，仅整文件可定位 **0 条**。
    所以收紧不改变任何现有结论，只是删掉一条本不该有的宽容。

    只判**行结构**（这份文本里有没有这一串），不做值推断，也不参与任何判定语义。
    """
    parts = []
    for message in (request, response):
        if message is None:
            continue
        start = getattr(message, "start_line", None)
        if start:
            parts.append(start)
        headers = getattr(message, "headers", None)
        if headers is not None:
            for attr in ("raw_lines", "invalid_lines", "trailing_lines",
                         "control_char_lines"):
                try:
                    lines = getattr(headers, attr)
                except AttributeError:
                    continue
                if lines:
                    parts.extend(lines)
        body = getattr(message, "body", "")
        if body:
            parts.append(body)
    return "\n".join(parts)


class _Context:
    """承载**一个事务**的分析输入、开关与产出。"""

    def __init__(self, exchange, https_hint, enabled, as_of, *,
                 transaction=0, text=None, text_alt=None, request=None,
                 response=None):
        self.exchange = exchange
        self.request = request if request is not None else exchange.request
        self.response = response if response is not None else exchange.response
        self.https_hint = https_hint
        self.enabled = enabled
        self.as_of = as_of
        self.transaction = transaction

        self._records = []      # (seq, Finding)
        self.skipped = []
        self._skipped_seen = set()
        self._seq = 0
        self._status = {}       # rule_id -> set of {"checked", "hit", "skipped"}

        if text is None:
            raw = getattr(exchange, "data", b"") or b""
            encoding = getattr(exchange, "encoding", "latin-1")
            text = raw.decode(encoding, errors="surrogateescape")
        self.text = text
        self.text_alt = text[1:] if text.startswith("\ufeff") else text
        # 判据收紧（6-1）：证据必须落在**本事务**范围内，不是整份文件任意位置。
        # self.text / text_alt 仍然保留——`sorted_findings()` 用它在整份文件里定偏移做稳定排序。
        self.tx_text = _transaction_scope_text(self.request, self.response)

    # -- 覆盖率 -------------------------------------------------------------
    def _mark(self, rule_id, key):
        if rule_id not in self.enabled:
            return
        self._status.setdefault(rule_id, set()).add(key)

    def checked(self, rule_id):
        """标记该规则在本事务里**判过了**（无 finding 即为 clean）。"""
        self._mark(rule_id, "checked")

    def na(self, rule_id):
        """标记该规则的前提**被主动判定为不满足** → ``not-applicable``。

        与"没标记"（``not-triggered``）必须分开：前者是"看过了，这条规则对这份报文
        没意义"；后者是"判据压根没机会出现"。把后者写成前者，读者会以为检查覆盖到了。
        """
        if rule_id not in self.enabled:
            return
        self._mark(rule_id, "na")

    def status(self) -> dict:
        """rule_id -> ``hit`` / ``clean`` / ``skipped``（未判的不出现）。"""
        result = {}
        for rule_id, marks in self._status.items():
            if "hit" in marks:
                result[rule_id] = "hit"
            elif "skipped" in marks:
                result[rule_id] = "skipped"
            else:
                result[rule_id] = "clean"
        return result

    # -- 产出 ---------------------------------------------------------------
    def _locatable(self, evidence) -> bool:
        """证据是否能在这份输入文本里逐字找到（§6 铁律）。

        2026-11-06 收紧（4-bot 6-1）：判的是**本事务**范围（`tx_text`），不再是整份文件。
        整份文件级判定的问题不是"抓不到错"，而是"永远放过"——同一份 .raw 里第 2 个事务的
        文本会让第 1 个事务的规则通过定位检查，于是"证据来自哪一笔"这件事没人检查。
        """
        if not evidence:
            return False
        return evidence in self.tx_text

    def emit(self, rule_id, *, evidence, where, header=None, rationale,
             severity=None, title=None):
        """产出一条信号；证据不可复核时降级为 skipped。"""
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
            transaction=self.transaction,
        )
        self._records.append((self._seq, finding))
        self._seq += 1
        self._mark(rule_id, "hit")

    def skip(self, rule_id, reason):
        """登记一条「证据不足，无法判定」；同一 (规则, 原因) 只记一次。

        meta id（``cookie.parse-error``）不受 ``rules`` 白名单约束：它是解析失败的
        事实记录，不是某条规则的判定结果。
        """
        if rule_id not in self.enabled and rule_id not in META_RULE_IDS:
            return
        key = (rule_id, reason)
        self._status.setdefault(rule_id, set()).add("skipped")
        if key in self._skipped_seen:
            return
        self._skipped_seen.add(key)
        self.skipped.append(key)

    # -- 证据工具 -----------------------------------------------------------
    @staticmethod
    def line_of(raw_name, raw_value) -> str:
        """把 ``(原始名, 原始值)`` 拼回一行的原文（evidence 首选形式）。"""
        return f"{raw_name}:{raw_value}"

    def first_value(self, headers, name, credit_rule_id):
        """取某头的第一个值；重复时按 §4.1 记「重复头只判第一条」。

        返回 ``(值, 原始名, 整行原文)``；头不存在返回 ``None``。
        ``credit_rule_id`` 是**真正在判这个值**的规则名（裁决 §A-9：名字不能挂错）。
        """
        pairs = headers.get_all_raw(name)
        if not pairs:
            return None
        if len(pairs) > 1:
            self.skip(credit_rule_id, "重复头只判第一条")
        raw_name, raw_value = pairs[0]
        return raw_value.strip(), raw_name, self.line_of(raw_name, raw_value)

    def sorted_findings(self) -> list[tuple[int, Finding]]:
        """稳定排序：severity 降序 → rule_id → evidence 偏移 → 事务 → 生成序。"""
        def key(item):
            seq, finding = item
            offset = self.text.find(finding.evidence)
            if offset < 0:
                offset = len(self.text)
            return (
                -SEVERITY_ORDER[finding.severity],
                finding.rule_id,
                offset,
                finding.transaction,
                seq,
            )

        return sorted(self._records, key=key)


# ---------------------------------------------------------------------------
# 规则实现：§3.1 Cookie
# ---------------------------------------------------------------------------
_COOKIE_RULES = (
    "cookie.missing-httponly",
    "cookie.missing-secure",
    "cookie.missing-samesite",
    "cookie.samesite-none-without-secure",
    "cookie.domain-too-wide",
    "cookie.expires-too-long",
    "cookie.prefix-violation",
    "cookie.session-cookie-on-auth",
)


_FOLDED_SET_COOKIE_REASON = (
    "Set-Cookie 存在续行（obs-fold，行首为空白）：属性可能被拆到下一行，"
    "而本工具按「续行不并入上一个头」解析（防篡改证据），因此看不到那部分属性。"
    "无法区分「真没写」与「写在续行上」，这批 Cookie 规则一律不判"
)


def _has_folded_set_cookie(response) -> bool:
    """这条响应里是否存在**紧跟 Set-Cookie 的 obs-fold 续行**。

    背景（2026-11-06 修的真实误报）：obs-fold 是 RFC 7230 §3.2.4 已废弃但现实中仍存在的
    形态——长头被折成多行，续行以 SP/HTAB 开头。parser 有意**不并入**上一个头的值
    （避免篡改证据，见 ``tests/test_http_parser.py`` 的 obs-fold 用例），续行因此解析失败、
    进 ``headers.invalid_lines``，`Set-Cookie` 的 `raw_value` 只剩首行（如 ``sid=abc;``）。

    后果不是漏报而是**猜报**：属性明明写在续行上，三条「缺 HttpOnly / 缺 Secure /
    缺 SameSite」照样产出，客户拿到的是一条他没犯的错。loader 其实已经在 notes 里写了
    「头属性判定可能不完整」，但结论层没有据此降级 —— 知道不确定却照下结论，
    正好违反项目铁律「宁可漏报不许猜报」。

    判据只看行结构，不做任何值推断：续行（行首空白）紧跟在某个 ``Set-Cookie`` 之后即为真。
    """
    lines = getattr(getattr(response, "headers", None), "raw_lines", None) or ()
    last_name = None
    for line in lines:
        if not line or not line.strip():
            continue
        if line[:1] in (" ", "\t"):
            if last_name == "set-cookie":
                return True
            continue
        name, sep, _value = line.partition(":")
        last_name = name.strip().lower() if sep else None
    return False


def _rule_cookies(ctx):
    """§3.1 八条 Cookie 规则：逐条独立判定，多值不合并。"""
    response = ctx.response
    if response is None:
        for rule_id in _COOKIE_RULES:
            ctx.na(rule_id)
        return                      # 不适用，不进 skipped（裁决 §B-F3）

    # N10：头块被截断时，「没看到 Set-Cookie」不等于「没有 Set-Cookie」。
    # 与下面 obs-fold 分支同构：整族逐条 skipped，既不说没问题，也不猜有问题。
    if _response_headers_truncated(ctx):
        _skip_header_face_rules(ctx, "cookie.")
        return

    pairs = response.headers.get_all_raw("Set-Cookie")
    if not pairs:
        # v1.5：HAR 常把 Cookie 只写进 response.cookies 数组、不写 Set-Cookie 头。
        # 这种情况下「不适用」会被读成「没有 cookie 问题」——必须显式记 skipped。
        if getattr(ctx.exchange, "har_ignored", {}).get("cookies"):
            reason = ("HAR 只给了 response.cookies 数组、没有 Set-Cookie 头："
                      "本工具的 cookie 属性规则只看 Set-Cookie，因此对这些输入未判定")
            for rule_id in _COOKIE_RULES:
                # 逐条记 skipped：只记一个 meta id 不会改变覆盖率表，
                # 读者看到的仍是 not-applicable，等于白记。
                ctx.skip(rule_id, reason)
            return
        return                      # 不适用

    # 2026-11-06：Set-Cookie 有续行（obs-fold）时属性可能被拆到下一行，
    # 此时任何「属性缺失」结论都不可靠 —— 整族 cookie 规则逐条记 skipped，
    # 与上面 HAR 分支同构：既不说「没问题」，也不猜「有问题」。
    if _has_folded_set_cookie(response):
        for rule_id in _COOKIE_RULES:
            ctx.skip(rule_id, _FOLDED_SET_COOKIE_REASON)
        return

    valid = []
    for raw_name, raw_value in pairs:
        cookie = parse_set_cookie(raw_name, raw_value)
        if cookie.malformed:
            # 裁决 §A-8：畸形统一记一条 meta 记录，8 条规则不再各记一遍
            ctx.skip(PARSE_ERROR_RULE_ID, "Set-Cookie 缺少 name=value，不猜")
            # 3BOT-03：只记 meta id 会让覆盖率看到 not-triggered，读成"没机会判"；
            # 事实是"有 Set-Cookie 却解析失败"→ 逐条记 skipped。
            for rule_id in _COOKIE_RULES:
                ctx.skip(rule_id, "Set-Cookie 缺少 name=value，属性无法判定")
            continue
        valid.append(cookie)

    for cookie in valid:
        _judge_cookie(ctx, cookie)


def _is_deletion_cookie(cookie: Cookie, as_of) -> bool:
    """这条 Set-Cookie 是不是**删除指令**（`Max-Age=0` 或 `Expires` 已过期且值为空）。

    1.6.0 F11：删除型 Cookie 没有可保护的对象——它让浏览器把已有的同名 Cookie 删掉。
    对一条删除指令报「缺 HttpOnly / 缺 Secure / 缺 SameSite」是纯误报：
    这条 Cookie 不会被存下来，也就没有可被脚本读取或明文发送的东西。

    时间基准必须用 `ctx.as_of`（固定基准），不读当前时刻——否则同一份抓包隔天重跑
    结论可能不一样。
    """
    # 值的部分**不参与**判定：RFC 6265 §5.3 第 11 步写得很清楚——
    # Max-Age ≤ 0 或 Expires 已过 → 立即过期，与 value 是什么无关
    # （`sid=x; Max-Age=0` 同样是删除指令，浏览器照删不误）。
    max_age = cookie.get("max-age")
    if max_age is not None:
        try:
            seconds = int(str(max_age).strip())
        except (TypeError, ValueError):
            # RFC 6265 §5.2.2：Max-Age 不是整数 → 该属性被忽略，落到 Expires。
            seconds = None
        if seconds is not None:
            # RFC 6265 §5.3：**Max-Age 优先**——两个属性同时出现时只看 Max-Age，
            # 完全不看 Expires。所以 `Max-Age=3600; Expires=1970` 这枚 cookie
            # 还活 1 小时，**不是**删除指令（按"或"关系判会把它误当删除、四条都不报）。
            return seconds <= 0
    expires = cookie.get("expires")
    if expires:
        try:
            moment = parsedate_to_datetime(expires.strip())
        except (TypeError, ValueError, IndexError):
            return False
        if moment is None:
            return False
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment <= as_of
    return False


def _judge_cookie(ctx, cookie: Cookie):
    """对一条 Set-Cookie 跑完全部 8 条判据（先统一标 checked，出信号再覆盖）。"""
    # F11：删除指令没有可保护的对象 → 四条判定**一条都不标 checked**（覆盖率会记
    # not-applicable）。不许记 clean：clean 读作"这枚 cookie 合规"，而它根本不会被存。
    if _is_deletion_cookie(cookie, ctx.as_of):
        for rule_id in _COOKIE_RULES:
            ctx.na(rule_id)
        return

    tier = session_name_tier(cookie.name)
    severity = session_name_severity(tier)
    who = {
        "explicit": "会话类 Cookie（显式名单）",
        "multi": "会话类 Cookie（命中多个名单词）",
        "segment": "会话类 Cookie（段名命中）",
        "plain": "普通 Cookie",
    }[tier]
    evidence = cookie.raw_line
    for rule_id in _COOKIE_RULES:
        ctx.checked(rule_id)

    # 2BOT-2：`Set-Cookie: sid=abc; =HttpOnly; Secure` 里 `=HttpOnly` 是畸形属性。
    # 不能据此报「缺少 HttpOnly」（证据里明明有），也不能假装它存在（浏览器会忽略）。
    # 受影响的那条规则记 skipped：既不与证据矛盾，也不下无依据的结论。
    _bad_attrs = getattr(cookie, "malformed_attributes", ())
    _unknown_attrs = set()
    _attr_rule = {"httponly": "cookie.missing-httponly",
                  "secure": "cookie.missing-secure",
                  "samesite": "cookie.missing-samesite"}
    for _token in _bad_attrs:
        # 4-bot P4-4：一个畸形段里可能带多个词或引号（`=HttpOnly Secure`、
        # `="HttpOnly"`）。只按整段比对会漏，落回"没声明"分支就与证据矛盾。
        # 所以切词后逐个比对，任一词命中属性名就记 skip。
        _words = [w.strip("'\"=;").lower() for w in _token.replace("'", " ").replace('"', " ").split()]
        _hits = [w for w in _words if w in _attr_rule]
        if not _hits:
            _single = _token.lstrip("=").strip().strip("'\"").lower()
            _hits = [_single] if _single in _attr_rule else []
        for _candidate in _hits:
            _unknown_attrs.add(_candidate)
            ctx.skip(_attr_rule[_candidate],
                     f"Set-Cookie 属性写法畸形（{_token}）：无法判定是否声明了 "
                     f"{_candidate}，不猜")

    # cookie.missing-httponly
    # 1.6.0 P0-2：文案分三类，因为**同一个"缺 HttpOnly"在三种 cookie 上处置完全不同**：
    #   · CSRF 令牌（`_xsrf` / `csrftoken`）→ 前端必须用 JS 读出它回填请求头，
    #     加 HttpOnly 会直接打断登录/提交。写"影响相对较低"会引导客户去补，
    #     补完就坏 —— 这是最容易造成真实故障的一句误导。
    #   · 统计/追踪类（`_ga` / `_fbp`…）→ 不是凭据，缺 HttpOnly 的收益取决于是否有 XSS，
    #     属可选加固；档位由 actions.effective_action 按 severity=info 降 optional。
    #   · 其余 → 保留原判，但把"名字不像会话凭据"标明是**按名字推断、未确认**。
    #     E0：抓包里没有用途证据，不能把推断写成事实。
    if "httponly" not in _unknown_attrs and not cookie.has("httponly"):
        if _is_csrf_token_cookie_name(cookie.name):
            # 只改文案，**不动 severity**：这类 cookie 的档位由 ignore 处置承载
            # （IGNORE_REASONS["cookie.missing-httponly"] 写的就是这批），
            # 名字仍是会话凭据级（medium）——"它是凭据，所以不能加 HttpOnly"，
            # 而不是"它不重要"。降 severity 会让摘要里的凭据级信号凭空变少。
            _httponly_severity = severity
            _httponly_rationale = (
                f"「{cookie.name}」是 CSRF 令牌 Cookie：前端必须用 JS 读出它再回填到请求头或表单，"
                "**不能加 HttpOnly** —— 加了前端读不到 token，登录与提交会直接失败。"
                "所以这条不是漏配，是有意不加；该防的是 CSRF 本身（SameSite + 服务端 token 校验）。"
            )
        elif _is_analytics_cookie_name(cookie.name):
            _httponly_severity = "info"
            _httponly_rationale = (
                f"「{cookie.name}」按名字属统计/追踪类（名字推断，抓包未证实其用途），"
                "不是登录态；缺 HttpOnly 的可利用面取决于该页面是否存在 XSS。"
                "加 HttpOnly 无实际收益、也不影响统计上报，属可选加固。"
            )
        else:
            _httponly_severity = severity
            _httponly_rationale = (
                f"{who}「{cookie.name}」没有 HttpOnly 属性，脚本可读"
                + ("；名字属会话凭据，一旦被脚本读取影响更大。"
                   if severity == "medium"
                   else "；名字不像会话凭据（按名字推断，未确认），影响相对较低。")
            )
        ctx.emit(
            "cookie.missing-httponly", evidence=evidence, where="response",
            header="Set-Cookie", severity=_httponly_severity,
            rationale=_httponly_rationale,
        )

    # cookie.missing-secure
    if "secure" not in _unknown_attrs and not cookie.has("secure"):
        ctx.emit(
            "cookie.missing-secure", evidence=evidence, where="response",
            header="Set-Cookie", severity=severity,
            rationale=(
                f"{who}「{cookie.name}」没有 Secure 属性"
                + ("；明文传输下缺少 Secure 正是真实风险（裁决 §A-10）。"
                   if ctx.https_hint is False
                   else "，在明文信道上可能被发出。")
            ),
        )

    # cookie.missing-samesite（3.0-B.4-E4）：只认 strict / lax / none 三个合法值。
    # 取值无法识别时浏览器会忽略整个属性，效果与"没写"相同——所以按未设置判，
    # 而不是安静地当成"配过了"。两种处境的判法必须一致，否则同一份风险两套口径。
    _same_site_raw = cookie.get("samesite")
    _same_site = (_same_site_raw or "").strip().lower()
    if "samesite" not in _unknown_attrs and _same_site not in ("strict", "lax", "none"):
        _shown = (_same_site_raw or "").strip() or "（空值）"
        _why = (f"「{cookie.name}」的 SameSite 取值「{_shown}」无法识别，"
                "浏览器会忽略该属性（等同于未设置）；现代浏览器默认按 Lax 处理，"
                "旧内核则按「不设」处理（会被跨站请求携带）。"
                if _same_site_raw is not None else
                f"「{cookie.name}」没有 SameSite 属性，跨站请求可能带上它"
                "（浏览器默认策略因版本而异，不能当作已设置）。")
        # 2-bot P2：属性存在但取值不可识别时，仍报「缺少 SameSite 属性」会与同一份
        # 产物里的 skip_reason（「取值无法识别」）互斥——客户会去补一个已经写了的属性。
        # 状态不变（浏览器忽略该属性 = 等同没有保护，仍是隐患），只把标题改成与事实一致。
        ctx.emit(
            "cookie.missing-samesite", evidence=evidence, where="response",
            header="Set-Cookie",
            title=("Set-Cookie 的 SameSite 取值无效（浏览器会忽略该属性）"
                   if _same_site_raw is not None else None),
            rationale=_why,
        )

    # cookie.samesite-none-without-secure
    same_site = cookie.get("samesite")
    if same_site is not None and same_site.strip().lower() not in ("strict", "lax", "none"):
        # 3BOT-04：`SameSite="None"` 解析不出。旧实现什么都不做，规则落成 clean——
        # 读起来像"这条 cookie 的 SameSite 没问题"，实际是"没解析出来"。
        ctx.skip("cookie.samesite-none-without-secure",
                 f"SameSite 取值「{same_site.strip()}」无法识别，无法判定跨站策略")
    elif (same_site is not None and same_site.strip().lower() == "none"
          and not cookie.has("secure")):
        ctx.emit(
            "cookie.samesite-none-without-secure", evidence=evidence,
            where="response", header="Set-Cookie",
            rationale=(
                f"「{cookie.name}」声明 SameSite=None 却没有 Secure："
                "现代浏览器会直接丢弃该 Cookie，行为与预期不一致。"
            ),
        )

    _judge_cookie_domain(ctx, cookie, evidence)
    _judge_cookie_expiry(ctx, cookie, evidence)
    _judge_cookie_prefix(ctx, cookie, evidence)

    # cookie.session-cookie-on-auth（任一级会话名都算）
    if tier != "plain" and not cookie.has("max-age") \
            and not cookie.has("expires"):
        ctx.emit(
            "cookie.session-cookie-on-auth", evidence=evidence,
            where="response", header="Set-Cookie",
            rationale=(
                f"鉴权相关 Cookie「{cookie.name}」既无 Max-Age 也无 Expires："
                "关闭浏览器即失效，可能是有意设计，仅作提示。"
            ),
        )


def _judge_cookie_domain(ctx, cookie: Cookie, evidence: str):
    """§3.1 注 + 裁决 §B-F4：单标签域 → medium；``localhost`` / 空值 → skipped。"""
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
        # X2：真正过宽但合法的 .example.com 需要 PSL，本项目不判（已知局限）
        return
    ctx.emit(
        "cookie.domain-too-wide", evidence=evidence, where="response",
        header="Set-Cookie", severity="info",
        rationale=(
            f"「{cookie.name}」的 Domain={value} 去掉前导点后只剩一段"
            f"「{normalized}」——这是公共后缀形态：RFC 6265bis 要求浏览器**直接丢弃**"
            "这类 Cookie，登录态根本不会保存。所以它是配置错误（功能失效），"
            "不是「任意子域都能收到」的安全风险。"
            "本工具无公共后缀表，真正过宽但合法的 .example.com 不判。"
        ),
    )


def _judge_cookie_expiry(ctx, cookie: Cookie, evidence: str):
    """§3.1：Max-Age > 1 年，或 Expires 晚于 as_of + 400 天。"""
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
        if moment > ctx.as_of + timedelta(days=EXPIRES_LIMIT_DAYS):
            ctx.emit(
                "cookie.expires-too-long", evidence=evidence, where="response",
                header="Set-Cookie",
                rationale=(
                    f"「{cookie.name}」的 Expires={expires.strip()} 距固定基准 "
                    f"{ctx.as_of.date()} 超过 400 天（基准固定，保证隔天重跑结论一致）。"
                ),
            )


def _judge_cookie_prefix(ctx, cookie: Cookie, evidence: str):
    """§3.1：``__Secure-`` / ``__Host-`` 前缀约束（前缀大小写敏感）。"""
    problems = []
    secured = cookie.has("secure")
    path = cookie.get("path")

    if cookie.name.startswith(SECURE_PREFIX):
        if not secured:
            problems.append("__Secure- 前缀要求 Secure")
    elif cookie.name.startswith(HOST_PREFIX):
        if not secured:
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
    # §2.6 新增
    "header.x-xss-protection-legacy",
    "header.csp-missing",
    "header.csp-wildcard-allowlist",
    "header.csp-report-only-only",
    "header.missing-permissions-policy",
    # §2.7 新增
    "header.missing-coop",
    "header.missing-coep",
    "header.missing-corp",
    "header.referrer-policy-unsafe",
    "header.cross-domain-policies-not-none",
    # v1.5 新增（HTTP/2 协议层可判项，不需要帧层语义）
    "header.h2-connection-specific",
)


TRUNCATED_HEADERS_REASON = (
    "响应头块未以空行结束（抓包可能在头部中途截断）："
    "此时看不到头 ≠ 服务器没发，故记「证据不足」而不按缺头判定"
)


def _response_headers_truncated(ctx) -> bool:
    """N10：头块在 EOF 处被截断（loader 交回的结构化事实）。"""
    return "response" in (getattr(ctx.exchange, "unterminated_headers", ()) or ())


def _skip_header_face_rules(ctx, prefix: str) -> None:
    for spec in _RULE_SPECS:
        if spec.rule_id.startswith(prefix):
            ctx.skip(spec.rule_id, TRUNCATED_HEADERS_REASON)


def _rule_response_headers(ctx):
    """§3.2 响应头安全项规则。响应缺失 → 全部不适用（不进 skipped）。"""
    if ctx.response is None:
        return
    if _response_headers_truncated(ctx):
        # 头块都没读全，逐条判「缺哪个头」就是在拿"没抓到"当"没有"
        _skip_header_face_rules(ctx, "header.")
        return
    _rule_hsts(ctx)
    _rule_nosniff(ctx)
    _rule_frame_options(ctx)
    _rule_csp(ctx)
    _rule_cors(ctx)
    _rule_server_version(ctx)
    _rule_referrer_policy(ctx)
    _rule_cache_on_sensitive(ctx)
    _rule_xss_protection(ctx)      # §2.6-R1
    _rule_csp_gap(ctx)            # §2.6-R2 / R4
    _rule_csp_wildcard(ctx)       # §2.6-R3
    _rule_permissions_policy(ctx)  # §2.6-R5
    _rule_cross_origin(ctx)        # §2.7 前三条（受 HTML+2xx 门）
    _rule_cross_domain_policies(ctx)  # §2.7-R4（不限内容类型）
    _rule_h2_connection_specific(ctx)  # v1.5：HTTP/2 禁用的连接专属头


def _rule_hsts(ctx):
    """header.missing-hsts / header.hsts-short-max-age。

    S1（RFC 6797 §8）：非安全传输收到的 HSTS 头 UA **必须忽略**，
    所以明文响应上这两条都 `not-applicable`——**不许记 clean**
    （clean 的含义是"检查过且正确"，这里根本没生效）。
    """
    response = ctx.response
    if ctx.https_hint is False:
        ctx.na("header.missing-hsts")
        ctx.na("header.hsts-short-max-age")
        return                      # 明文：两条都 not-applicable，不标 checked
    if ctx.https_hint is None:
        # X1：未知 ≠ 检查过。clean 会让覆盖审计把没查过的算成查过了
        reason = "传输方式未知（https_hint=None），无法判断 HSTS 是否生效"
        ctx.skip("header.missing-hsts", reason)
        ctx.skip("header.hsts-short-max-age", reason)
        return
    pairs = response.headers.get_all_raw("Strict-Transport-Security")
    if not pairs:
        if ctx.https_hint is True:
            ctx.emit(
                "header.missing-hsts", evidence=response.start_line,
                where="response", header="Strict-Transport-Security",
                title="HSTS 未声明（响应里没有这个头）",
                rationale=(
                    "已知是 HTTPS 响应，该头整行不存在（Strict-Transport-Security）："
                    "无法告诉浏览器后续强制走 HTTPS。证据取本响应起始行。"
                ),
            )
        elif ctx.https_hint is None:
            ctx.skip("header.missing-hsts", "未知是否 HTTPS")
        # https_hint is False：HSTS 无意义 → 不适用，不进 skipped
        return

    ctx.checked("header.missing-hsts")
    found = ctx.first_value(response.headers, "Strict-Transport-Security",
                            "header.hsts-short-max-age")
    value, _, line = found
    match = _HSTS_MAX_AGE_RE.search(value)
    if not match:
        # P0-3：头存在但**无法解析出 max-age**（空值 / `max-age=abc` / 只写
        # includeSubDomains）时，浏览器按 RFC 6797 §6.1 把它当"不存在"处理——
        # 也就是 HSTS 保护没生效。原来这里只 skip 兄弟规则就 return，
        # missing-hsts 停在 checked → 覆盖率读成 clean（"检查过、没问题"）。
        ctx.emit(
            "header.missing-hsts", evidence=line, where="response",
            header="Strict-Transport-Security", severity="low",
            title="HSTS 已声明但无效（无可解析的 max-age）",
            rationale=(
                "Strict-Transport-Security 存在，但里面没有可解析的 max-age："
                "RFC 6797 §6.1 要求 UA 忽略不合规的策略头，等同没有下发 HSTS。"
                "要生效必须写成 `max-age=<秒数>`（例如 `max-age=31536000`）。"
            ),
        )
        ctx.skip("header.hsts-short-max-age", "HSTS 缺少可解析的 max-age")
        return
    ctx.checked("header.hsts-short-max-age")
    max_age = int(match.group(1))
    if max_age == 0:
        # S2：显式关闭 ≠ 配置正确，与 C1（unsafe-none）同一原则
        ctx.emit(
            "header.missing-hsts", evidence=line, where="response",
            header="Strict-Transport-Security", severity="low",
            title="HSTS 被显式关闭（max-age=0）",
            rationale=(
                "Strict-Transport-Security 的 max-age=0：这等于**删除**已下发的策略，"
                "与不设该头等价（显式关闭不是配置正确）。"
            ),
        )
        return
    if max_age < HSTS_MIN_MAX_AGE:
        ctx.emit(
            "header.hsts-short-max-age", evidence=line, where="response",
            header="Strict-Transport-Security",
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
            "header.missing-nosniff", evidence=response.start_line,
            where="response", header="X-Content-Type-Options",
            rationale=(
                "该头整行不存在（X-Content-Type-Options: nosniff），"
                "浏览器可能自行嗅探类型。证据取本响应起始行。"
            ),
        )
        return
    ctx.checked("header.missing-nosniff")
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


_ANY_ORIGIN_TOKENS = frozenset({"*", "https:", "http:", "https://*",
                                "http://*", "*://*", "data:", "filesystem:"})


def _csp_frame_ancestors_sources(headers) -> list[str]:
    """取 CSP（含 Report-Only）里 ``frame-ancestors`` 的来源列表。"""
    sources = []
    for name in ("Content-Security-Policy", "Content-Security-Policy-Report-Only"):
        for value in headers.get_all(name):
            for directive in value.split(";"):
                tokens = directive.strip().split()
                if tokens and tokens[0].lower() == "frame-ancestors":
                    sources.extend(token.strip().strip("'\"").lower()
                                   for token in tokens[1:])
    return sources


def _csp_frame_ancestors_is_any(sources) -> bool:
    """frame-ancestors 是否放行任意来源（E2）。"""
    return any(token in _ANY_ORIGIN_TOKENS for token in sources)


def _csp_has_frame_ancestors(values) -> bool:
    """CSP 里是否出现 ``frame-ancestors`` 指令名（只按指令名匹配）。"""
    for value in values:
        for directive in value.split(";"):
            tokens = directive.strip().split()
            if tokens and tokens[0].lower() == "frame-ancestors":
                return True
    return False


def _response_is_html(headers) -> bool:
    """响应是否按 HTML 处理（裁决 §B-F5）：HTML 媒体类型或**没有** Content-Type。"""
    content_types = headers.get_all("Content-Type")
    if not content_types:
        return True
    media_type = content_types[0].split(";")[0].strip().lower()
    return media_type in HTML_MEDIA_TYPES


def _csp_enforced_frame_ancestors(headers) -> list[str]:
    """**强制** CSP 里的 ``frame-ancestors`` 来源列表（2.7.9-Z2）。

    只看 ``Content-Security-Policy``；Report-Only 不算生效。
    没有该指令时返回空列表。
    """
    sources: list[str] = []
    for value in headers.get_all("Content-Security-Policy"):
        for directive in value.split(";"):
            tokens = directive.strip().split()
            if tokens and tokens[0].lower() == "frame-ancestors":
                sources.extend(token.strip().strip("'\"").lower()
                               for token in tokens[1:])
    return sources


def _enforced_frame_ancestors(headers) -> list[str] | None:
    """只看**强制** CSP 的 frame-ancestors（Report-Only 不算生效）。

    返回来源列表；没有该指令返回 ``None``。
    """
    for value in headers.get_all("Content-Security-Policy"):
        for directive in value.split(";"):
            tokens = directive.strip().split()
            if tokens and tokens[0].lower() == "frame-ancestors":
                return [token.strip().strip("'\"").lower() for token in tokens[1:]]
    return None


def _frame_ancestors_any(sources) -> bool:
    """frame-ancestors 是否放行任意来源。"""
    return any(token in _ANY_ORIGIN_TOKENS for token in sources)


def _rule_frame_options(ctx):
    """header.missing-frame-options：按**最终生效的那一把锁**判（裁决 2.7.9）。

    判定顺序：
    1. 强制 CSP 有 ``frame-ancestors`` → 只看它，**忽略 XFO 的全部取值**
       （浏览器以 CSP 为准；此时 XFO 写 ALLOWALL 也不会削弱保护）
    2. 否则看 XFO：只有 ``DENY`` / ``SAMEORIGIN`` 合法，其余（ALLOW-FROM / ALLOWALL /
       空 / 无法识别）浏览器会丢弃整个头 → fail open → 报
    3. Report-Only 里的 frame-ancestors **不算生效**
    """
    response = ctx.response
    severity = "medium" if _response_is_html(response.headers) else "info"
    low_reason = "" if severity == "medium" else "非 HTML 响应，帧保护需求低。"

    ancestors = _enforced_frame_ancestors(response.headers)
    if ancestors is not None:
        ctx.checked("header.missing-frame-options")
        if ancestors and not _frame_ancestors_any(ancestors):
            return                  # 'none' / 'self' / 明确来源列表 → 有效保护
        ctx.emit(
            "header.missing-frame-options", evidence=response.start_line,
            where="response", header="Content-Security-Policy", severity=severity,
            rationale=(
                "强制 CSP 的 frame-ancestors 是任意来源形态（"
                + ("、".join(sorted(set(ancestors))) or "空指令")
                + "）：任意站点都能嵌入本页，与没有帧保护等价；"
                "此时 X-Frame-Options 不生效，浏览器以 CSP 为准。"
                "证据取本响应起始行。只按指令名与来源标记匹配，未做完整语义解析。"
                + low_reason
            ),
        )
        return

    pairs = response.headers.get_all_raw("X-Frame-Options")
    if not pairs:
        ctx.emit(
            "header.missing-frame-options", evidence=response.start_line,
            where="response", header="X-Frame-Options", severity=severity,
            rationale=(
                "该头整行不存在（X-Frame-Options），强制 CSP 里也没有 "
                "frame-ancestors：缺少帧嵌入限制信号。证据取本响应起始行。" + low_reason
            ),
        )
        return

    ctx.checked("header.missing-frame-options")
    raw_name, raw_value = pairs[0]
    legal = {"deny", "sameorigin"}
    value = raw_value.strip()
    if value.lower() in legal:
        return                      # 合法且有效 → clean
    ctx.emit(
        "header.missing-frame-options", evidence=ctx.line_of(raw_name, raw_value),
        where="response", header=raw_name, severity=severity,
        rationale=(
            ("X-Frame-Options 头存在但值为空（§4.3 视为存在但无效），等效于没有帧保护。" if not value else "")
            + f"X-Frame-Options 的值 {value!r} 不是合法值（合法值只有 DENY / SAMEORIGIN）："
            "ALLOW-FROM 已废弃、其它取值浏览器会**丢弃整个头**（fail open），"
            "等于没有帧保护。强制 CSP 里也没有 frame-ancestors 兜底。"
            "只按头名与值匹配，未做完整语义解析。" + low_reason
        ),
    )


_CSP_WILDCARD_TOKENS = frozenset({"*", "https://*", "http://*", "*://*",
                                   "https:", "http:"})
_STATUS_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")


def _status_code(response) -> int:
    """从响应起始行取状态码；取不到返回 0。"""
    match = _STATUS_RE.search(response.start_line or "")
    return int(match.group(1)) if match else 0


def _csp_applicable(response):
    """G7：1xx/204/304/3xx 没有可渲染文档 → CSP 类规则 not-applicable。

    返回 ``(是否适用, 备注)``；2xx 且没有 Content-Type 时按 HTML 假档处理。
    """
    status = _status_code(response)
    if 100 <= status < 200 or status in (204, 304) or 300 <= status < 400:
        return False, f"状态码 {status} 没有可渲染的文档，CSP 类规则不适用"
    if not response.headers.get_all("Content-Type"):
        return True, "（无 Content-Type，按 HTML 假档处理，需人工确认）"
    media = response.headers.get_all("Content-Type")[0].split(";")[0].strip().lower()
    if media in HTML_MEDIA_TYPES:
        return True, ""
    return False, f"Content-Type 是 {media}，不是 HTML"


def _csp_values(headers, ctx_line_of):
    """G9：取该头**全部**值的 ``(值, 原始名, 整行原文)``，不记"只判第一条"的 skip。"""
    values = []
    for raw_name, raw_value in headers.get_all_raw("Content-Security-Policy"):
        values.append((raw_value.strip(), raw_name, ctx_line_of(raw_name, raw_value)))
    return values


def _rule_xss_protection(ctx):
    """§2.6-R1（G4/G5）：启用态才报；脏值只报警、不替人下结论。"""
    response = ctx.response
    pairs = response.headers.get_all_raw("X-XSS-Protection")
    if not pairs:
        # 观测对象（该头）没出现 → not-triggered，与 cookie/CSP 同口径。
        return                      # 缺它不算问题 → 不适用，不进 skipped
    ctx.checked("header.x-xss-protection-legacy")
    raw_name, raw_value = pairs[0]
    value = raw_value.strip()
    line = ctx.line_of(raw_name, raw_value)
    switch = value.split(";", 1)[0].strip()
    if switch == "0":
        return                      # 推荐值，不报
    if switch == "1":
        reason = "X-XSS-Protection 处于启用态（值 1）"
    else:
        reason = ("X-XSS-Protection 的值无法判断是否启用（值 "
                  + (repr(value) if value else "为空")
                  + "，需人工确认）")
    ctx.emit(
        "header.x-xss-protection-legacy", evidence=line, where="response",
        header=raw_name,
        rationale=(
            reason
            + "。该头已被现代浏览器移除或忽略，旧版 XSS 过滤器本身可被用于"
              "绕过 CSP 或放大 XSS；正确的处理是显式写成 X-XSS-Protection: 0。"
              "删除该头不等于关闭（旧内核仍默认启用），因此不把删除当推荐动作。"
        ),
    )


def _rule_h2_connection_specific(ctx):
    """v1.5：HTTP/2 响应里的连接专属头（RFC 9113 §8.2.2 明确禁止）。

    只判「版本串是 HTTP/2 + 文本头里出现禁用头」这一件事，**不碰帧层**：
    这是本工具在 HTTP/2 上唯一能拿真证据的判据。

    出现这类头的常见原因是中间设备把 HTTP/1.1 的头原样转发进了 h2 连接（降级代理），
    所以文案要写成「先查代理」而不是「赶紧删头」——删了可能下次又被加回来。
    """
    response = ctx.response
    version = (getattr(response, "version", "") or "").upper()
    if not version.startswith("HTTP/2"):
        ctx.na("header.h2-connection-specific")
        return                      # 不是 h2 → 本条不适用（不标 checked）
    ctx.checked("header.h2-connection-specific")
    for name in H2_FORBIDDEN_HEADERS:
        for raw_name, raw_value in response.headers.get_all_raw(name):
            # RFC 9113 §8.2.2：`te` 只允许取值为 "trailers"，其余一律禁止
            if name == "te" and raw_value.strip().lower() == "trailers":
                continue
            ctx.emit(
                "header.h2-connection-specific",
                evidence=ctx.line_of(raw_name, raw_value), where="response",
                header=raw_name,
                rationale=(
                    f"HTTP/2 连接里出现了连接专属头 `{raw_name}`。"
                    "RFC 9113 §8.2.2 规定 HTTP/2 不允许这类头（连接语义由帧层管理），"
                    "常见成因是 CDN/反向代理把 HTTP/1.1 的头原样透传过来。"
                    "先确认是哪个中间设备加的，再让它按协议改写；"
                    "只在前端删头，下一次转发还会回来。是否影响可用性取决于该设备的行为。"
                ),
            )


_CSP_DIRECTIVES = frozenset({
    "default-src", "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src",
    "connect-src", "media-src", "object-src", "frame-src", "child-src",
    "worker-src", "manifest-src", "prefetch-src", "fenced-frame-src",
    "navigate-to", "form-action", "frame-ancestors", "base-uri", "sandbox",
    "report-uri", "report-to", "upgrade-insecure-requests",
    "block-all-mixed-content", "require-sri-for", "plugin-types",
    "trusted-types", "require-trusted-types-for",
})

# 4-bot A1：只写上报指令的 CSP 不产生任何限制，不能算"有可用策略"。
_CSP_REPORTING_ONLY = frozenset({"report-uri", "report-to"})
_CSP_ENFORCING_DIRECTIVES = _CSP_DIRECTIVES - _CSP_REPORTING_ONLY


def _csp_has_valid_directive(value: str) -> bool:
    """这条 CSP 值里是否**至少有一条能真正限制来源的指令**（3BOT-r2b + 4-bot A1）。

    `Content-Security-Policy: not-a-directive` 在旧实现里算"有头"→ 判 clean，
    可浏览器解析不出任何指令，等于拿到空策略。头存在不等于策略生效。

    4-bot A1：`report-uri` / `report-to` 是**上报指令**，不限制任何来源。
    整条 CSP 只写 `report-uri /csp-report` 时浏览器照样不拦脚本 →
    拿得到指令 ≠ 有策略。所以只有 ENFORCING 集合里的指令才算可用。
    """
    for part in (value or "").split(";"):
        words = part.split()
        if words and words[0].lower() in _CSP_ENFORCING_DIRECTIVES:
            return True
    return False


def _rule_csp_gap(ctx):
    """§2.6-R2/R4（G2/G3/G8/G9）：没有强制 CSP 的三种情形。"""
    response = ctx.response
    applicable, note = _csp_applicable(response)
    if not applicable:
        for rule_id in ("header.csp-missing", "header.csp-report-only-only",
                        "header.csp-wildcard-allowlist"):
            ctx.na(rule_id)
        return                      # 不适用 → not-applicable，不进 skipped
    enforced_values = _csp_values(response.headers, ctx.line_of)
    report_only_values = [
        (raw_value.strip(), raw_name, ctx.line_of(raw_name, raw_value))
        for raw_name, raw_value in
        response.headers.get_all_raw("Content-Security-Policy-Report-Only")
    ]
    has_nonempty = any(value != "" for value, _, _ in enforced_values)
    has_usable = any(_csp_has_valid_directive(value)
                     for value, _, _ in enforced_values if value)
    if not enforced_values and report_only_values:
        # G2：CSP 完全不存在 + 有 RO → 只报 R4（R2 留给「完全没有任何 CSP」）
        ctx.checked("header.csp-missing")
        ctx.checked("header.csp-report-only-only")
        ctx.emit(
            "header.csp-report-only-only", evidence=report_only_values[0][2],
            where="response", header=report_only_values[0][1],
            rationale=(
                "只有 Content-Security-Policy-Report-Only：该头只上报违规、"
                "不拦截任何请求，等于长期停在「观察模式」，不能替代强制策略。"
            ),
        )
        return
    if has_usable:
        ctx.checked("header.csp-missing")
        # 4-bot A2：有可用 CSP 时 RO 规则也必须给结论，否则「有 RO 头」与
        # 「没有 RO 头」两份事实相反的输入会落到同一个状态（都是 not-triggered）。
        #   有 RO 头 → 判过（clean）；没有 RO 头 → 保持 not-triggered（观测对象没出现）。
        if report_only_values:
            ctx.checked("header.csp-report-only-only")
        return
    ctx.checked("header.csp-missing")
    empty_note = (
        "头存在但值为空，等效于没有策略。" if enforced_values and not has_nonempty else
        "头存在但没有一条浏览器能识别的指令，整条策略会被忽略，等效于没有策略。"
        if enforced_values else "")
    ctx.emit(
        "header.csp-missing", evidence=response.start_line, where="response",
        header="Content-Security-Policy",
        rationale=(
            "该 HTML 响应没有可用的 Content-Security-Policy。" + empty_note
            + note
            + "浏览器不会限制任何脚本/样式/框架来源。证据取本响应起始行。"
        ),
    )
    # G2：有 Report-Only 时，无论强制版是不存在还是空值，都同时报 R4（不互斥）
    if report_only_values:
        ctx.checked("header.csp-report-only-only")
        ctx.emit(
            "header.csp-report-only-only", evidence=report_only_values[0][2],
            where="response", header=report_only_values[0][1],
            rationale=(
                "只有 Content-Security-Policy-Report-Only：该头只上报违规、"
                "不拦截任何请求，等于长期停在「观察模式」，不能替代强制策略。"
            ),
        )


def _rule_csp_wildcard(ctx):
    """§2.6-R3（G1/G6/G9）：全部指令里的通配来源；高风险指令 medium，其余 info。"""
    response = ctx.response
    applicable, _ = _csp_applicable(response)
    if not applicable:
        return
    values = _csp_values(response.headers, ctx.line_of)
    report_values = [
        (value.strip(), name, ctx.line_of(name, value))
        for name, value in
        response.headers.get_all_raw("Content-Security-Policy-Report-Only")
    ]
    if not values and not report_values:
        return
    only_report_only = not values
    ctx.checked("header.csp-wildcard-allowlist")
    severe, mild = [], []
    evidence_line = None
    hit_from_report = False
    hit_header = "Content-Security-Policy"
    for value, _raw_name, line in list(values) + list(report_values):
        is_report_value = (value, _raw_name, line) in list(report_values)
        for directive in value.split(";"):
            tokens = directive.split()
            if not tokens:
                continue
            name = tokens[0].lower()
            for token in tokens[1:]:
                if token.strip().lower() not in _CSP_WILDCARD_TOKENS:
                    continue
                mark = f"{name}:{token.strip()}"
                if name in HIGH_RISK_CSP_DIRECTIVES:
                    severe.append(mark)
                else:
                    mild.append(mark)
                if evidence_line is None:
                    evidence_line = line
                    # P2-7：header 跟随命中值（Report-Only 里的弱来源不许记到强制头上）
                    hit_header = _raw_name
                    hit_from_report = is_report_value
    if not severe and not mild:
        return
    hits = severe + mild
    ctx.emit(
        "header.csp-wildcard-allowlist", evidence=evidence_line, where="response",
        header=hit_header,
        severity="info" if (hit_from_report or not severe) else "medium",
        rationale=(
            "CSP 里出现通配来源：" + "、".join(hits)
            + ("（仅出现在 Content-Security-Policy-Report-Only 里，当前页面并未拦截，"
               "属将来风险）" if hit_from_report
               else ("（高风险指令命中）" if severe else "（仅非脚本类指令命中，影响较低）"))
            + "。`*` / `https://*` / `http://*` / `https:` 都等于放行任意主机；"
              "应改成具体主机名，或改用 nonce/hash。只按指令名与来源标记匹配，"
              "未做完整 CSP 语法解析。"
        ),
    )


def _rule_permissions_policy(ctx):
    """§2.6-R5（G7）：只看有无，不判允许列表；不可渲染的响应不适用。"""
    response = ctx.response
    applicable, note = _csp_applicable(response)
    if not applicable:
        ctx.na("header.missing-permissions-policy")
        return
    pairs = response.headers.get_all_raw("Permissions-Policy")
    ctx.checked("header.missing-permissions-policy")
    if pairs and pairs[0][1].strip() != "":
        return
    ctx.emit(
        "header.missing-permissions-policy", evidence=response.start_line,
        where="response", header="Permissions-Policy",
        rationale=(
            "该 HTML 响应没有 Permissions-Policy"
            + ("（头存在但值为空）" if pairs else "")
            + note
            + "：无法限制摄像头、麦克风、地理位置等浏览器特性。"
              "本轮只看有无，不校验允许列表内容。证据取本响应起始行。"
        ),
    )


_CROSS_ORIGIN_HEADERS = (
    ("Cross-Origin-Opener-Policy", "header.missing-coop",
     "COOP 缺失：同源打开的窗口之间仍共享浏览上下文；当页面存在可被诱导跳转或 opener 引用时，"
     "window.opener 会成为跨站脚本注入面。"),
    ("Cross-Origin-Embedder-Policy", "header.missing-coep",
     "COEP 缺失：页面无法声明「只加载明确授权的跨域资源」，因此也用不上依赖隔离的强特性（如 SharedArrayBuffer）。"),
    ("Cross-Origin-Resource-Policy", "header.missing-corp",
     "CORP 缺失：其它站点可按浏览器默认行为直接引用本响应作为子资源。"),
)

_SAFE_CROSS_ORIGIN = ("same-origin", "same-origin-allow-popups", "require-corp",
                      "credentialless", "same-site", "cross-origin")


# 1.6.0 §7.13：标题里的"形态断言"必须与本规则的前提同源。
# 三条跨域头共用同一个 emit helper，但门槛不同：COOP / COEP 只判 HTML 文档，
# CORP 只判「非 HTML 的 2xx 资源」。形态词集中放这里，由调用点显式传入 ——
# helper 不承担"猜自己是谁"的责任，测试也从这张表取"门"，两边不会各写一份。
# 值 = (门, 形态词)：门给守卫判据用（html / non-html），形态词给 title 用。
CROSS_ORIGIN_TITLE_TYPE = {
    "header.missing-coop": ("html", "HTML 响应未声明"),
    "header.missing-coep": ("html", "HTML 响应未声明"),
    "header.missing-corp": ("non-html", "非 HTML 资源未声明"),
}


def _first_value_segment(value: str) -> str:
    """U1：按 ``;`` 切出第一段（参数段不进判定），照抄 _rule_xss_protection 的写法。"""
    return (value or "").split(";", 1)[0].strip().lower()


def _header_is_effective(response, header_name: str) -> bool:
    """该头存在且有实际作用（空值与 ``unsafe-none`` 都算"写了等于没写"）。"""
    pairs = response.headers.get_all_raw(header_name)
    for _name, value in pairs or ():
        text = _first_value_segment(value)
        if text and text != "unsafe-none":
            return True
    return False


def _coep_requires_corp(pairs) -> bool:
    """C3-a（3.0-B.4）：COEP 的生效值是否为 ``require-corp``。

    只认第一个值段（``;`` 前），大小写不敏感；``credentialless`` / ``unsafe-none``
    都不算——``credentialless`` 不要求被嵌资源声明 CORP，断言它会缺图是误报。
    """
    for _name, value in pairs or ():
        if _first_value_segment(value) == "require-corp":
            return True
    return False


def _why_without_absence_prefix(why):
    """去掉 `why` 开头那句「COOP 缺失：」——头在包里时它是假话。

    这套 why 文案是给「头不存在」写的首句；头存在但无效（unsafe-none / 空值）时，
    正文后面会说明「该头写的是 X」，但**首句仍然在说缺失**，就是今晚抓了一整轮的
    「首句假话、更正留在后面」。
    """
    for prefix in ("COOP 缺失：", "COEP 缺失：", "CORP 缺失："):
        if why.startswith(prefix):
            return why[len(prefix):]
    return why


def _emit_cross_origin_missing(ctx, response, header_name, rule_id, why, note, severity,
                               type_word):
    """`type_word` = 本规则前提允许的形态词（`HTML 响应` / `非 HTML 资源`），由调用点传入。

    1.6.0 §7.13：CORP 的门是 `is_2xx and not is_html`，写死「HTML 响应」与自家前提互斥；
    形态词必须跟着门槛走，所以由调用点声明，helper 不再自己拼。
    """
    pairs = response.headers.get_all_raw(header_name)
    off_pair = None
    for name, value in pairs or ():
        if _first_value_segment(value) == "unsafe-none":
            off_pair = (name, value)
            break
    if off_pair is not None:
        # 1.6.0：title 必须分形态。头就在包里却写「响应缺少…」，是报告里最容易被单独
        # 截取的一句假话（目录、JSON 的 title 字段、客户转发截图取的都是它）。
        ctx.emit(
            rule_id, evidence=ctx.line_of(off_pair[0], off_pair[1]),
            where="response", header=off_pair[0], severity=severity,
            title=f"{header_name} 已声明为 {_first_value_segment(off_pair[1])}"
                  "（等价于关闭）",
            # 1.6.0：这句原来的写法是「存在但未生效：+ 缺 COOP 的理由」——
            # 把"没配"的理由套到"配了但关掉"的头上。最坏的一句是"缺 COOP 会让
            # 跨源隔离白配"：这个头**就在包里**，报告却说他缺，客户一查就是假话。
            # 现在按形态重写：先承认已声明，再讲值等价于关闭；有 COEP 时把
            # "两个头必须成对"这个真实理由单列，不用"缺"来表述。
            rationale=(
                f"{header_name} 已声明为 {_first_value_segment(off_pair[1])}"
                "（等价于关闭），当前未生效。"
                + ("理由 2 条：①该值是非空值，但语义上等于关闭这项保护"
                   "（与不设这个头等价）；"
                   "②本响应同时配置了 COEP，而跨源隔离要求两个头成对生效 —— "
                   "COOP 这一侧未生效，隔离白配。"
                   if severity == "medium" else
                   "该值是非空值，但语义上等于关闭这项保护（与不设这个头等价）。")
                + "只按头名与值匹配，未做完整语义解析。"
            ),
        )
        return
    empty_note = ("该头存在但值为空，等效于未设置。" if pairs else "")
    ctx.emit(
        rule_id, evidence=response.start_line, where="response",
        header=header_name, severity=severity,
        title=(f"{header_name} 存在但值为空（等效于未声明）" if pairs
               else f"{type_word} {header_name}"),
        rationale=((why if not pairs else
                    f"{header_name} 存在但值为空：" + _why_without_absence_prefix(why))
                   + empty_note + "证据取本响应起始行。" + note
                   + "只按头名与值匹配，未做完整语义解析。"),
    )


def _rule_cross_origin(ctx):
    """§2.7 前三条。

    - COOP / COEP：HTML + 2xx（沿用 G7 的门）；COOP 的严重度是**动态**的
      （D6：COEP 已存在却缺 COOP → medium，跨源隔离白配；否则 low）
    - CORP：**只对 2xx 且非 HTML 的响应判**（D1：顶层导航不检查 CORP，
      "HTML 缺 CORP" 落在唯一不起作用的场景，交给 missing-frame-options）
    """
    response = ctx.response
    status = _status_code(response)
    is_2xx = 200 <= status < 300
    is_html = _response_is_html(response.headers)
    applicable, note = _csp_applicable(response)

    if not applicable:
        # 非 HTML / 无正文响应：COOP、COEP 两条前提不成立 → 主动判定的不适用。
        ctx.na("header.missing-coop")
        ctx.na("header.missing-coep")
    if applicable:
        coep_effective = _header_is_effective(
            response, "Cross-Origin-Embedder-Policy")
        for header_name, rule_id, why in _CROSS_ORIGIN_HEADERS[:2]:
            ctx.checked(rule_id)
            if _header_is_effective(response, header_name):
                continue
            if rule_id == "header.missing-coop":
                severity = "medium" if coep_effective else "low"
            else:
                severity = "info"
            reason = why
            if severity == "medium":
                reason = why + ("本响应已经配置了 COEP：缺 COOP 会让跨源隔离白配"
                                "（两个头必须成对才生效），因此这一条按 medium 处理。")
            _emit_cross_origin_missing(ctx, response, header_name, rule_id, reason,
                                       note, severity,
                                       CROSS_ORIGIN_TITLE_TYPE[rule_id][1])

    # CORP：非 HTML 的 2xx 资源才判；HTML → not-applicable
    if not (is_2xx and not is_html):
        ctx.na("header.missing-corp")
    if is_2xx and not is_html:
        header_name, rule_id, why = _CROSS_ORIGIN_HEADERS[2]
        ctx.checked(rule_id)
        if not _header_is_effective(response, header_name):
            # C3-a（3.0-B.4）：COEP: require-corp 生效时，缺 CORP 不是"少一层加固"——
            # 未声明 CORP 的第三方资源会被直接拒绝加载（缺图/缺脚本）。
            # 档位提升由 actions.effective_action() 按这条 rationale 判（finding 无上下文）。
            extra = ""
            if _coep_requires_corp(response.headers.get_all_raw(
                    "Cross-Origin-Embedder-Policy")):
                extra = ("注意：本响应已启用 COEP: require-corp，此时没有 CORP 的第三方资源"
                         "会被浏览器直接拒绝加载（页面会缺图、缺脚本）——这不是"
                         "「少一层加固」，而是会立刻暴露的功能故障。")
            _emit_cross_origin_missing(ctx, response, header_name, rule_id, why,
                                       extra, "info",
                                       CROSS_ORIGIN_TITLE_TYPE[rule_id][1])


_XCDP_BLACKLIST = ("all", "by-content-type", "by-ftp-filename")
_XCDP_SAFE = ("none", "master-only")


def _rule_cross_domain_policies(ctx):
    """§2.7-R4（D2）：判"值是危险值"，缺失不报；前提只看该头存在，**不限内容类型**。

    D2 之后的口径：黑名单三值 → 报；``none`` / ``master-only`` → clean（与缺失同影响）；
    未知值 → 不报，但 rationale 注明"值无法识别"。
    """
    response = ctx.response
    value_pairs = response.headers.get_all_raw(
        "X-Permitted-Cross-Domain-Policies")
    if not value_pairs:
        # 观测对象没出现 → not-triggered。
        return                      # not-applicable，不报
    raw_name, raw_value = value_pairs[0]
    line = ctx.line_of(raw_name, raw_value)
    head_value = raw_value.split(";", 1)[0]        # U1：参数段不参与判定
    tokens = [item.strip().lower() for item in head_value.split(",") if item.strip()]
    ctx.checked("header.cross-domain-policies-not-none")
    if tokens and all(token in _XCDP_SAFE for token in tokens):
        return                      # clean：显式安全值
    if not tokens or not all(token in _XCDP_BLACKLIST for token in tokens):
        ctx.skip("header.cross-domain-policies-not-none",
                 f"值无法识别：{raw_value.strip()!r}")
        return
    ctx.emit(
        "header.cross-domain-policies-not-none", evidence=line,
        where="response", header=raw_name,
        rationale=(
            f"X-Permitted-Cross-Domain-Policies 的值是 {raw_value.strip()!r}："
            "它允许 Adobe Flash / PDF 等旧客户端跨域读取本域的文件，"
            "历史上是多起跨域数据读取的入口；除非确有旧客户端需求，应改成 none。"
            "只按头名与值匹配，未做完整语义解析。"
        ),
    )


def _rule_csp(ctx):
    """header.weak-csp：按指令分级（裁决 §B-F6）。"""
    response = ctx.response
    # G9：遍历该头**全部**值，不再记「重复头只判第一条」的 skip
    enforced_pairs = response.headers.get_all_raw("Content-Security-Policy")
    report_pairs = response.headers.get_all_raw(
        "Content-Security-Policy-Report-Only")
    raw_pairs = [(name, value, False) for name, value in enforced_pairs] + [
        (name, value, True) for name, value in report_pairs]
    if not raw_pairs:
        # 没有任何 CSP 头 = 该规则的观察对象没出现 → not-triggered（不是"不适用"）。
        return                      # 观察对象未出现，不标 checked
    ctx.checked("header.weak-csp")
    severe_hits = []
    mild_hits = []
    raw_name = raw_pairs[0][0]
    line = ctx.line_of(raw_pairs[0][0], raw_pairs[0][1])
    hit_line = None
    # H4：逐个值评估（并集），evidence 取**真正命中**的那一行
    hit_from_report = True
    for pair_name, pair_value, from_report_only in raw_pairs:
        for directive in pair_value.split(";"):
            tokens = directive.split()
            if not tokens:
                continue
            directive_name = tokens[0].lower()
            for token in tokens[1:]:
                # P1-6：CSP 关键字按 ASCII 不区分大小写（真浏览器实测：
                # `'UNSAFE-INLINE'` 照样允许内联脚本）。不 lower() 就是假干净。
                bare = token.strip().strip("'\"").lower()
                if bare not in WEAK_CSP_KEYWORDS:
                    continue
                mark = f"{directive_name}:{bare}"
                if directive_name in HIGH_RISK_CSP_DIRECTIVES:
                    severe_hits.append(mark)
                else:
                    mild_hits.append(mark)
                if hit_line is None:
                    # P2-7：header 必须跟着**命中的那一行**走。弱策略在
                    # `-Report-Only` 里时，记到强制头上会让客户去改错地方。
                    hit_line = ctx.line_of(pair_name, pair_value)
                    raw_name = pair_name
                if not from_report_only:
                    hit_from_report = False

    if not severe_hits and not mild_hits:
        return
    line = hit_line or line
    hits = severe_hits + mild_hits
    # Report-Only 里的弱来源只影响将来，不拦截当前页面 → 一律 info
    severity = "info" if (hit_from_report or not severe_hits) else "medium"
    ctx.emit(
        "header.weak-csp", evidence=line, where="response", header=raw_name,
        severity=severity,
        rationale=(
            "CSP 含弱来源：" + "、".join(hits)
            + ("（仅在 Report-Only 中出现，尚未强制生效，属将来风险）" if hit_from_report
               else ("（高风险指令命中）" if severe_hits else "（仅非脚本类指令命中，影响较低）"))
            + "。只按指令名与来源标记匹配，未做完整 CSP 语法解析。"
        ),
    )


def _host_of_origin(origin: str):
    """从 Origin 值里取主机名（小写、去端口）；``null`` / 无法解析返回 None。"""
    text = origin.strip()
    if not text or text.lower() == "null":
        return None
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):                # IPv6 字面量
        end = text.find("]")
        return text[:end + 1].lower() if end != -1 else None
    return text.split(":", 1)[0].lower() or None


def _host_of_header(host: str):
    """从 Host 头取值里的主机名（小写、去端口）。"""
    text = host.strip()
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        return text[:end + 1].lower() if end != -1 else None
    return text.split(":", 1)[0].lower() or None


def _rule_cors(ctx):
    """header.cors-* 三条（裁决 §B-F7：反射要求跨站）。"""
    response = ctx.response
    pairs = response.headers.get_all_raw("Access-Control-Allow-Origin")
    if not pairs:
        # 观测对象（ACAO 头）没出现 → not-triggered，与 cookie/CSP 同口径。
        return                      # 观测对象未出现，不标 checked
    acao, acao_name, acao_line = ctx.first_value(
        response.headers, "Access-Control-Allow-Origin",
        "header.cors-wildcard-with-credentials",
    )
    credentials_found = ctx.first_value(
        response.headers, "Access-Control-Allow-Credentials",
        "header.cors-wildcard-with-credentials",
    )
    credentials = "" if credentials_found is None else credentials_found[0]
    allows_credentials = credentials.strip().lower() == "true"

    ctx.checked("header.cors-wildcard-with-credentials")
    ctx.checked("header.cors-null-origin")

    if acao.strip() == "*" and allows_credentials:
        ctx.emit(
            "header.cors-wildcard-with-credentials", evidence=acao_line,
            where="response", header=acao_name,
            rationale=(
                "Access-Control-Allow-Origin: * 与 "
                "Access-Control-Allow-Credentials: true 同时出现，"
                "浏览器会直接拒绝该组合的响应：按 Fetch 规范，真实后果是 CORS 功能"
                "失效而非数据泄露，因此判 medium；真正高危的「反射任意 Origin + 允许"
                "凭据」由 header.cors-reflect-origin 单独覆盖（保持 high）。"
            ),
        )

    if acao.strip() == "null":
        # P1-5：`null` + 允许凭据时，任意页面可用 sandbox iframe（Origin 为 null）
        # 携带 Cookie 读取该响应 —— 与「跨站反射 + 凭据」同一量级，不能与
        # 「不带凭据的 null」同档。
        ctx.emit(
            "header.cors-null-origin", evidence=acao_line, where="response",
            header=acao_name, severity="high" if allows_credentials else "medium",
            rationale=(
                "Access-Control-Allow-Origin: null 会放行 sandbox iframe / "
                "本地文件等 null 来源。"
                + ("并同时允许凭据（Access-Control-Allow-Credentials: true）："
                   "任意页面都能用 sandbox iframe 让受害者浏览器带上 Cookie 读取该响应。"
                   if allows_credentials
                   else "未允许凭据，攻击者读不到带凭据的响应。")
            ),
        )

    request = ctx.request
    origin = None if request is None else request.headers.get("Origin")
    host_header = None if request is None else request.headers.get("Host")
    if origin is None or host_header is None:
        ctx.skip("header.cors-reflect-origin", "缺 Origin 或 Host 头，无法判定是否跨站")
        return
    origin_host = _host_of_origin(origin)
    request_host = _host_of_header(host_header)
    if origin_host is None or request_host is None:
        ctx.skip("header.cors-reflect-origin", "Origin 或 Host 无法解析出主机名")
        return

    ctx.checked("header.cors-reflect-origin")
    if acao.strip() != origin.strip():
        return
    cross_site = origin_host != request_host
    if not allows_credentials:
        # P1-4：反射任意来源但**不放凭据**时，浏览器仍会把该响应交给发起页读取
        # （只是不带 Cookie）→ 任何站点都可跨源读这份响应。原实现直接 return，
        # coverage 还记成 clean，等于"看过、没问题"，与事实相反。
        # 读不到用户专属数据，所以是 low（跨站）/ info（同源反射自身）。
        ctx.emit(
            "header.cors-reflect-origin", evidence=acao_line, where="response",
            header=acao_name, severity="low" if cross_site else "info",
            rationale=(
                f"ACAO 值等于请求 Origin「{origin.strip()}」，但未允许凭据："
                + ("其他站点可以让受害者的浏览器读取这份响应（不含 Cookie），"
                   "内容若与用户无关则影响有限；一旦加上 "
                   "Access-Control-Allow-Credentials: true 会升级为跨站读凭据。"
                   if cross_site else "同源反射自身，单独看无跨站读取。")
            ),
        )
        return
    ctx.emit(
        "header.cors-reflect-origin", evidence=acao_line, where="response",
        header=acao_name, severity="high" if cross_site else "info",
        rationale=(
            f"ACAO 值等于请求 Origin「{origin.strip()}」且放行凭据："
            + ("请求 Host 为 "
               f"「{host_header.strip()}」，与 Origin 主机不同（跨站反射）。"
               if cross_site
               else f"与请求 Host「{host_header.strip()}」同源，属同源反射自身。")
        ),
    )


def _rule_server_version(ctx):
    """header.server-version-leak：Server / X-Powered-By 含 x.y 版本号。"""
    response = ctx.response
    for name in ("Server", "X-Powered-By"):
        found = ctx.first_value(response.headers, name, "header.server-version-leak")
        if found is None:
            continue
        ctx.checked("header.server-version-leak")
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
    ctx.checked("header.server-version-leak")


_REFERRER_WEAK = {
    "unsafe-url": ("low", "unsafe-url 会把完整的 URL（含查询串与片段）发给所有目标，"
                         "比不写这个头更差——现代浏览器默认就是 "
                         "strict-origin-when-cross-origin。"),
    "no-referrer-when-downgrade": (
        "info", "no-referrer-when-downgrade 只在降级时省略 Referer，"
                "跨站明文跳转仍会带完整 URL；不是错，但弱于现代默认。"),
}

_REFERRER_SAFE = frozenset({
    "no-referrer", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin",
    "", "none",
})


def _rule_referrer_policy_value(ctx, found):
    """§2.7.4-E4 `header.referrer-policy-unsafe`：头存在、但值比不写更差。

    为什么单开一条规则（而不是复用 missing-referrer-policy）：与
    ``hsts-short-max-age`` / ``missing-hsts`` 的先例一致——"写错了"和"没写"
    读者要做的事不同（一个要改值，一个要加头）。
    """
    value, raw_name, line = found
    tokens = [token.strip().lower() for token in value.split(",") if token.strip()]
    if not tokens:
        return                      # 空值由 R 分支按"缺失"处理（见上）
    weak = [(token, _REFERRER_WEAK[token]) for token in tokens
            if token in _REFERRER_WEAK]
    ctx.checked("header.referrer-policy-unsafe")
    if not weak:
        if all(token in _REFERRER_SAFE for token in tokens):
            return                  # 合法且安全 → clean
        ctx.skip("header.referrer-policy-unsafe",
                 f"值无法识别：{value.strip()!r}")
        return
    severity = "low" if any(item[1][0] == "low" for item in weak) else "info"
    reasons = "；".join(item[1][1] for item in weak)
    ctx.emit(
        "header.referrer-policy-unsafe", evidence=line, where="response",
        header=raw_name, severity=severity,
        rationale=(reasons + "只按头名与值匹配，未做完整语义解析。"),
    )


def _rule_referrer_policy(ctx):
    """header.missing-referrer-policy：缺 Referrer-Policy（裁决 2.5.2-D11）。

    非 HTML 响应（JSON / 纯文本 / 图片等）不判此条：与 F5（X-Frame-Options 按
    Content-Type 分流）同理，JSON API 不需要 Referrer-Policy。既不进 finding，也不进
    skipped，只体现在 ``coverage`` 的 ``not-applicable``。
    """
    response = ctx.response
    if not _response_is_html(response.headers):
        # D11：JSON / 纯文本等非 HTML 响应不需要 Referrer-Policy → 主动判定的不适用。
        ctx.na("header.missing-referrer-policy")
        return
    found = ctx.first_value(response.headers, "Referrer-Policy",
                            "header.missing-referrer-policy")
    if found is not None:
        ctx.checked("header.missing-referrer-policy")
        _rule_referrer_policy_value(ctx, found)
        return
    ctx.emit(
        "header.missing-referrer-policy", evidence=response.start_line,
        where="response", header="Referrer-Policy",
        rationale=(
            "该头整行不存在（Referrer-Policy），跨站跳转会按浏览器默认策略携带 "
            "Referer。证据取本响应起始行。"
        ),
    )


def _has_no_store(headers) -> bool:
    """Cache-Control 是否含 no-store（大小写不敏感，按逗号切 token）。"""
    for value in headers.get_all("Cache-Control"):
        tokens = [token.strip().lower() for token in value.split(",")]
        if "no-store" in tokens:
            return True
    return False


# X4：认 `key=value` 与 JSON 的 `"key": "value"` 两种形态，值必须非空
_BODY_SECRET_RE = re.compile(
    r"(password|passwd|token|secret)['\"]?\s*[:=]\s*['\"]?([^\s&\"',<>}]+)",
    re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]*>")


_SUPPORTED_ENCODINGS = ("gzip", "x-gzip", "deflate")


def _decompress_body(response):
    """按 Content-Encoding 解压正文，返回 (text, None) 或 (None, 原因)。

    只支持 gzip / deflate（标准库有）；`br` / `zstd` 没有标准库实现 → 返回原因，
    由调用方记 skipped（判不了 ≠ 不适用）。

    正文取 ``body_bytes``（**原始字节**），不能走 ``trailing_lines`` 的文本重建：
    CR/LF 拆分再拼回去会改字节，实测 gzip 流因此 CRC 校验失败。
    """
    encodings = " ".join(response.headers.get_all("Content-Encoding")).lower()
    tokens = [tok.strip() for tok in encodings.split(",") if tok.strip()]
    usable = [tok for tok in tokens if tok in _SUPPORTED_ENCODINGS]
    if not usable:
        unsupported = [tok for tok in tokens if tok not in _SUPPORTED_ENCODINGS]
        return None, f"不支持的压缩编码 {'/'.join(unsupported) or '（未知）'}"
    data = getattr(response, "body_bytes", b"") or b""
    if not data:
        return None, "压缩正文为空"
    try:
        if usable[-1] in ("gzip", "x-gzip"):
            out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data)
        else:                                   # deflate：先按 zlib 头，再按裸 deflate
            try:
                out = zlib.decompressobj(zlib.MAX_WBITS).decompress(data)
            except zlib.error:
                out = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data)
    except zlib.error as exc:
        return None, f"解压失败（{exc}）"
    if not out:
        return None, "解压后为空"
    return out.decode("utf-8", "replace"), None


def _raw_header_line(carrier, name, value=None):
    """取**输入里那一行**原文（evidence 必须是输入子串）。

    ``carrier`` 可以是 response/request，也可以是 headers 对象本身。
    给了 ``value`` 时按"值相同（忽略首尾空白）"挑那一条——同名头出现多次时
    （例如两条 ``Cookie``），只有这样才能取到**真正命中的那一行**，
    而不是文件里第一条同名头。返回的行保留原始空格（``Cookie:   sid=abc``）。
    """
    headers = getattr(carrier, "headers", carrier)
    lowered = name.lower()
    wanted = None if value is None else value.strip()
    fallback = None
    for line in headers.raw_lines:
        head, _, tail = line.partition(":")
        if head.strip().lower() != lowered:
            continue
        if wanted is None:
            return line
        if tail.strip() == wanted:
            return line
        fallback = fallback or line
    if fallback is not None:
        return fallback
    return getattr(carrier, "start_line", "")


def _secret_in_text(text):
    """在一段文本里找非空 name=value 形式的敏感字面量。"""
    for line in text.splitlines():
        stripped = _TAG_RE.sub(" ", line)
        match = _BODY_SECRET_RE.search(stripped)
        if match and match.group(2).strip():
            return match.group(1)
    return None


def _sensitive_body_line(response):
    """X4：正文里出现**非空 name=value** 的敏感字段才算。

    登录页里写 `<input type="password" name="password">` 只是字段名，不是泄露；
    所以先剥掉 HTML 标签与属性，再要求 `password=...` 形式且值非空。
    """
    for line in response.headers.trailing_lines:
        text = _TAG_RE.sub(" ", line)
        match = _BODY_SECRET_RE.search(text)
        if match and match.group(2).strip():
            return line
    return None


# v1.5（V2 反例）：③分支原来只看"请求带会话 Cookie + 有正文"，同一条响应里
# 是否**真的有用户专属数据**完全不看 —— 于是出现成对反例：正文写了真实邮箱 + 余额的
# 那份停在 info（A4 后被降 optional），而多写一个 `token=` 字面量的那份因为命中②分支
# 反而是 low/should-fix。档位在"证据更弱"的方向上更严，尺子反了。
# 这里只做**保守**识别：邮箱、中国大陆手机号、余额/balance 关键词。
# 命中了就把③的 severity 提到 low（与②同一档），A4 的降档只留给真正证据不足的那些。
_USER_SPECIFIC_PATTERNS = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),   # 邮箱
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),                        # 大陆手机号
    re.compile(r"(余额|账户余额|balance|account\s*balance)", re.I),     # 账户数据
)


def _user_specific_hit(response):
    """正文里是否出现用户专属数据（邮箱 / 手机号 / 余额）。命中返回一句描述。"""
    for line in response.headers.trailing_lines:
        text = _TAG_RE.sub(" ", line)
        for idx, pattern in enumerate(_USER_SPECIFIC_PATTERNS):
            if pattern.search(text):
                return ("邮箱" if idx == 0 else "手机号" if idx == 1 else "账户余额")
    return None


def _response_has_body(response) -> bool:
    """响应有没有正文内容（两种口径任一非空即算）。

    2.2 里 ``body_bytes`` 只在 CL/chunked 定界时才填，``raw_body_bytes`` 则是
    "头部终止符之后的原始字节"。判缓存风险看的是"响应里有没有东西"，所以两者
    任一非空就算有正文（裁决 §E-R3 的 ``body_length > 0``）。
    """
    return len(response.body_bytes) > 0 or len(response.raw_body_bytes) > 0


def _has_private_cache(headers) -> bool:
    """``Cache-Control`` 里是否声明了 ``private``（禁止共享缓存存储）。"""
    for value in headers.get_all("Cache-Control"):
        for token in value.split(","):
            if token.strip().split("=")[0].strip().lower() == "private":
                return True
    return False


def _rule_cache_on_sensitive(ctx):
    """header.cache-on-sensitive（裁决 §B-F8 收窄 + §E-R3 恢复 GET 触发）。

    三种触发，都要求响应缺 ``Cache-Control: no-store``：

    1. 响应 Set-Cookie 的名字命中**显式**会话名单 → low（证据取该 Set-Cookie 行）；
    2. 响应正文含 ``password`` / ``token`` / ``secret`` 字面量 → low（证据取那一行）；
    3. **带 Cookie 的 GET** 且有响应正文 → info（裁决 §E-R3：已认证 GET 被共享缓存
       命中是真实风险，CWE-525；证据取请求的 Cookie 行）。
       1/2 与 3 互不影响，可同时出现。
    """
    response = ctx.response
    # S3：压缩只影响**正文字面量**这一个触发点（②会话 Cookie 名、③带 Cookie 的 GET
    # 都不需要正文）。此前整条规则一起 return，等于把 ②③ 也一起豁免了。
    encodings = " ".join(response.headers.get_all("Content-Encoding")).lower()
    compressed = any(token in encodings for token in ("gzip", "deflate", "br", "zstd"))
    ctx.checked("header.cache-on-sensitive")
    # S4：`Cache-Control: private` 已禁止共享缓存存储（RFC 9111 §5.2.2.7）→ clean
    if _has_no_store(response.headers) or _has_private_cache(response.headers):
        return

    explicit_cookies = [
        parse_set_cookie(raw_name, raw_value)
        for raw_name, raw_value in response.headers.get_all_raw("Set-Cookie")
    ]
    explicit_cookies = [
        cookie for cookie in explicit_cookies
        if not cookie.malformed and is_explicit_session_name(cookie.name)
        # F11：删除指令不是"下发了会话 Cookie"，它让浏览器把同名 Cookie 删掉。
        # 把它算进来就会对一条不会被存下来的 Cookie 报"可能被缓存留存"。
        and not _is_deletion_cookie(cookie, ctx.as_of)
    ]
    body_line = _sensitive_body_line(response)

    if explicit_cookies:
        cookie = explicit_cookies[0]
        ctx.emit(
            "header.cache-on-sensitive", evidence=cookie.raw_line,
            where="response", header="Set-Cookie", severity="low",
            rationale=(
                f"响应下发了会话类 Cookie「{cookie.name}」（显式名单），"
                "但 Cache-Control 里没有 no-store，可能被共享缓存留存。"
            ),
        )
    elif getattr(response, "body_kind", "") in (hp.BODY_TRUNCATED, hp.BODY_OPAQUE):
        # 裁决 2.5.6-H2：正文不完整时「规则适用但没条件查」→ skipped，
        # 不能记 clean / not-applicable，否则审计看不出漏查。
        ctx.skip(
            "header.cache-on-sensitive",
            "正文不完整（truncated/opaque），无法检查正文内容",
        )
    elif compressed:
        decoded, reason = _decompress_body(response)
        if decoded is None:
            # 判不了 ≠ 不适用：仍记 skipped，但原因具体到"为什么解不开"
            ctx.skip(
                "header.cache-on-sensitive",
                f"压缩正文未检查：{reason}（Cookie 类触发点不受影响）",
            )
        else:
            hit = _secret_in_text(decoded)
            if hit is None:
                ctx.checked("header.cache-on-sensitive")   # 解压后查过，干净
            else:
                # 证据必须是输入子串：解压后的内容不在输入里，
                # 所以证据取 Content-Encoding 那行原文，理由里说明解压后发现了什么。
                ctx.emit(
                    "header.cache-on-sensitive",
                    evidence=_raw_header_line(response, "Content-Encoding"),
                    where="response", header="Content-Encoding", severity="low",
                    rationale=(
                        f"响应正文经 {response.headers.get_all('Content-Encoding')[0].strip()} "
                        f"解压后发现敏感字段「{hit}」带了非空值，但 Cache-Control 里没有 "
                        "no-store，可能被共享缓存留存。（解压后的正文不在输入里，"
                        "故证据取 Content-Encoding 这一行原文；值不在此复述。）"
                    ),
                )
    elif body_line is not None:
        # 裁决 2.5.2-D12：证据优先级 Set-Cookie 行 → 响应起始行 → 请求 Cookie 行，
        # 禁止取正文行——复核者只看到正文那一行时看不到 Cache-Control 上下文。
        ctx.emit(
            "header.cache-on-sensitive", evidence=response.start_line,
            where="response", header=None, severity="low",
            rationale=(
                "响应正文含敏感字面量（password / token / secret），"
                "但 Cache-Control 里没有 no-store，可能被共享缓存留存；"
                "证据取本响应起始行（正文行不作证据）。"
            ),
        )

    # R3：带 Cookie 的 GET 未禁缓存（info，与上面两条并存）
    request = ctx.request
    if request is None or request.method != "GET":
        return
    cookie_pairs = request.headers.get_all_raw("Cookie")
    if not cookie_pairs:
        return
    if not _response_has_body(response):
        return
    # X5：只有会话类 Cookie 才算「已认证」——分析类（_ga/_gid/_fbp/cfz_*）每个请求都有，
    # 认了就会把规则稀释成背景噪声。
    # P2-9①：**遍历全部 Cookie 头**，不再只看第一条 —— 会话 Cookie 在第二条时
    # 原实现零命中、coverage 还记成 clean（"看过、没问题"）。
    session_cookie = None
    hit_pair = None
    for raw_name, raw_value in cookie_pairs:
        for pair in re.split(r";\s*", raw_value):
            name = pair.split("=", 1)[0].strip()
            if name and is_explicit_session_name(name):
                session_cookie = name
                hit_pair = (raw_name, raw_value)
                break
        if session_cookie:
            break
    if session_cookie is None:
        return
    # V2 成对反例的修法：正文里**真的有**用户专属数据时，这条不再算"证据不足"，
    # 档位提到 low（与②同档），A4 的 info→optional 只留给正文看不出用户数据的那些。
    user_data = _user_specific_hit(response)
    ctx.emit(
        # 裁决 §E-S1：where = evidence 的来源侧。这条的判定对象是响应（缺 no-store），
        # 但证据取自请求的 Cookie 行，所以 where="request"，并在 rationale 里说清两者关系。
        # P2-9②：证据必须取**原始那一行**（`Cookie:   sid=abc` 三个空格也要保留），
        # 拼 `f"{name}:{value}"` 会让客户在文件里搜不到。
        "header.cache-on-sensitive",
        evidence=_raw_header_line(request, hit_pair[0], hit_pair[1]),
        where="request", header=hit_pair[0], severity=("low" if user_data else "info"),
        rationale=(
            f"带会话类 Cookie「{session_cookie}」的 GET 未禁缓存："
            "判定针对响应缺 Cache-Control: no-store，"
            "证据取自请求的 Cookie 行；"
            + (f"且响应正文里出现用户专属数据（{user_data}，值不在此复述），"
               "被共享缓存留存后会直接泄露给下一个请求者（CWE-525）。"
               if user_data else
               "请求携带凭据、响应有正文，可能被共享缓存留存（CWE-525）。")
        ),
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
    """§3.3 四条请求侧规则。请求缺失 → 全部不适用（不进 skipped）。"""
    request = ctx.request
    if request is None:
        # 没有请求 = 规则定义域不含这份输入 → 主动判定的不适用（不是"没触发"）。
        for rule_id in ("request.get-with-body", "request.cookie-over-http",
                        "request.sensitive-param-in-url"):
            ctx.na(rule_id)
        return

    target = request.target
    # v1.5：HAR 常把查询参数写进 request.queryString 数组、URL 里没有 `?`。
    # 这种情况两条查询串规则「什么都没看到」，不能记 clean，也不能记 not-applicable。
    har_qs_only = (bool(getattr(ctx.exchange, "har_ignored", {}).get("queryString"))
                   and (target is None or not target.query_pairs))
    if har_qs_only:
        reason = ("HAR 只给了 request.queryString 数组、URL 里没有查询串："
                  "本工具只看 URL 原文，这两条规则对这些输入未判定")
        ctx.skip("request.sensitive-param-in-url", reason)
        ctx.skip("request.duplicate-param", reason)
    elif target is not None:
        _rule_sensitive_param(ctx, target)
        _rule_duplicate_param(ctx, target)

    ctx.checked("request.get-with-body")
    if request.method in ("GET", "HEAD") and request.body_kind != hp.BODY_NONE:
        ctx.emit(
            "request.get-with-body", evidence=request.start_line, where="request",
            rationale=(
                f"{request.method} 请求带了正文（body_kind={request.body_kind}）："
                "部分中间设备会丢弃或误处理，值得记录。证据取请求行。"
            ),
        )
    elif request.method in ("GET", "HEAD"):
        # v1.5（4 BOT）：HAR 把请求正文放在 postData 里，不参与定界，body_kind 恒为 NONE，
        # 于是"GET 带正文"在 HAR 里永远不报。这里按 postData 的**结构化声明**补两态：
        #   声明了且 text/params 非空 → hit（证据取请求行，属 HAR 重建，见输入注记）
        #   声明了但两者都空       → skipped（"声明了正文但抓包里没有"，不能算 clean）
        bodies = getattr(ctx.exchange, "har_declared_body", None) or []
        decl = bodies[ctx.transaction] if 0 <= ctx.transaction < len(bodies) else None
        if decl and decl.get("declared"):
            if decl.get("has_text") or decl.get("has_params"):
                ctx.emit(
                    "request.get-with-body", evidence=request.start_line, where="request",
                    rationale=(
                        f"{request.method} 请求在 HAR 的 postData 里声明了正文"
                        "（text 或 params 非空）：部分中间设备会丢弃或误处理，值得记录。"
                        "抓包里没有可定界的原始正文，证据取重建的请求行。"
                    ),
                )
            else:
                ctx.skip(
                    "request.get-with-body",
                    "HAR 声明了 postData，但 text 与 params 都为空：抓包里没有正文可判",
                )

    cookie_found = ctx.first_value(request.headers, "Cookie",
                                   "request.cookie-over-http")
    if cookie_found is None:
        ctx.na("request.cookie-over-http")
        return                      # 不适用
    if ctx.https_hint is None:
        ctx.skip("request.cookie-over-http", "未知是否 HTTPS")
        return
    ctx.checked("request.cookie-over-http")
    if ctx.https_hint is False:
        _, raw_name, line = cookie_found
        ctx.emit(
            "request.cookie-over-http", evidence=line, where="request",
            header=raw_name,
            rationale="已知是明文 HTTP，请求仍携带 Cookie，Cookie 在链路上可被旁听。",
        )


def _rule_sensitive_param(ctx, target):
    """request.sensitive-param-in-url：两级判据（裁决 §B-F8）。"""
    ctx.checked("request.sensitive-param-in-url")
    for key, value, has_equal in target.query_pairs:
        if not key or not value:
            continue
        tier = url_param_tier(key)
        if tier == "plain":
            continue
        evidence = f"{key}={value}" if has_equal else key
        ctx.emit(
            "request.sensitive-param-in-url", evidence=evidence, where="request",
            severity="medium" if tier in ("credential", "multi") else "low",
            rationale=(
                f"查询串键名「{key}」命中"
                + {"credential": "URL 里的凭据类参数名（与 Cookie 名表分开，两套命名习惯不同）",
                   "short-lived": "短生命周期参数（CSRF/XSRF/code），出现在 URL 里属常态，档位降为 low",
                   "multi": "多个会话名单词（段名命中 ≥2）",
                   "segment": "会话名单词（段名命中 1 个，非显式凭据名）"}[tier]
                + "且值非空：此类值会进浏览器历史、代理日志与 Referer。"
            ),
        )


def _rule_duplicate_param(ctx, target):
    """request.duplicate-param：同名键出现 ≥2 次且值不同。"""
    ctx.checked("request.duplicate-param")
    grouped = {}
    for key, value, _ in target.query_pairs:
        if not key:
            continue
        grouped.setdefault(key, []).append(value)
    for key, values in grouped.items():
        if len(values) < 2 or len(set(values)) < 2:
            continue
        ctx.emit(
            "request.duplicate-param", evidence=target.query, where="request",
            rationale=(
                f"查询参数「{key}」出现 {len(values)} 次且取值不同 {values!r}："
                "前后端取第一个或最后一个的分歧点（参数污染前提）。"
            ),
        )


# ---------------------------------------------------------------------------
# 规则白名单 / 排除
# ---------------------------------------------------------------------------
def resolve_rules(rules=None) -> frozenset:
    """解析 ``rules`` 参数：``None`` = 全开；``[]`` = 空（零 finding）；``"!x"`` = 排除。

    裁决 §A-11：白名单为空即零 finding；要全开请传 ``None``。
    名单里出现未知 rule_id 直接抛 :class:`ValueError`（裁决 §A-12）。
    """
    if rules is None:
        return frozenset(RULE_IDS)
    if not rules:
        return frozenset()          # 显式空名单 = 零 finding（裁决 §A-11）

    positives = [rule for rule in rules if not rule.startswith("!")]
    negatives = [rule[1:] for rule in rules if rule.startswith("!")]
    unknown = sorted({rule for rule in positives + negatives if rule not in RULE_SPECS})
    if unknown:
        raise ValueError(f"未知规则 ID：{unknown}")

    if not positives:
        selected = set(RULE_IDS)
    else:
        selected = set(positives)
    selected -= set(negatives)
    return frozenset(selected)


# 分组实现覆盖的规则 id（组内按 enabled 自行过滤）
_GROUP_MEMBERS = {
    _rule_cookies: _COOKIE_RULES,
    _rule_response_headers: _RESPONSE_HEADER_RULES,
    _rule_request_side: _REQUEST_RULES,
}

# 三个分组实现的执行顺序
_GROUP_ORDER = (_rule_cookies, _rule_response_headers, _rule_request_side)


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
# 裁决 2.5.8-J1：允许进 message_warnings 的降级/异常警告前缀（解释性 note 不进）
MESSAGE_WARNING_PREFIXES = (
    "body-truncated",
    "chunked-unparsable",
    "cl-leftover",
    "te-cl-conflict",
    "cl-mismatch",
)


def _collect_message_warnings(exchange) -> list:
    """遍历全部事务的 request/response，把 warnings 收成报告层字段（E3）。"""
    collected = []
    for transaction in getattr(exchange, "transactions", ()) or ():
        for where, message in (("request", transaction.request),
                               ("response", transaction.response)):
            if message is None:
                continue
            # 裁决 2.5.8-J1：只收**真**的降级/异常警告，按前缀白名单过滤。
            # HEAD 无正文的 RFC 说明属于解释性 note（留在 LoadedExchange.notes），
            # 不进这里——报文层没有 warning，报告层就不该凭空多出一条。
            warnings = [
                warning for warning in getattr(message, "warnings", ())
                if warning.startswith(MESSAGE_WARNING_PREFIXES)
            ]
            for warning in warnings:
                collected.append({
                    "where": where,
                    "transaction": transaction.index,
                    "warning": warning,
                })
    return collected


def analyze(exchange, *, rules=None, https_hint=None, as_of=_UNSET, now=_UNSET):
    """逐事务分析一份报文交换，返回 :class:`AnalysisReport`。

    ``exchange``：``hp.parse_http_bytes(...)`` / ``hp.parse_http_file(...)`` 的返回。
    ``rules``：``None`` 全开；``[]`` 零 finding；``list[str]`` 白名单；``"!x"`` 排除。
    ``https_hint``：``True`` / ``False`` / ``None``（``None`` = 未知）。
    ``as_of``：``Expires`` 判定的**固定**基准时刻，**不传**即 :data:`DEFAULT_AS_OF`
    （2026-01-01 UTC）。接受 ``datetime.date``、朴素 ``datetime.datetime``、
    带时区的 ``datetime.datetime`` 三种；其它类型（含显式 ``None``、字符串、数字）
    抛 :class:`TypeError`。``now`` 是 ``as_of`` 的历史别名，语义完全相同。
    """
    if https_hint not in (True, False, None):
        raise ValueError("https_hint 只能是 True / False / None")
    if not hasattr(exchange, "request") or not hasattr(exchange, "response"):
        raise TypeError(
            "exchange 必须是 http_parser.parse_http_bytes() 的返回（HttpExchange）"
        )

    enabled = resolve_rules(rules)
    # 裁决 §E-R1：date / 朴素 datetime / aware datetime 三型都收，统一成 aware UTC；
    # 显式传 None 属非法类型（哨兵区分「没传」与「传了 None」）
    if as_of is not _UNSET:
        reference = normalize_as_of(as_of)
    elif now is not _UNSET:
        reference = normalize_as_of(now)
    else:
        reference = DEFAULT_AS_OF

    raw = getattr(exchange, "data", b"") or b""
    encoding = getattr(exchange, "encoding", "latin-1")
    text = raw.decode(encoding, errors="surrogateescape")

    transactions = list(getattr(exchange, "transactions", []) or [])
    records = []            # (Finding,) 全局
    skipped = []
    seen_skips = set()
    status = {}             # rule_id -> set of marks（跨事务聚合）

    for index, transaction in enumerate(transactions):
        ctx = _Context(
            exchange, https_hint, enabled, reference,
            transaction=index, text=text,
            request=transaction.request, response=transaction.response,
        )
        for implementation in _GROUP_ORDER:
            members = _GROUP_MEMBERS[implementation]
            if any(rule_id in enabled for rule_id in members):
                implementation(ctx)

        records.extend(finding for _, finding in ctx.sorted_findings())
        for entry in ctx.skipped:
            if entry not in seen_skips:
                seen_skips.add(entry)
                skipped.append(entry)
        for rule_id, marks in ctx._status.items():
            status.setdefault(rule_id, set()).update(marks)

    findings = _sort_findings(records, text)
    return AnalysisReport(
        findings=findings,
        skipped=skipped,
        counters=_counters(findings),
        coverage=_coverage(status, enabled),
        message_warnings=_collect_message_warnings(exchange),
    )


def _sort_findings(findings, text):
    """稳定排序：severity 降序 → rule_id → evidence 偏移 → 事务 → 生成顺序。"""
    indexed = list(enumerate(findings))
    indexed.sort(key=lambda item: (
        -SEVERITY_ORDER[item[1].severity],
        item[1].rule_id,
        _first_offset(text, item[1].evidence),
        item[1].transaction,
        item[0],
    ))
    return [finding for _, finding in indexed]


def normalize_as_of(value):
    """把 ``as_of`` 规范化为 aware UTC ``datetime``（裁决 §E-R1）。

    接受三种输入，**同值必须同结果**：

    * ``datetime.date``（非 datetime）→ 补 00:00:00 UTC；
    * 朴素 ``datetime.datetime``（无 tzinfo）→ 视为 UTC；
    * 带时区的 ``datetime.datetime`` → 原样（比较时按绝对时刻，等价换算）。

    其它类型（``str`` / 数字 / ``None`` 之外的任意对象）抛 :class:`TypeError`，
    消息里写清接受哪三种。
    """
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    raise TypeError(
        "as_of 只接受 datetime.date / 朴素 datetime.datetime / 带时区的 "
        f"datetime.datetime，收到 {type(value).__name__}；"
        "不传该参数即使用默认基准 2026-01-01 UTC"
    )


def _first_offset(text, evidence):
    """evidence 在输入文本中的首次出现偏移（找不到时给一个很大的值）。"""
    offset = text.find(evidence)
    return offset if offset >= 0 else len(text)


def _counters(findings) -> dict:
    """各 severity 计数；四个键恒在（没有时为 0）。"""
    counters = {severity: 0 for severity in SEVERITY_DISPLAY}
    for finding in findings:
        counters[finding.severity] += 1
    return counters


def _coverage(status, enabled) -> dict:
    """覆盖率：每条**启用**的规则恰好一个状态（裁决 §B-F3）。

    未在状态表里出现的启用规则，分两种**不能混**的情况：

    - ``not-triggered``：本次输入**根本没有触发该规则的判据**
      （例如整份报文没有 Set-Cookie，cookie 规则就没机会判）。
    - ``not-applicable``：规则的前提被**主动判定为不满足**
      （例如非 HTML 响应上的 CSP 规则）。必须由判据显式调 ``ctx.na(rule_id)``。

    两者都不等于 ``clean``——把"没机会判"或"确认不适用"读成"没问题"正是本次要堵的洞。
    """
    coverage = {}
    for rule_id in RULE_IDS:
        if rule_id not in enabled:
            continue
        marks = status.get(rule_id, set())
        if "hit" in marks:
            coverage[rule_id] = "hit"
        elif "skipped" in marks:
            coverage[rule_id] = "skipped"
        elif "checked" in marks:
            # clean 优先于 na：同一批里既有"判过且无问题"又有"不适用"时，
            # 不能把"判过"降级成"没判"。
            coverage[rule_id] = "clean"
        elif "na" in marks:
            coverage[rule_id] = "not-applicable"
        else:
            coverage[rule_id] = "not-triggered"
    return coverage


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class _Parser(argparse.ArgumentParser):
    """参数错退出 3（规格 §3）；既有参数错分支仍返回 2（2.3 冻结用例要求）。"""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(3)


def main(argv=None) -> int:
    """命令行入口：分析一个报文文本文件。

    退出码：0 = 正常产出报告（**与有没有信号无关**，这不是 CI 门禁）；
    2 = 参数错 / 文件读不了 / 报文解析失败。
    """
    parser = _Parser(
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
    parser.add_argument(
        "--https-hint", default="auto", choices=("auto", "yes", "no"),
        help="auto（默认）：按适配层识别出的 scheme 自动透传；yes/no：强制指定",
    )
    parser.add_argument(
        "--format", default=None,
        help="强制指定输入格式：har / legacy / burp / curl / raw（默认自动识别）",
    )
    args = parser.parse_args(argv)

    https_hint = {"yes": True, "no": False, "unknown": None}[args.https]
    if args.https_hint != "auto":
        https_hint = {"yes": True, "no": False}[args.https_hint]
        # 裁决 2.5.4-F1：--https 与 --https-hint 矛盾时以后者为准，只提示不报错
        if args.https != "unknown" and {"yes": True, "no": False}[args.https] != https_hint:
            print(
                f"提示：--https={args.https} 与 --https-hint={args.https_hint} 矛盾，"
                f"以 --https-hint 为准",
                file=sys.stderr,
            )
    rules = None
    if args.rules is not None:
        rules = [item.strip() for item in args.rules.split(",") if item.strip()]

    if args.format is not None and \
            str(args.format).strip().lower() not in input_loader.KNOWN_FORMATS:
        # 新增参数的非法取值：按规格 §3 用退出码 3（既有参数的错误码保持 2 不变）
        print(
            f"错误：未知格式 {args.format!r}；支持："
            f"{', '.join(input_loader.KNOWN_FORMATS)}",
            file=sys.stderr,
        )
        return 3

    try:
        loaded = input_loader.load_exchange(args.path, fmt=args.format)
        exchange = loaded.exchange
    except FileNotFoundError:
        print(f"错误：文件不存在 {args.path}", file=sys.stderr)
        return 2
    except input_loader.LoaderError as exc:
        print(f"错误：报文无法解析：{exc}", file=sys.stderr)
        return 2

    # D9：auto 时按适配层识别出的 scheme 透传；判不出（None）就保持 None → HSTS 进 skipped
    if args.https_hint == "auto" and args.https == "unknown" and loaded is not None:
        if loaded.scheme == "https":
            https_hint = True
        elif loaded.scheme == "http":
            https_hint = False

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
            findings=kept,
            skipped=list(report.skipped),
            counters=_counters(kept),
            coverage=dict(report.coverage),
            message_warnings=list(report.message_warnings),
        )

    if args.json:
        print(report.to_json(), end="")
    else:
        print(report.to_markdown(), end="")
    return 0


if __name__ == "__main__":                      # pragma: no cover - CLI 入口
    raise SystemExit(main())
