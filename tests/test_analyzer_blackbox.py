"""CyberMate 阶段 2.3 黑盒测试（2 BOT 独立编写）。

信息源：
1. 第一轮：``docs/2.3-规格.md``（唯一）；写用例时**没有**读 ``src/analyzer.py``。
2. 第二轮：``docs/2.3-裁决.md`` §A（19 条歧义裁决）+ §B（F1–F8 整改），同样**没有**读实现。

不越界声明：
* 只 import 规格 §2 的公开接口 ``analyze`` / ``Finding`` / ``AnalysisReport``
  （第二轮另加裁决书明文要求的模块级常量 ``DEFAULT_AS_OF``）；
  不 import 分析器内部任何符号（规则表、私有函数一律不碰）。
* 输入全部经 ``http_parser.parse_http_bytes`` 构造——这本身是规格 §2 规定的入参形状。
* 断言只写规格/裁决明文（rule_id / severity / evidence / skipped / 排序 / 幂等 / 过滤 /
  transaction / coverage），没写的字段不猜。两种读法都成立的条目不写断言，记在
  ``docs/2.3-审查报告.md`` 的歧义清单里。

第二轮与第一轮冲突处以裁决书为准（F1 会话名两级、F4 Domain 降 medium、
F5 按 Content-Type 分流、F6 CSP 按指令分级、F7 CORS 要求跨站、F8 收窄、
#6 Expires 固定基准 as_of=2026-01-01），旧断言已同步改判。

运行：``python -m unittest discover -s tests -q``
"""

import dataclasses
import json
import sys
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
for _path in (str(SRC_DIR), str(PROJECT_ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import http_parser  # noqa: E402

# 规格 §2 的公开接口。两种导入路径都试：仓库没有包的 __init__.py，
# 1 BOT 的模块既可能写成 `import http_parser` 也可能写成包内相对导入。
try:  # pragma: no cover - 取决于实现方的包写法
    from analyzer import AnalysisReport, Finding, analyze
except ImportError:  # pragma: no cover
    from src.analyzer import AnalysisReport, Finding, analyze


REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="

SEVERITIES = ("info", "low", "medium", "high")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
CATEGORIES = ("cookie", "response-header", "request")

# 裁决书 §B-F3：coverage 必须覆盖全部规则 id。按规格独立列一遍（2.3 时期的旧条数
# + 2.6-规格 §1 新增的 5 条 = 28 条），不从实现里反射取，避免"实现漏了哪条"
# 被自己的取值方式掩盖。
ALL_RULE_IDS = frozenset({
    "cookie.missing-httponly",
    "cookie.missing-secure",
    "cookie.missing-samesite",
    "cookie.samesite-none-without-secure",
    "cookie.domain-too-wide",
    "cookie.expires-too-long",
    "cookie.prefix-violation",
    "cookie.session-cookie-on-auth",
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
    "request.sensitive-param-in-url",
    "request.get-with-body",
    "request.cookie-over-http",
    "request.duplicate-param",
    # ---- 2.6-规格 §1 新增 ----
    "header.x-xss-protection-legacy",
    "header.csp-missing",
    "header.csp-wildcard-allowlist",
    "header.csp-report-only-only",
    "header.missing-permissions-policy",
    # ---- 2.7-规格 §二 新增 ----
    "header.missing-coop",
    "header.missing-coep",
    "header.missing-corp",
    "header.cross-domain-policies-not-none",
    # ---- 2.7.4-裁决 E4 新增（28 → 33 条中的最后一条） ----
    "header.referrer-policy-unsafe",
})

COVERAGE_STATES = frozenset({"hit", "clean", "skipped", "not-applicable", "not-triggered"})


def make_document(*, request_line="GET / HTTP/1.1", request_headers=(),
                  request_body=None, status_line="HTTP/1.1 200 OK",
                  response_headers=(), response_body=None):
    """按 2.1/2.2 的标记格式拼一份字节保真的 ASCII 报文文档。

    头部行以原始字符串给出（``"Set-Cookie: a=1; Secure"``），保证测试里的
    evidence 断言能对着"输入文本"逐字比对。
    """
    lines = [REQUEST_MARKER, "", request_line]
    lines.extend(request_headers)
    lines.append("")
    if request_body is not None:
        lines.extend(request_body.split("\n"))
    lines.extend([RESPONSE_MARKER, "", status_line])
    lines.extend(response_headers)
    lines.append("")
    if response_body is not None:
        lines.extend(response_body.split("\n"))
    return "\r\n".join(lines) + "\r\n"


def make_multi_transaction(*response_header_groups, request_headers=("Host: example.com",)):
    """拼 N 个事务（每个事务 = 一个请求 + 一个响应），用于裁决书 F2 逐事务分析。"""
    lines = []
    for index, response_headers in enumerate(response_header_groups):
        lines += [REQUEST_MARKER, "", f"GET /p{index} HTTP/1.1"]
        lines += list(request_headers)
        lines += [""]
        lines += [RESPONSE_MARKER, "", "HTTP/1.1 200 OK"]
        lines += list(response_headers)
        lines += [""]
    return "\r\n".join(lines) + "\r\n"


def split_request_response(document):
    """按标记把文档切成（请求侧文本, 响应侧文本），用于 S1：校验 where 与 evidence 同侧。"""
    request_lines, response_lines = [], []
    current = None
    for line in document.split("\r\n"):
        if line == REQUEST_MARKER:
            current = request_lines
        elif line == RESPONSE_MARKER:
            current = response_lines
        elif current is not None:
            current.append(line)
    return "\r\n".join(request_lines), "\r\n".join(response_lines)


class BlackboxCase(unittest.TestCase):
    """公共脚手架：构造输入、调用 analyze、并对每份报告做契约体检。"""

    maxDiff = None

    # ------------------------------------------------------------------
    # 输入 / 调用
    # ------------------------------------------------------------------
    def parse(self, document):
        return http_parser.parse_http_bytes(document.encode("latin-1"))

    def analyze(self, document, **kwargs):
        """调用公开入口，并顺带校验报告契约与 evidence 铁律（§6）。"""
        report = analyze(self.parse(document), **kwargs)
        self._check_report(report, document)
        return report

    def _check_report(self, report, document):
        self.assertIsInstance(report, AnalysisReport, "analyze 必须返回 AnalysisReport")
        self.assertIsInstance(report.findings, list, "findings 必须是 list")
        self.assertIsInstance(report.skipped, list, "skipped 必须是 list")
        self.assertIsInstance(report.counters, dict, "counters 必须是 dict")

        request_text, response_text = split_request_response(document)
        for finding in report.findings:
            self.assertIsInstance(finding, Finding, "findings 元素必须是 Finding")
            self.assertIn(finding.severity, SEVERITIES,
                          f"{finding.rule_id}: 非法 severity {finding.severity!r}")
            self.assertIn(finding.category, CATEGORIES,
                          f"{finding.rule_id}: 非法 category {finding.category!r}")
            self.assertIn(finding.where, ("request", "response"),
                          f"{finding.rule_id}: 非法 where {finding.where!r}")
            self.assertIsInstance(finding.rule_id, str)
            self.assertTrue(finding.title, f"{finding.rule_id}: title 不能为空")
            self.assertTrue(finding.rationale, f"{finding.rule_id}: rationale 不能为空")
            self.assertIsInstance(finding.refs, tuple,
                                  f"{finding.rule_id}: refs 必须是 tuple（§2 声明）")
            # §6 铁律：evidence 必须是 parse_http_bytes 收到的那份文本的子串
            self.assertTrue(finding.evidence,
                            f"{finding.rule_id}: evidence 不能为空")
            self.assertIn(finding.evidence, document,
                          f"{finding.rule_id}: evidence 不是输入子串 -> {finding.evidence!r}")
            # 裁决 §E-S1：where 必须与 evidence 实际所在侧一致（不是判定对象的侧）
            in_request = finding.evidence in request_text
            in_response = finding.evidence in response_text
            if in_request and not in_response:
                self.assertEqual(
                    finding.where, "request",
                    f"{finding.rule_id}: evidence 取自请求侧（{finding.evidence!r}），"
                    f"where 却是 {finding.where!r}")
            elif in_response and not in_request:
                self.assertEqual(
                    finding.where, "response",
                    f"{finding.rule_id}: evidence 取自响应侧（{finding.evidence!r}），"
                    f"where 却是 {finding.where!r}")

        for entry in report.skipped:
            self.assertIsInstance(entry, tuple,
                                  f"skipped 元素必须是 (rule_id, 原因) 元组 -> {entry!r}")
            self.assertEqual(len(entry), 2, f"skipped 元素必须是二元组 -> {entry!r}")
            self.assertIsInstance(entry[0], str)
            self.assertIsInstance(entry[1], str)
            self.assertTrue(entry[1], "skipped 的跳过原因不能为空")

    # ------------------------------------------------------------------
    # 断言小工具
    # ------------------------------------------------------------------
    def ids(self, report):
        return [finding.rule_id for finding in report.findings]

    def for_rule(self, report, rule_id):
        return [finding for finding in report.findings if finding.rule_id == rule_id]

    def assert_single(self, report, rule_id, severity=None, evidence_contains=None,
                      where=None):
        """断言某 rule_id 恰好命中 1 条，并核对严重度/证据片段/方向。"""
        matched = self.for_rule(report, rule_id)
        self.assertEqual(
            len(matched), 1,
            f"{rule_id}: 期望恰好 1 条，实际 {len(matched)} 条；全量 rule_id={self.ids(report)}",
        )
        finding = matched[0]
        if severity is not None:
            self.assertEqual(finding.severity, severity,
                             f"{rule_id}: 严重度不符（evidence={finding.evidence!r}）")
        if evidence_contains is not None:
            self.assertIn(evidence_contains, finding.evidence,
                          f"{rule_id}: evidence 未指向预期对象 -> {finding.evidence!r}")
        if where is not None:
            self.assertEqual(finding.where, where, f"{rule_id}: where 不符")
        return finding

    def assert_absent(self, report, rule_id):
        matched = self.for_rule(report, rule_id)
        self.assertEqual(
            matched, [],
            f"{rule_id}: 不该报，实际报了 {len(matched)} 条，"
            f"evidence={[m.evidence for m in matched]}",
        )

    def skipped_ids(self, report):
        return [rule_id for rule_id, _ in report.skipped]

    def skipped_reason(self, report, rule_id):
        reasons = [reason for rid, reason in report.skipped if rid == rule_id]
        self.assertTrue(reasons,
                        f"{rule_id}: 应进 skipped，实际 skipped={report.skipped}")
        return " | ".join(reasons)

    def any_skipped_reason(self, report):
        return " | ".join(reason for _, reason in report.skipped)


# ===========================================================================
# §2 数据模型契约
# ===========================================================================
class TestDataModel(BlackboxCase):
    """Finding / AnalysisReport 的形状按 §2 逐条核对。"""

    def _report(self):
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/"],
        )
        return document, self.analyze(document, https_hint=True)

    def test_finding_is_frozen(self):
        _, report = self._report()
        self.assertTrue(report.findings, "这份输入至少应有一条 cookie 信号")
        finding = report.findings[0]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            finding.severity = "high"  # §2: @dataclass(frozen=True)

    def test_to_dict_is_json_serializable(self):
        _, report = self._report()
        payload = json.loads(json.dumps(report.to_dict(), ensure_ascii=False))
        self.assertIn("findings", payload)
        self.assertIn("skipped", payload)
        self.assertIn("counters", payload)
        self.assertEqual(len(payload["findings"]), len(report.findings))

    def test_skipped_roundtrips_as_pairs(self):
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=localhost"],
        )
        report = self.analyze(document, https_hint=None)
        payload = json.loads(json.dumps(report.to_dict(), ensure_ascii=False))
        self.assertTrue(payload["skipped"], "to_dict 必须带上 skipped")
        for entry in payload["skipped"]:
            self.assertEqual(len(entry), 2, f"skipped 项应是 (rule_id, 原因)：{entry!r}")

    def test_counters_match_findings(self):
        document = make_document(
            request_line="GET /?token=abc HTTP/1.1",
            request_headers=["Host: example.com"],
            response_headers=["Set-Cookie: sessionid=abc; Path=/",
                              "Server: nginx/1.24.0"],
        )
        report = self.analyze(document, https_hint=True)
        self.assertEqual(sum(report.counters.values()), len(report.findings),
                         "counters 各 severity 之和必须等于 findings 总数")
        for severity, count in report.counters.items():
            self.assertIn(severity, SEVERITIES,
                          f"counters 出现非法 severity 键 {severity!r}")
            self.assertEqual(
                count,
                len([f for f in report.findings if f.severity == severity]),
                f"counters[{severity!r}] 与 findings 实际条数不符",
            )

    def test_to_markdown_mentions_rules(self):
        _, report = self._report()
        text = report.to_markdown()
        self.assertIsInstance(text, str)
        self.assertTrue(text.strip(), "to_markdown 不能返回空串")
        self.assertTrue(
            any(finding.rule_id in text for finding in report.findings),
            "to_markdown 至少要写出命中的 rule_id",
        )


# ===========================================================================
# §3.1 Cookie 八条规则
# ===========================================================================
class TestCookieHttpOnly(BlackboxCase):
    """cookie.missing-httponly：会话名 medium / 非会话名 low。"""

    def test_session_name_is_medium(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: sessionid=abc123; Path=/; Secure; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "cookie.missing-httponly", "medium",
                                     evidence_contains="sessionid=abc123")
        self.assertEqual(finding.where, "response")
        self.assertEqual(finding.category, "cookie")

    def test_non_session_name_is_low(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: theme=dark; Path=/; Secure; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="theme=dark")

    def test_httponly_present_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.missing-httponly")

    def test_bare_httponly_attribute_counts(self):
        """§4.4：属性名后允许裸属性（HttpOnly 裸写）。"""
        document = make_document(
            response_headers=[
                "Set-Cookie: sessionid=abc123; Path=/; Secure; HttpOnly",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.missing-httponly")

    def test_name_match_is_case_insensitive(self):
        """§3.1：会话名判据大小写不敏感。"""
        document = make_document(
            response_headers=["Set-Cookie: SESSIONID=abc; Path=/; Secure; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="SESSIONID=abc")


class TestCookieSecure(BlackboxCase):
    """cookie.missing-secure：会话名 medium / 非会话名 low。"""

    def test_session_name_is_medium(self):
        """F1：命中显式名单（access_token）→ medium。"""
        document = make_document(
            response_headers=[
                "Set-Cookie: access_token=t0k; Path=/; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-secure", "medium",
                           evidence_contains="access_token=t0k")

    def test_non_session_name_is_low(self):
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-secure", "low",
                           evidence_contains="lang=zh")

    def test_secure_present_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: auth_token=t0k; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.missing-secure")


class TestCookieSameSite(BlackboxCase):
    """cookie.missing-samesite / cookie.samesite-none-without-secure。"""

    def test_missing_samesite_is_low(self):
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; Secure; HttpOnly"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-samesite", "low",
                           evidence_contains="lang=zh")

    def test_samesite_present_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; Secure; HttpOnly; SameSite=Strict"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.missing-samesite")

    def test_none_without_secure_is_medium(self):
        document = make_document(
            response_headers=["Set-Cookie: sid=1; Path=/; HttpOnly; SameSite=None"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.samesite-none-without-secure", "medium",
                           evidence_contains="SameSite=None")

    def test_none_with_secure_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: sid=1; Path=/; Secure; HttpOnly; SameSite=None",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.samesite-none-without-secure")

    def test_none_value_is_case_insensitive(self):
        """§4.2：SameSite 的**值**大小写不敏感（浏览器接受 none）。"""
        document = make_document(
            response_headers=["Set-Cookie: sid=1; Path=/; HttpOnly; samesite=none"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.samesite-none-without-secure", "medium",
                           evidence_contains="samesite=none")


class TestCookieDomainBoundary(BlackboxCase):
    """§3.1 注 + 裁决书 F4：Domain 判据边界（单标签降为 medium / localhost 进 skipped）。"""

    def test_single_label_domain_is_medium(self):
        """X2（2.7.7）：`Domain=com` 是公共后缀，浏览器会**直接丢弃**该 Cookie，
        因此从 medium 降为 info —— 这是配置错误（Cookie 根本没存），不是安全风险。"""
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=com; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.domain-too-wide", "info",
                           evidence_contains="Domain=com")

    def test_leading_dot_two_labels_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=.example.com; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.domain-too-wide")

    def test_leading_dot_single_label_is_medium(self):
        """去掉前导 `.` 后只剩一段（`.com`）仍是公共后缀。

        2.7.7-X2：浏览器会直接丢弃该 Cookie → 配置错误（info/optional），不是安全风险。
        """
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=.com; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.domain-too-wide", "info",
                           evidence_contains="Domain=.com")

    def test_intranet_single_label_is_medium_with_rationale(self):
        """F4 + X2：`Domain=corp` 内网单标签 → info，且 rationale 说明公共后缀/丢弃。"""
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=corp; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        # X2：单标签域同样按"公共后缀 → 浏览器丢弃"处理，档位 info
        finding = self.assert_single(report, "cookie.domain-too-wide", "info",
                                     evidence_contains="Domain=corp")
        self.assertIn("公共后缀", finding.rationale,
                      f"F4 要求 rationale 写明无公共后缀表，实际：{finding.rationale!r}")

    def test_localhost_is_skipped_not_reported(self):
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=localhost; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.domain-too-wide")
        reason = self.skipped_reason(report, "cookie.domain-too-wide")
        self.assertIn("localhost", reason,
                      f"skipped 原因应点明 localhost 场景，实际：{reason!r}")

    def test_two_label_domain_subdomain_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=a.b.example.co.uk; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.domain-too-wide")


class TestCookieExpires(BlackboxCase):
    """cookie.expires-too-long：Max-Age > 31536000 或 Expires 晚于 400 天。"""

    def test_max_age_over_one_year_is_low(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: a=1; Max-Age=31536001; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.expires-too-long", "low",
                           evidence_contains="Max-Age=31536001")

    def test_max_age_boundary_is_silent(self):
        """31536000 秒整等于一年，规格写的是 `>`，边界不报。"""
        document = make_document(
            response_headers=[
                "Set-Cookie: a=1; Max-Age=31536000; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.expires-too-long")

    def test_far_future_expires_is_low(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: a=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT; "
                "Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.expires-too-long", "low",
                           evidence_contains="Expires=Thu, 01 Jan 2099")

    def test_past_expires_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: a=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT; "
                "Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.expires-too-long")


class TestCookiePrefix(BlackboxCase):
    """cookie.prefix-violation：__Secure- / __Host- 前缀违规。"""

    def test_secure_prefix_without_secure_is_medium(self):
        document = make_document(
            response_headers=["Set-Cookie: __Secure-id=1; Path=/; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.prefix-violation", "medium",
                           evidence_contains="__Secure-id=1")

    def test_host_prefix_compliant_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: __Host-id=1; Secure; Path=/; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.prefix-violation")

    def test_host_prefix_with_domain_is_medium(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: __Host-id=1; Secure; Path=/; Domain=example.com; "
                "HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.prefix-violation", "medium",
                           evidence_contains="__Host-id=1")

    def test_host_prefix_without_path_is_medium(self):
        document = make_document(
            response_headers=["Set-Cookie: __Host-id=1; Secure; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.prefix-violation", "medium",
                           evidence_contains="__Host-id=1")


class TestCookieSessionOnAuth(BlackboxCase):
    """cookie.session-cookie-on-auth：会话名 cookie 无 Max-Age/Expires -> info。"""

    def test_session_cookie_without_expiry_is_info(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.session-cookie-on-auth", "info",
                           evidence_contains="sessionid=abc")

    def test_session_cookie_with_max_age_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: sessionid=abc; Max-Age=3600; Path=/; Secure; "
                "HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.session-cookie-on-auth")

    def test_non_session_cookie_without_expiry_is_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.session-cookie-on-auth")


# ===========================================================================
# §3.2 响应头安全项
# ===========================================================================
class TestHsts(BlackboxCase):
    """header.missing-hsts / header.hsts-short-max-age。"""

    def test_missing_hsts_on_https_is_low(self):
        document = make_document(response_headers=["Content-Type: text/html"])
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.missing-hsts", "low")
        self.assertEqual(finding.where, "response")
        self.assertEqual(finding.category, "response-header")

    def test_hsts_present_is_silent(self):
        document = make_document(
            response_headers=[
                "Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-hsts")

    def test_https_unknown_goes_to_skipped(self):
        """§3.2：https_hint is None -> 必须进 skipped，不得当通过或失败。"""
        document = make_document(response_headers=["Content-Type: text/html"])
        report = self.analyze(document, https_hint=None)
        self.assert_absent(report, "header.missing-hsts")
        reason = self.skipped_reason(report, "header.missing-hsts")
        # 2.7.7-X1 把原因统一成「传输方式未知（https_hint=None），无法判断 HSTS 是否生效」。
        # 断语义不断整句：只要说清"传输方式未知"且"判断不了"即可。
        self.assertTrue("传输方式未知" in reason or "未知是否 HTTPS" in reason,
                        f"skipped 原因必须说明传输方式未知，实际：{reason!r}")
        self.assertTrue(any(word in reason for word in ("无法判断", "判断不了", "未知")),
                        f"skipped 原因必须说明判断不了，实际：{reason!r}")

    def test_https_false_does_not_report_hsts(self):
        document = make_document(response_headers=["Content-Type: text/html"])
        report = self.analyze(document, https_hint=False)
        self.assert_absent(report, "header.missing-hsts")

    def test_hsts_short_max_age_is_info(self):
        document = make_document(
            response_headers=["Strict-Transport-Security: max-age=3600"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.hsts-short-max-age", "info",
                           evidence_contains="max-age=3600")

    def test_hsts_boundary_is_silent(self):
        """15552000 整（180 天）不报——规格是 `<` 严格小于。"""
        document = make_document(
            response_headers=["Strict-Transport-Security: max-age=15552000"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.hsts-short-max-age")

    def test_hsts_long_max_age_is_silent(self):
        document = make_document(
            response_headers=["Strict-Transport-Security: max-age=63072000"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.hsts-short-max-age")


class TestNoSniffAndFrame(BlackboxCase):
    """header.missing-nosniff / header.missing-frame-options（含空值头）。"""

    def test_missing_nosniff_is_low(self):
        document = make_document(
            response_headers=["X-Frame-Options: DENY"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.missing-nosniff", "low")

    def test_nosniff_present_is_silent(self):
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff",
                              "X-Frame-Options: DENY"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-nosniff")

    def test_missing_frame_options_is_medium(self):
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.missing-frame-options", "medium")

    def test_frame_options_present_is_silent(self):
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff",
                              "X-Frame-Options: DENY"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-frame-options")

    def test_csp_frame_ancestors_replaces_frame_options(self):
        document = make_document(
            response_headers=[
                "X-Content-Type-Options: nosniff",
                "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-frame-options")

    def test_empty_frame_options_header_is_reported(self):
        """§4.3：空值头视为存在但无效，rationale 必须注明「值为空」。"""
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff",
                              "X-Frame-Options:"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.missing-frame-options",
                                     "medium")
        self.assertIn("值为空", finding.rationale,
                      f"空值头的 rationale 必须注明「值为空」，实际：{finding.rationale!r}")


class TestWeakCsp(BlackboxCase):
    """header.weak-csp：unsafe-inline / unsafe-eval / 单独 *。"""

    def _report(self, csp_value):
        document = make_document(
            response_headers=[
                "X-Content-Type-Options: nosniff",
                "X-Frame-Options: DENY",
                f"Content-Security-Policy: {csp_value}",
            ],
        )
        return self.analyze(document, https_hint=True)

    def test_unsafe_inline_is_medium(self):
        report = self._report("default-src 'self' 'unsafe-inline'")
        self.assert_single(report, "header.weak-csp", "medium",
                           evidence_contains="unsafe-inline")

    def test_unsafe_eval_is_medium(self):
        report = self._report("script-src 'self' 'unsafe-eval'")
        self.assert_single(report, "header.weak-csp", "medium",
                           evidence_contains="unsafe-eval")

    def test_standalone_star_is_medium(self):
        """2.6-规格 §三：裸 `*` 改由 `header.csp-wildcard-allowlist` 专管，
        本规则不再把 `*` 计入弱来源（规则边界变更，不是放松）。"""
        report = self._report("default-src *")
        self.assert_absent(report, "header.weak-csp")
        self.assert_single(report, "header.csp-wildcard-allowlist", "medium",
                           evidence_contains="default-src *")

    def test_wildcard_subdomain_source_is_silent(self):
        """`*.example.com` 不是「单独 *」，属正常源表达式。"""
        report = self._report("default-src 'self'; img-src *.example.com")
        self.assert_absent(report, "header.weak-csp")

    def test_strict_csp_is_silent(self):
        report = self._report("default-src 'self'; frame-ancestors 'self'")
        self.assert_absent(report, "header.weak-csp")


class TestCors(BlackboxCase):
    """三条重点 CORS 规则。"""

    def test_wildcard_with_credentials_is_medium(self):
        """D10（2.5.2）：通配符 + 凭据由 high 降为 **medium**。

        理由：带凭据请求遇到 `ACAO: *` 浏览器直接拒绝响应，后果是 CORS 功能失效而非
        数据泄露；真正高危的是"反射任意 Origin + 凭据"，由 cors-reflect-origin 覆盖。
        """
        document = make_document(
            response_headers=["Access-Control-Allow-Origin: *",
                              "Access-Control-Allow-Credentials: true"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(
            report, "header.cors-wildcard-with-credentials", "medium",
            evidence_contains="Access-Control-Allow-Origin: *")
        self.assertEqual(finding.category, "response-header")
        self.assertIn("浏览器", finding.rationale,
                      f"D10 要求 rationale 写明浏览器会拒绝，实际：{finding.rationale!r}")

    def test_wildcard_without_credentials_is_silent(self):
        document = make_document(
            response_headers=["Access-Control-Allow-Origin: *"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cors-wildcard-with-credentials")

    def test_reflected_origin_with_credentials_is_high(self):
        document = make_document(
            request_headers=["Host: example.com", "Origin: https://evil.example"],
            response_headers=["Access-Control-Allow-Origin: https://evil.example",
                              "Access-Control-Allow-Credentials: true"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cors-reflect-origin", "high",
                           evidence_contains="Access-Control-Allow-Origin: https://evil.example")

    def test_different_origin_is_silent(self):
        document = make_document(
            request_headers=["Host: example.com", "Origin: https://site.example"],
            response_headers=["Access-Control-Allow-Origin: https://evil.example",
                              "Access-Control-Allow-Credentials: true"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cors-reflect-origin")

    def test_reflection_without_credentials_is_low(self):
        """P1-4（1.6.0，替代 §3.2 旧口径）：反射任意来源但无 ACAC → low，不再静默。

        旧断言（assert_absent）等于承认 coverage=clean，读者会读成"检查过、没问题"。
        """
        document = make_document(
            request_headers=["Host: example.com", "Origin: https://evil.example"],
            response_headers=["Access-Control-Allow-Origin: https://evil.example"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cors-reflect-origin", "low")

    def test_null_origin_is_medium(self):
        document = make_document(
            response_headers=["Access-Control-Allow-Origin: null"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cors-null-origin", "medium",
                           evidence_contains="Access-Control-Allow-Origin: null")

    def test_normal_origin_is_silent(self):
        document = make_document(
            response_headers=["Access-Control-Allow-Origin: https://site.example"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cors-null-origin")


class TestCacheEvidenceBasis(BlackboxCase):
    """D12（2.5.2）：`cache-on-sensitive` 的 evidence 只能是
    ① `Set-Cookie:` 行 → ② 响应起始行（`HTTP/`）→ ③ 请求 `Cookie:` 行；**禁止取正文行**。
    """

    PREFIXES = ("Set-Cookie:", "HTTP/", "Cookie:")

    def _assert_legal_prefix(self, finding):
        self.assertTrue(
            finding.evidence.startswith(self.PREFIXES),
            f"D12：cache-on-sensitive 的 evidence 必须以下列之一开头 {self.PREFIXES}，"
            f"实际 {finding.evidence!r}",
        )

    def test_set_cookie_trigger_uses_set_cookie_line(self):
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "low")
        self.assertTrue(finding.evidence.startswith("Set-Cookie:"),
                        f"D12 ①：优先取 Set-Cookie 行，实际 {finding.evidence!r}")

    def test_body_literal_trigger_uses_start_line(self):
        """正文里含 secret 时，证据也不能是正文行——必须回落到响应起始行。"""
        document = make_document(
            response_headers=["Content-Type: application/json", "Content-Length: 8"],
            response_body="secret=1",
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "low")
        self._assert_legal_prefix(finding)
        self.assertTrue(finding.evidence.startswith("HTTP/"),
                        f"D12 ②：无 Set-Cookie 时应取响应起始行，实际 {finding.evidence!r}")
        self.assertNotIn("secret", finding.evidence,
                         "D12：禁止把正文行当证据")

    def test_get_with_cookie_trigger_uses_cookie_line(self):
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/html", "Content-Length: 2"],
            response_body="hi",
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "info")
        self._assert_legal_prefix(finding)
        self.assertTrue(finding.evidence.startswith("Cookie:"),
                        f"D12 ③：带 Cookie 的 GET 应取请求 Cookie 行，实际 {finding.evidence!r}")
        self.assertEqual(finding.where, "request",
                         "evidence 在请求侧，where 必须跟证据走（2.5.1-S1）")

    def test_no_finding_evidence_starts_with_body_text(self):
        """兜底断言：同一报文里任何 cache-on-sensitive 证据都不是正文行。"""
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: application/json",
                              "Content-Length: 8",
                              "Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
            response_body="secret=1",
        )
        report = self.analyze(document, https_hint=True)
        matched = self.for_rule(report, "header.cache-on-sensitive")
        self.assertTrue(matched)
        for finding in matched:
            self._assert_legal_prefix(finding)
            self.assertNotIn("secret", finding.evidence)


class TestCacheEvidenceSource(BlackboxCase):
    """F3（2.5.4）：evidence 按**触发源**记录，不许靠"行首前缀"反查正文行。

    正文里恰好出现以 `Cookie:` / `Set-Cookie:` / `HTTP/` 开头的行时，不得把它当证据。
    """

    def test_body_line_starting_with_cookie_is_not_evidence(self):
        body = "Cookie: body-fake=2"
        document = make_document(
            request_line="GET /p HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/plain", f"Content-Length: {len(body)}"],
            response_body=body,
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "info")
        self.assertIn("sid=1", finding.evidence,
                      f"F3：必须取请求头块里的 Cookie 行，实际 {finding.evidence!r}")
        self.assertNotIn("body-fake", finding.evidence,
                         "F3：正文里的 `Cookie:` 行不得被当成证据")
        self.assertEqual(finding.where, "request")

    def test_body_line_starting_with_set_cookie_is_not_evidence(self):
        body = "Set-Cookie: body-fake=1"
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
                              "Content-Type: text/plain",
                              f"Content-Length: {len(body)}"],
            response_body=body,
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "low")
        self.assertIn("sessionid=abc", finding.evidence,
                      f"F3：必须取响应头块里的 Set-Cookie 行，实际 {finding.evidence!r}")
        self.assertNotIn("body-fake", finding.evidence,
                         "F3：正文里的 `Set-Cookie:` 行不得被当成证据")

    def test_body_line_looking_like_status_line_is_not_evidence(self):
        body = "HTTP/1.1 599 token=leak"   # 以 HTTP/ 开头且含 token（正文字面量触发）
        document = make_document(
            response_headers=["Content-Type: text/plain", f"Content-Length: {len(body)}"],
            response_body=body,
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "low")
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK",
                         f"F3：正文里伪装成状态行的行不得被当成证据，实际 {finding.evidence!r}")


class TestCoverageBodyLiteralHit(BlackboxCase):
    """F4：只有正文字面量触发的 cache-on-sensitive，coverage 必须记 `hit`。"""

    def test_body_literal_only_trigger_marks_hit(self):
        body = "secret=1"
        document = make_document(
            response_headers=["Content-Type: application/json",
                              f"Content-Length: {len(body)}"],
            response_body=body,
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cache-on-sensitive", "low")
        self.assertEqual(report.coverage.get("header.cache-on-sensitive"), "hit",
                         "F4：正文字面量触发的规则在 coverage 里必须是 hit，不是 not-applicable")


class TestServerLeak(BlackboxCase):
    """header.server-version-leak：Server / X-Powered-By 含版本号模式。"""

    def test_server_with_version_is_info(self):
        document = make_document(response_headers=["Server: nginx/1.24.0"])
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.server-version-leak", "info",
                           evidence_contains="nginx/1.24.0")

    def test_x_powered_by_is_info(self):
        document = make_document(response_headers=["X-Powered-By: PHP/8.1.2"])
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.server-version-leak", "info",
                           evidence_contains="PHP/8.1.2")

    def test_server_without_version_is_silent(self):
        document = make_document(response_headers=["Server: nginx"])
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.server-version-leak")


class TestReferrerPolicy(BlackboxCase):
    """header.missing-referrer-policy（D11：非 HTML 响应不报，进 coverage not-applicable）。"""

    def test_missing_is_info_for_html(self):
        document = make_document(
            response_headers=["Content-Type: text/html",
                              "X-Content-Type-Options: nosniff"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.missing-referrer-policy", "info")

    def test_missing_is_info_without_content_type(self):
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.missing-referrer-policy", "info")

    def test_json_response_is_not_applicable(self):
        """D11：`application/json` 缺 Referrer-Policy **不报**，进 coverage not-applicable。"""
        document = make_document(
            response_headers=["Content-Type: application/json; charset=utf-8",
                              "X-Content-Type-Options: nosniff"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-referrer-policy")
        self.assertEqual(report.coverage.get("header.missing-referrer-policy"),
                         "not-applicable",
                         "D11：JSON 响应的这条规则在 coverage 里必须是 not-applicable")

    def test_plain_text_response_is_not_applicable(self):
        document = make_document(
            response_headers=["Content-Type: text/plain",
                              "X-Content-Type-Options: nosniff"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-referrer-policy")
        self.assertEqual(report.coverage.get("header.missing-referrer-policy"),
                         "not-applicable")

    def test_present_is_silent(self):
        document = make_document(
            response_headers=["Content-Type: text/html",
                              "X-Content-Type-Options: nosniff",
                              "Referrer-Policy: no-referrer"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-referrer-policy")


class TestCacheOnSensitive(BlackboxCase):
    """header.cache-on-sensitive（裁决书 F8 收窄后的判据）。

    F8：仅当「响应 Set-Cookie 名命中 F1 显式名单」或「响应体含 password/token/secret
    字面量」且缺 `Cache-Control: no-store` → low；普通 cookie（theme=dark）不报。
    """

    def test_sensitive_cookie_without_no_store_is_low(self):
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cache-on-sensitive", "low",
                           evidence_contains="Set-Cookie: sessionid=abc")

    def test_ordinary_cookie_without_no_store_is_silent(self):
        """F8 点名：`theme=dark` 无 no-store 不报。"""
        document = make_document(
            response_headers=["Set-Cookie: theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_no_store_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
                              "Cache-Control: no-store"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_no_store_among_other_directives_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
                              "Cache-Control: private, no-store"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_response_body_with_secret_literal_is_low(self):
        """F8 第二条触发：响应体含 `secret` 字面量且缺 no-store → low。"""
        document = make_document(
            response_headers=["Content-Type: application/json",
                              "Content-Length: 8"],
            response_body="secret=1",
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cache-on-sensitive", "low")

    def test_get_with_cookie_and_body_is_info(self):
        """R3：带 Cookie 的 GET + 缺 no-store + 响应体非空 → **info**（恢复触发，不删）。

        裁决 §E-S1：证据取自请求的 Cookie 行，`where` 必须是 `request`（不是判定的 response）。
        """
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/html", "Content-Length: 2"],
            response_body="hi",
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.cache-on-sensitive", "info",
                                     evidence_contains="Cookie: sid=1",
                                     where="request")
        self.assertIn("证据取自请求", finding.rationale,
                      f"S1 要求 rationale 说明证据取自请求侧，实际：{finding.rationale!r}")
        self.assertIn("no-store", finding.rationale,
                      f'S1 要求 rationale 保留「判定针对响应缺 no-store」，实际：{finding.rationale!r}')

    def test_get_with_cookie_and_empty_body_is_silent(self):
        """R3 的门槛：`body_length > 0` 才报；响应体为空不报。"""
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/html"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_both_triggers_coexist(self):
        """R3：命中显式名单的 Set-Cookie 是 low，带 Cookie 的 GET 是 info，两条并存。"""
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/html",
                              "Content-Length: 2",
                              "Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
            response_body="hi",
        )
        report = self.analyze(document, https_hint=True)
        matched = self.for_rule(report, "header.cache-on-sensitive")
        self.assertEqual(len(matched), 2,
                         f"R3：两条触发应并存，实际 {len(matched)} 条："
                         f"{[(m.severity, m.evidence) for m in matched]}")
        self.assertEqual(sorted(m.severity for m in matched), ["info", "low"],
                         "R3：一条 low（Set-Cookie 命中名单）+ 一条 info（带 Cookie 的 GET）")
        by_severity = {finding.severity: finding for finding in matched}
        self.assertEqual(by_severity["low"].where, "response",
                         "S1：Set-Cookie 证据在响应侧，where 必须是 response")
        self.assertEqual(by_severity["info"].where, "request",
                         "S1：Cookie 证据在请求侧，where 必须是 request")

    def test_get_with_cookie_but_no_store_present_is_silent(self):
        """恢复后的触发仍受 no-store 约束。"""
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/html",
                              "Content-Length: 2",
                              "Cache-Control: no-store"],
            response_body="hi",
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_post_with_cookie_is_silent(self):
        """R3 只恢复 GET 系触发，POST 带 cookie 不报（规格原文是"带 cookie 的 GET"）。"""
        document = make_document(
            request_line="POST /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1", "Content-Length: 2"],
            request_body="hi",
            response_headers=["Content-Type: text/html", "Content-Length: 2"],
            response_body="hi",
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_plain_response_without_secrets_is_silent(self):
        document = make_document(
            response_headers=["Content-Type: text/html", "Cache-Control: no-store"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")


# ===========================================================================
# §4.1 多值 Set-Cookie：逐条独立判定 / 逐条出 finding
# ===========================================================================
class TestMultiValueSetCookie(BlackboxCase):
    """主管点名的核心用例：两条 Set-Cookie，一条合规一条违规。"""

    def test_only_violating_cookie_is_reported(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: theme=dark; Secure; HttpOnly; SameSite=Lax; Path=/",
                "Set-Cookie: coupon=SAVE10",
            ],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "cookie.missing-httponly", "low",
                                     evidence_contains="coupon=SAVE10")
        self.assertNotIn("theme=dark", finding.evidence,
                         "evidence 必须指向违规的那一条，不能指到合规那条")
        leftovers = [f for f in report.findings
                     if f.rule_id.startswith("cookie.") and "theme=dark" in f.evidence]
        self.assertEqual(leftovers, [],
                         f"合规 cookie 不该产生任何 cookie.* finding，实际：{[f.rule_id for f in leftovers]}")

    def test_each_violating_cookie_gets_its_own_finding(self):
        document = make_document(
            response_headers=["Set-Cookie: alpha=1", "Set-Cookie: beta=2"],
        )
        report = self.analyze(document, https_hint=True)
        matched = self.for_rule(report, "cookie.missing-httponly")
        self.assertEqual(len(matched), 2,
                         f"两条都缺 HttpOnly 就应出两条，实际 {len(matched)} 条")
        evidences = sorted(f.evidence for f in matched)
        self.assertIn("alpha=1", evidences[0])
        self.assertIn("beta=2", evidences[1])
        # 同一 rule 的多条 finding 按输入出现顺序（§2「再按 against 出现顺序」）
        positions = [document.index(f.evidence) for f in matched]
        self.assertEqual(positions, sorted(positions),
                         "同规则多条 finding 必须按输入出现顺序排列")

    def test_compliant_only_cookie_set_is_fully_silent(self):
        document = make_document(
            response_headers=[
                "Set-Cookie: __Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assertEqual([f for f in report.findings if f.rule_id.startswith("cookie.")],
                         [], f"完全合规的 cookie 不该有任何 cookie.* finding：{self.ids(report)}")


# ===========================================================================
# §6 evidence 铁律（专测）
# ===========================================================================
class TestEvidenceIronLaw(BlackboxCase):
    """每一条 finding 的 evidence 都能在输入原文里找到。"""

    def test_all_findings_of_rich_document_are_verifiable(self):
        document = make_document(
            request_line="GET /login?token=tok123&user=a&user=b HTTP/1.1",
            request_headers=["Host: example.com",
                             "Cookie: sid=abc",
                             "Origin: https://evil.example"],
            response_headers=[
                "Set-Cookie: sessionid=xyz; Path=/",
                "Set-Cookie: coupon=SAVE10",
                "Access-Control-Allow-Origin: https://evil.example",
                "Access-Control-Allow-Credentials: true",
                "Server: nginx/1.24.0",
                "Content-Security-Policy: default-src 'self' 'unsafe-inline'",
            ],
        )
        report = self.analyze(document, https_hint=False)
        self.assertGreaterEqual(len(report.findings), 8,
                                "这份输入应当命中多条规则，用来说明证据抽查有覆盖面")
        checked = 0
        for finding in report.findings:
            self.assertTrue(finding.evidence)
            self.assertIn(finding.evidence, document,
                          f"{finding.rule_id}: evidence 不可复核 -> {finding.evidence!r}")
            checked += 1
        self.assertEqual(checked, len(report.findings))

    def test_evidence_stays_verifiable_with_empty_value_header(self):
        """空值头的 evidence 也不能带出输入里没有的字符（如多出来的空格）。"""
        document = make_document(
            response_headers=["X-Frame-Options:", "X-Content-Type-Options:"],
        )
        report = self.analyze(document, https_hint=True)
        for finding in report.findings:
            self.assertIn(finding.evidence, document,
                          f"{finding.rule_id}: evidence 不可复核 -> {finding.evidence!r}")

    def test_crlf_document_evidence_is_verifiable(self):
        """文档用 CRLF 拼装，evidence 若带了裸 LF 就查不出来。"""
        document = make_document(
            response_headers=["Set-Cookie: sessionid=abc; Path=/; Domain=com"],
        )
        report = self.analyze(document, https_hint=True)
        for finding in report.findings:
            self.assertIn(finding.evidence, document)


# ===========================================================================
# §2 rules 白名单与 ! 排除
# ===========================================================================
class TestRulesFilter(BlackboxCase):
    """rules=None 全开；list=白名单；"!" 前缀=排除。"""

    def _document(self):
        return make_document(
            request_line="GET /login?token=tok123 HTTP/1.1",
            request_headers=["Host: example.com"],
            response_headers=[
                "Set-Cookie: sessionid=xyz; Path=/",
                "Server: nginx/1.24.0",
            ],
        )

    def test_single_rule_whitelist(self):
        report = self.analyze(self._document(),
                             https_hint=True, rules=["cookie.missing-httponly"])
        self.assertTrue(report.findings, "白名单里的规则本身应当命中")
        self.assertEqual(set(self.ids(report)), {"cookie.missing-httponly"},
                         f"白名单外不应出现任何 finding，实际：{sorted(set(self.ids(report)))}")

    def test_multi_rule_whitelist(self):
        report = self.analyze(
            self._document(), https_hint=True,
            rules=["cookie.missing-httponly", "header.missing-hsts"],
        )
        self.assertLessEqual(set(self.ids(report)),
                             {"cookie.missing-httponly", "header.missing-hsts"})
        self.assertIn("cookie.missing-httponly", self.ids(report))
        self.assertIn("header.missing-hsts", self.ids(report))

    def test_exclusion_prefix_disables_rule_only(self):
        baseline = self.analyze(self._document(), https_hint=True)
        self.assertIn("header.missing-referrer-policy", self.ids(baseline),
                      "基线必须命中被排除的规则，否则这条用例证明不了任何事")
        filtered = self.analyze(self._document(), https_hint=True,
                                rules=["!header.missing-referrer-policy"])
        self.assert_absent(filtered, "header.missing-referrer-policy")
        self.assertIn("header.missing-hsts", self.ids(filtered),
                      "排除一条规则不应关掉其他规则")
        self.assertGreater(len(filtered.findings), 1)

    def test_exclusion_of_missing_nosniff(self):
        filtered = self.analyze(self._document(), https_hint=True,
                                rules=["!header.missing-nosniff"])
        self.assert_absent(filtered, "header.missing-nosniff")
        self.assertIn("cookie.missing-httponly", self.ids(filtered))


# ===========================================================================
# §2 排序稳定与幂等
# ===========================================================================
KITCHEN_SINK = make_document(
    request_line="POST /api/login?token=tok123&user=a&user=b HTTP/1.1",
    request_headers=["Host: example.com",
                     "Origin: https://evil.example",
                     "Cookie: sid=abc",
                     "Content-Length: 4"],
    request_body="abcd",
    response_headers=[
        "Set-Cookie: sessionid=xyz; Path=/",
        "Set-Cookie: theme=dark; Secure; HttpOnly; SameSite=Lax",
        "Access-Control-Allow-Origin: https://evil.example",
        "Access-Control-Allow-Credentials: true",
        "Server: nginx/1.24.0",
        "Content-Security-Policy: default-src 'self' 'unsafe-inline'",
    ],
)


class TestOrderingAndIdempotency(BlackboxCase):
    """§2：severity 降序 -> rule_id 升序 -> 出现顺序；两次分析完全相同。"""

    def test_severity_then_rule_id_ordering(self):
        report = self.analyze(KITCHEN_SINK, https_hint=True)
        self.assertGreaterEqual(len(report.findings), 8)
        ranks = [SEVERITY_RANK[f.severity] for f in report.findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True),
                         f"未按 severity 降序：{[(f.severity, f.rule_id) for f in report.findings]}")
        for left, right in zip(report.findings, report.findings[1:]):
            if left.severity == right.severity:
                self.assertLessEqual(
                    left.rule_id, right.rule_id,
                    f"同级必须按 rule_id 升序：{left.rule_id} 在 {right.rule_id} 之前",
                )

    def test_same_rule_same_severity_keeps_input_order(self):
        report = self.analyze(KITCHEN_SINK, https_hint=True)
        positions = {}
        for finding in report.findings:
            positions.setdefault((finding.severity, finding.rule_id), []).append(
                KITCHEN_SINK.index(finding.evidence))
        for key, seq in positions.items():
            self.assertEqual(seq, sorted(seq),
                             f"{key} 的多条 finding 未按出现顺序排列：{seq}")

    def test_two_runs_are_identical(self):
        first = self.analyze(KITCHEN_SINK, https_hint=True)
        second = self.analyze(KITCHEN_SINK, https_hint=True)
        self.assertEqual(first.to_dict(), second.to_dict(),
                         "同一输入两次分析的 to_dict 必须完全相同")

    def test_same_exchange_twice_is_identical(self):
        exchange = self.parse(KITCHEN_SINK)
        first = analyze(exchange, https_hint=True)
        second = analyze(exchange, https_hint=True)
        self.assertEqual(first.to_dict(), second.to_dict(),
                         "同一 exchange 反复分析必须幂等")

    def test_counters_are_stable(self):
        first = self.analyze(KITCHEN_SINK, https_hint=True)
        second = self.analyze(KITCHEN_SINK, https_hint=True)
        self.assertEqual(first.counters, second.counters)


# ===========================================================================
# §4 解析细节（多值 / 重复头 / 畸形 Cookie）
# ===========================================================================
class TestParseDetail(BlackboxCase):
    """§4.1 重复头只判第一条 + §4.4 畸形 Set-Cookie（裁决 #8/#9 已改 skip 归属）。"""

    def test_duplicate_hsts_judges_first_only(self):
        document = make_document(
            response_headers=[
                "Strict-Transport-Security: max-age=3600",
                "Strict-Transport-Security: max-age=63072000",
            ],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "header.hsts-short-max-age", "info",
                                     evidence_contains="max-age=3600")
        self.assertIn("max-age=3600", finding.evidence,
                      "应判第一条（短的那个），不能取第二条")
        reason = self.skipped_reason(report, "header.hsts-short-max-age")
        self.assertIn("重复头只判第一条", reason,
                      f"skipped 必须记「重复头只判第一条」，实际：{report.skipped!r}")
        duplicates = [(rid, why) for rid, why in report.skipped if "重复头只判第一条" in why]
        self.assertEqual(len(duplicates), 1,
                         f"同一件事只该记一条 skip，实际：{duplicates!r}")
        self.assertEqual(duplicates[0][0], "header.hsts-short-max-age",
                         "裁决 #9：skip 必须挂在被跳过的判定规则名下")
        self.assertNotIn(
            "header.missing-hsts", self.skipped_ids(report),
            "裁决 #9：不得再把 HSTS 重复记到 header.missing-hsts 名下",
        )

    def test_malformed_set_cookie_is_skipped_not_guessed(self):
        """裁决 #8：畸形 Set-Cookie 只记一条 `cookie.parse-error`。"""
        document = make_document(response_headers=["Set-Cookie: novalue"])
        report = self.analyze(document, https_hint=True)
        self.assertEqual(
            self.skipped_ids(report).count("cookie.parse-error"), 1,
            f"必须恰好一条 cookie.parse-error，实际 skipped={report.skipped!r}",
        )
        self.assertEqual([f for f in report.findings if f.rule_id.startswith("cookie.")],
                         [], f"畸形 cookie 不该产生 cookie.* finding：{self.ids(report)}")

    def test_malformed_cookie_does_not_block_sibling_cookie(self):
        document = make_document(
            response_headers=["Set-Cookie: novalue", "Set-Cookie: lang=zh"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="lang=zh")
        self.assertEqual(self.skipped_ids(report).count("cookie.parse-error"), 1)


# ===========================================================================
# §3.3 请求侧四条
# ===========================================================================
class TestRequestSide(BlackboxCase):
    """request.* 四条规则的 where 必须是 request，且证据可复核。"""

    def test_sensitive_param_in_url_is_medium(self):
        document = make_document(
            request_line="GET /login?token=abc123 HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "request.sensitive-param-in-url",
                                     "medium", evidence_contains="token=abc123")
        self.assertEqual(finding.where, "request")
        self.assertEqual(finding.category, "request")

    def test_sensitive_param_key_is_case_insensitive(self):
        document = make_document(
            request_line="GET /login?TOKEN=abc123 HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "request.sensitive-param-in-url", "medium",
                           evidence_contains="TOKEN=abc123")

    def test_empty_sensitive_param_is_silent(self):
        document = make_document(
            request_line="GET /login?token= HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "request.sensitive-param-in-url")

    def test_segment_only_key_is_low(self):
        """F8：`?token_type=bearer` 只是段名命中（token+type），降为 low。"""
        document = make_document(
            request_line="GET /login?token_type=bearer HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "request.sensitive-param-in-url", "low",
                           evidence_contains="token_type=bearer")

    def test_non_sensitive_param_is_silent(self):
        document = make_document(
            request_line="GET /search?q=hello HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "request.sensitive-param-in-url")

    def test_get_with_body_is_info(self):
        document = make_document(
            request_line="GET /submit HTTP/1.1",
            request_headers=["Host: example.com", "Content-Length: 4"],
            request_body="abcd",
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "request.get-with-body", "info")
        self.assertEqual(finding.where, "request")

    def test_head_with_body_is_info(self):
        document = make_document(
            request_line="HEAD /submit HTTP/1.1",
            request_headers=["Host: example.com", "Content-Length: 4"],
            request_body="abcd",
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "request.get-with-body", "info")

    def test_post_with_body_is_silent(self):
        document = make_document(
            request_line="POST /submit HTTP/1.1",
            request_headers=["Host: example.com", "Content-Length: 4"],
            request_body="abcd",
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "request.get-with-body")

    def test_cookie_over_http_is_high(self):
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=abc"],
        )
        report = self.analyze(document, https_hint=False)
        # v1.5：severity 由 info 提为 high —— 明文链路带 Cookie 是确定的凭据暴露，
        # 与它 must-fix 的档位一致（原来 info+must-fix 自相矛盾）。
        finding = self.assert_single(report, "request.cookie-over-http", "high")
        self.assertEqual(finding.where, "request")

    def test_cookie_over_https_is_silent(self):
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=abc"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "request.cookie-over-http")

    def test_duplicate_param_with_different_values_is_info(self):
        document = make_document(
            request_line="GET /item?id=1&id=2 HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "request.duplicate-param", "info")
        self.assertEqual(finding.where, "request")

    def test_duplicate_param_with_same_value_is_silent(self):
        document = make_document(
            request_line="GET /item?id=1&id=1 HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "request.duplicate-param")

    def test_distinct_params_are_silent(self):
        document = make_document(
            request_line="GET /item?id=1&page=2 HTTP/1.1",
            request_headers=["Host: example.com"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "request.duplicate-param")


# ===========================================================================
# 请求 / 响应必须分开判（§4.8）
# ===========================================================================
class TestDirectionSeparation(BlackboxCase):
    def test_response_missing_headers_do_not_land_on_request(self):
        document = make_document(
            request_headers=["Host: example.com"],
            response_headers=["Content-Type: text/html"],
        )
        report = self.analyze(document, https_hint=True)
        for rule_id in ("header.missing-nosniff", "header.missing-frame-options",
                        "header.missing-hsts", "header.missing-referrer-policy"):
            self.assert_single(report, rule_id, where="response")

    def test_request_findings_are_direction_request(self):
        document = make_document(
            request_line="GET /login?token=abc123&id=1&id=2 HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=abc"],
        )
        report = self.analyze(document, https_hint=False)
        request_findings = [f for f in report.findings if f.rule_id.startswith("request.")]
        self.assertTrue(request_findings)
        for finding in request_findings:
            self.assertEqual(finding.where, "request",
                             f"{finding.rule_id} 的 where 必须是 request")


# ===========================================================================
# 第二轮：裁决书 §B-F1 会话名两级判据
# ===========================================================================
def cookie_document(name, attributes="; Secure; SameSite=Lax; Max-Age=60"):
    """单个 Set-Cookie 的最小文档；属性默认全合规，只留 HttpOnly 这一个变量。"""
    return make_document(response_headers=[f"Set-Cookie: {name}=1{attributes}"])


class TestF1SessionNameTwoLevels(BlackboxCase):
    """F1 + R4：会话名判据三档。

    1) 显式名单精确匹配 → medium
    2) 段名命中 ≥2 个名单词 → medium（R4 新增档）
    3) 段名命中 1 个名单词 → low；4) 未命中 → low

    正例＝该 cookie 的缺失项确实被报出来；反例＝severity 不是 medium。
    """

    # ---- 段名命中 / 其余：必须是 low，不得 medium ----
    def test_sidebar_is_low(self):
        """F1 点名：sidebar 曾稳定误报 medium。"""
        report = self.analyze(cookie_document("sidebar"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="sidebar=1")

    def test_author_is_low(self):
        report = self.analyze(cookie_document("author"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="author=1")

    def test_jwt_helper_is_low(self):
        """段名命中（jwt + helper），不是显式名单 → low。"""
        report = self.analyze(cookie_document("jwt_helper"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="jwt_helper=1")

    def test_session_preference_is_low(self):
        report = self.analyze(cookie_document("session_preference"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="session_preference=1")

    def test_machine_id_is_low(self):
        report = self.analyze(cookie_document("machine_id"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="machine_id=1")

    # ---- 显式名单精确匹配：必须 medium ----
    def test_sessionid_is_medium(self):
        report = self.analyze(cookie_document("sessionid"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="sessionid=1")

    def test_phpsessid_is_medium(self):
        report = self.analyze(cookie_document("PHPSESSID"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="PHPSESSID=1")

    def test_connect_sid_is_medium(self):
        report = self.analyze(cookie_document("connect.sid"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="connect.sid=1")

    def test_access_token_is_medium(self):
        report = self.analyze(cookie_document("access_token"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="access_token=1")

    # ---- R4 新增：显式名单补齐 + 多词命中档 ----
    def test_auth_token_is_medium(self):
        """R4 点名要修的矛盾：auth_token 与 access_token 必须同为 medium。"""
        report = self.analyze(cookie_document("auth_token"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="auth_token=1")

    def test_auth_and_access_token_are_consistent(self):
        """同一份文档里两条凭据 cookie 必须同档，不得一个 medium 一个 low。"""
        document = make_document(
            response_headers=[
                "Set-Cookie: access_token=1; Secure; SameSite=Lax; Max-Age=60",
                "Set-Cookie: auth_token=2; Secure; SameSite=Lax; Max-Age=60",
            ],
        )
        report = self.analyze(document, https_hint=True)
        matched = self.for_rule(report, "cookie.missing-httponly")
        self.assertEqual([f.severity for f in matched], ["medium", "medium"],
                         f"R4：两条凭据 cookie 必须同为 medium，实际 "
                         f"{[(f.severity, f.evidence) for f in matched]}")

    def test_newly_listed_names_are_medium(self):
        for name in ("session_token", "id_token", "bearer_token",
                     "xsrf-token", "sid_token"):
            with self.subTest(name=name):
                report = self.analyze(cookie_document(name), https_hint=True)
                self.assert_single(report, "cookie.missing-httponly", "medium",
                                   evidence_contains=f"{name}=1")

    def test_two_list_words_in_segments_is_medium(self):
        """R4 第 2 档：段名命中 ≥2 个名单词（jwt + auth）→ medium，即使不在显式名单。"""
        report = self.analyze(cookie_document("jwt_auth_helper"), https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "medium",
                           evidence_contains="jwt_auth_helper=1")

    def test_one_list_word_in_segments_is_low(self):
        """R4 第 3 档：只命中 1 个名单词 → low。"""
        for name in ("jwt_helper", "sid_pref", "login_flag"):
            with self.subTest(name=name):
                report = self.analyze(cookie_document(name), https_hint=True)
                self.assert_single(report, "cookie.missing-httponly", "low",
                                   evidence_contains=f"{name}=1")

    def test_no_list_word_is_low(self):
        for name in ("theme", "machine_id", "sidebar", "author"):
            with self.subTest(name=name):
                report = self.analyze(cookie_document(name), https_hint=True)
                self.assert_single(report, "cookie.missing-httponly", "low",
                                   evidence_contains=f"{name}=1")

    def test_two_level_rule_also_drives_missing_secure(self):
        """F1 是会话名判据本身，`cookie.missing-secure` 必须同步生效。"""
        low_doc = cookie_document("sidebar", "; HttpOnly; SameSite=Lax; Max-Age=60")
        medium_doc = cookie_document("sessionid", "; HttpOnly; SameSite=Lax; Max-Age=60")
        self.assert_single(self.analyze(low_doc, https_hint=True),
                           "cookie.missing-secure", "low", evidence_contains="sidebar=1")
        self.assert_single(self.analyze(medium_doc, https_hint=True),
                           "cookie.missing-secure", "medium", evidence_contains="sessionid=1")


# ===========================================================================
# 第二轮：裁决书 §B-F2 逐事务分析
# ===========================================================================
class TestF2PerTransactionAnalysis(BlackboxCase):
    """F2：analyze 遍历全部事务，Finding.transaction 标注来源事务。"""

    def test_finding_has_transaction_field_default_zero(self):
        fields = {field.name: field for field in dataclasses.fields(Finding)}
        self.assertIn("transaction", fields, "F2：Finding 必须新增 transaction 字段")
        self.assertEqual(fields["transaction"].default, 0,
                         "F2：transaction 默认值必须是 0（向后兼容）")

    def test_second_transaction_response_is_analyzed(self):
        document = make_multi_transaction(
            ["Content-Type: text/html"],
            ["Set-Cookie: token=xyz"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(report, "cookie.missing-httponly", "medium",
                                     evidence_contains="token=xyz")
        self.assertEqual(finding.transaction, 1,
                         f"F2：第二个事务的 finding 必须 transaction==1，实际 {finding.transaction}")

    def test_single_transaction_document_stays_zero(self):
        report = self.analyze(
            make_document(response_headers=["Set-Cookie: sessionid=abc"]),
            https_hint=True,
        )
        self.assertTrue(report.findings)
        for finding in report.findings:
            self.assertEqual(finding.transaction, 0,
                             f"单事务文档的 finding 应全为 0，{finding.rule_id} 是 {finding.transaction}")

    def test_to_dict_carries_transaction(self):
        document = make_multi_transaction(
            ["Content-Type: text/html"],
            ["Set-Cookie: token=xyz"],
        )
        payload = self.analyze(document, https_hint=True).to_dict()
        for item in payload["findings"]:
            self.assertIn("transaction", item, "F2：to_dict() 必须带 transaction 字段")
        self.assertIn(1, {item["transaction"] for item in payload["findings"]},
                      "第二个事务的 finding 在 to_dict 里必须带 transaction=1")

    def test_both_transactions_contribute_findings(self):
        document = make_multi_transaction(
            ["Set-Cookie: sessionid=aaa"],
            ["Set-Cookie: sessionid=bbb"],
        )
        report = self.analyze(document, https_hint=True)
        matched = self.for_rule(report, "cookie.missing-httponly")
        self.assertEqual(len(matched), 2,
                         f"两个事务各有一个违规 cookie，应出 2 条，实际 {len(matched)}")
        self.assertEqual(sorted(f.transaction for f in matched), [0, 1],
                         "两条 finding 必须分别标注 transaction 0 与 1")


# ===========================================================================
# 第二轮：裁决书 §B-F3 skipped 净化 + coverage
# ===========================================================================
class TestF3SkippedAndCoverage(BlackboxCase):
    """F3：skipped 只放"证据不足"，规则不适用走 coverage 的 not-applicable。"""

    def _clean_document(self):
        return make_document(
            request_line="GET / HTTP/1.1",
            request_headers=["Host: example.com"],
            response_headers=["Content-Type: text/html",
                              "X-Content-Type-Options: nosniff",
                              "X-Frame-Options: DENY",
                              "Referrer-Policy: no-referrer",
                              # 2.6 新增规则要求的"干净"要件
                              "Content-Security-Policy: default-src 'self'",
                              "X-XSS-Protection: 0",
                              "Permissions-Policy: geolocation=(), camera=()",
                              # 2.7 新增规则要求的「干净」要件
                              "Cross-Origin-Opener-Policy: same-origin",
                              "Cross-Origin-Embedder-Policy: require-corp",
                              "Cross-Origin-Resource-Policy: same-origin",
                              "X-Permitted-Cross-Domain-Policies: none"],
        )

    def test_clean_response_yields_no_findings(self):
        report = self.analyze(self._clean_document(), https_hint=None)
        self.assertEqual(self.ids(report), [],
                         f"干净响应不该有任何 finding，实际：{self.ids(report)}")

    def test_clean_response_skips_are_few_and_relevant(self):
        report = self.analyze(self._clean_document(), https_hint=None)
        self.assertLessEqual(len(report.skipped), 5,
                             f"F3：clean 响应 skipped 必须 ≤5，实际 {len(report.skipped)}："
                             f"{report.skipped!r}")
        for rule_id, reason in report.skipped:
            self.assertNotIn("没有 Set-Cookie", reason,
                             f"F3：规则不适用（{rule_id}）不得进 skipped：{reason!r}")
            self.assertNotIn("没有 Access-Control-Allow-Origin", reason,
                             f"F3：规则不适用（{rule_id}）不得进 skipped：{reason!r}")
            self.assertNotIn("没有 Content-Security-Policy", reason,
                             f"F3：规则不适用（{rule_id}）不得进 skipped：{reason!r}")

    def test_coverage_covers_all_rules_with_legal_states(self):
        report = self.analyze(self._clean_document(), https_hint=None)
        self.assertTrue(hasattr(report, "coverage"), "F3：AnalysisReport 必须新增 coverage")
        self.assertIsInstance(report.coverage, dict)
        missing = ALL_RULE_IDS - set(report.coverage)
        self.assertEqual(missing, set(),
                         f"F3：coverage 必须覆盖全部规则，缺：{sorted(missing)}")
        for rule_id, state in report.coverage.items():
            self.assertIn(state, COVERAGE_STATES,
                          f"F3：coverage[{rule_id!r}] 非法状态 {state!r}")

    def test_coverage_marks_hit_rules_as_hit(self):
        report = self.analyze(cookie_document("sessionid"), https_hint=True)
        self.assertEqual(report.coverage.get("cookie.missing-httponly"), "hit",
                         "命中的规则在 coverage 里必须是 hit")
        for finding in report.findings:
            self.assertNotEqual(report.coverage.get(finding.rule_id), "not-applicable",
                                f"{finding.rule_id} 有 finding，coverage 不能标 not-applicable")

    def test_to_dict_carries_coverage(self):
        payload = self.analyze(self._clean_document(), https_hint=None).to_dict()
        self.assertIn("coverage", payload, "F3：to_dict() 必须带 coverage（--json 要用）")
        self.assertIn("skipped", payload)


# ===========================================================================
# 第二轮：裁决书 §B-F5 missing-frame-options 按 Content-Type 分流
# ===========================================================================
class TestF5FrameOptionsByContentType(BlackboxCase):
    """F5：HTML / 无 Content-Type → medium；其他类型 → info；CSP 兜底则静默。"""

    def _report(self, headers):
        return self.analyze(make_document(response_headers=list(headers)), https_hint=True)

    def test_html_is_medium(self):
        report = self._report(["Content-Type: text/html"])
        self.assert_single(report, "header.missing-frame-options", "medium")

    def test_xhtml_is_medium(self):
        report = self._report(["Content-Type: application/xhtml+xml"])
        self.assert_single(report, "header.missing-frame-options", "medium")

    def test_missing_content_type_is_medium(self):
        report = self._report(["X-Content-Type-Options: nosniff"])
        self.assert_single(report, "header.missing-frame-options", "medium")

    def test_json_is_info(self):
        report = self._report(["Content-Type: application/json"])
        finding = self.assert_single(report, "header.missing-frame-options", "info")
        self.assertIn("HTML", finding.rationale,
                      f"F5 要求 rationale 说明非 HTML，实际：{finding.rationale!r}")

    def test_plain_text_is_info(self):
        report = self._report(["Content-Type: text/plain"])
        self.assert_single(report, "header.missing-frame-options", "info")

    def test_image_is_info(self):
        report = self._report(["Content-Type: image/png"])
        self.assert_single(report, "header.missing-frame-options", "info")

    def test_csp_frame_ancestors_silences_empty_xfo(self):
        """裁决 #17 + F5：空值 XFO 但有 CSP frame-ancestors → 不报，进 skipped 写明原因。"""
        report = self._report(["Content-Type: text/html",
                               "X-Frame-Options:",
                               "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'"])
        self.assert_absent(report, "header.missing-frame-options")
        # 2.7.9-Z2：有 enforced frame-ancestors 时 XFO 不参与判定 → clean（不是 skipped）
        self.assertEqual(report.coverage.get("header.missing-frame-options"), "clean")


# ===========================================================================
# 第二轮：裁决书 §B-F6 weak-csp 按指令分级
# ===========================================================================
class TestF6WeakCspByDirective(BlackboxCase):
    """F6：script/default/object/base-uri → medium；其他指令 → info；大写不报。"""

    def _report(self, csp):
        document = make_document(
            response_headers=["Content-Type: text/html",
                              "X-Content-Type-Options: nosniff",
                              "X-Frame-Options: DENY",
                              f"Content-Security-Policy: {csp}"],
        )
        return self.analyze(document, https_hint=True)

    def test_script_src_unsafe_inline_is_medium(self):
        report = self._report("script-src 'self' 'unsafe-inline'")
        self.assert_single(report, "header.weak-csp", "medium",
                           evidence_contains="unsafe-inline")

    def test_default_src_unsafe_eval_is_medium(self):
        report = self._report("default-src 'self' 'unsafe-eval'")
        self.assert_single(report, "header.weak-csp", "medium",
                           evidence_contains="unsafe-eval")

    def test_object_src_star_is_medium(self):
        """2.6-规格 §三：`object-src *` 归 R3（medium），weak-csp 不再报。"""
        report = self._report("default-src 'self'; object-src *")
        self.assert_absent(report, "header.weak-csp")
        self.assert_single(report, "header.csp-wildcard-allowlist", "medium")

    def test_bare_unsafe_inline_is_medium(self):
        """带引号与裸写都要认（F6 明文）。"""
        report = self._report("script-src 'self' unsafe-inline")
        self.assert_single(report, "header.weak-csp", "medium",
                           evidence_contains="unsafe-inline")

    def test_img_src_star_is_info(self):
        """2.6.1-G1：`*` 不再归 weak-csp，但**不许变静默** —— 改由 R3 以 info 档报。"""
        report = self._report("default-src 'self'; img-src *")
        self.assert_absent(report, "header.weak-csp")
        self.assert_single(report, "header.csp-wildcard-allowlist", "info",
                           evidence_contains="img-src *")

    def test_style_src_unsafe_inline_is_info(self):
        report = self._report("default-src 'self'; style-src 'self' 'unsafe-inline'")
        finding = self.assert_single(report, "header.weak-csp", "info")
        self.assertIn("style-src", finding.rationale,
                      f"F6 要求 rationale 注明指令名，实际：{finding.rationale!r}")

    def test_uppercase_keyword_is_reported(self):
        """P1-6（1.6.0）：**推翻裁决 #19** —— CSP 关键字不区分大小写。

        依据是真 Chrome 126 的实测（`file://` 本地页面）：`'UNSAFE-INLINE'` /
        `'Unsafe-Inline'` 内联脚本都 RAN，而 `'none'` 被 BLOCKED（证明机制本身有效）。
        旧断言把这个真实风险写成"不报"，属于"假干净"。
        """
        report = self._report("default-src 'self' 'UNSAFE-INLINE'")
        self.assert_single(report, "header.weak-csp", "medium")

    def test_wildcard_subdomain_source_is_not_reported(self):
        report = self._report("default-src 'self'; img-src *.example.com")
        self.assert_absent(report, "header.weak-csp")


# ===========================================================================
# 第二轮：裁决书 §B-F7 CORS 反射要求跨站
# ===========================================================================
class TestF7CorsCrossSite(BlackboxCase):
    """F7：Origin host != Host → high；同源反射 → info；缺 Origin/Host → skipped。"""

    def _report(self, *, origin="https://evil.example", host="example.com",
                acao="https://evil.example", acac="true"):
        request_headers = []
        if host:
            request_headers.append(f"Host: {host}")
        if origin:
            request_headers.append(f"Origin: {origin}")
        response_headers = []
        if acao is not None:
            response_headers.append(f"Access-Control-Allow-Origin: {acao}")
        if acac is not None:
            response_headers.append(f"Access-Control-Allow-Credentials: {acac}")
        return self.analyze(
            make_document(request_headers=request_headers,
                          response_headers=response_headers),
            https_hint=True,
        )

    def test_cross_site_reflection_is_high(self):
        report = self._report()
        self.assert_single(report, "header.cors-reflect-origin", "high",
                           evidence_contains="Access-Control-Allow-Origin: https://evil.example")

    def test_same_origin_reflection_is_info(self):
        report = self._report(origin="https://example.com",
                              acao="https://example.com")
        self.assert_single(report, "header.cors-reflect-origin", "info")

    def test_missing_host_goes_to_skipped(self):
        report = self._report(host="")
        self.assert_absent(report, "header.cors-reflect-origin")
        self.skipped_reason(report, "header.cors-reflect-origin")

    def test_missing_origin_goes_to_skipped(self):
        report = self._report(origin="", acao="https://evil.example")
        self.assert_absent(report, "header.cors-reflect-origin")
        self.skipped_reason(report, "header.cors-reflect-origin")

    def test_cross_site_without_credentials_is_low(self):
        """P1-4：跨站反射无凭据 → low（不再静默）。"""
        report = self._report(acac=None)
        self.assert_single(report, "header.cors-reflect-origin", "low")


# ===========================================================================
# 第二轮：裁决 #13 缺失类规则的 header 字段
# ===========================================================================
class TestRulingMissingHeaderField(BlackboxCase):
    """裁决 #13：缺失类规则的 `header` 必须填缺失的那个头名，不是 None。"""

    def test_missing_rules_fill_header_name(self):
        report = self.analyze(
            make_document(response_headers=["Content-Type: text/html"]),
            https_hint=True,
        )
        expected = {
            "header.missing-hsts": "Strict-Transport-Security",
            "header.missing-nosniff": "X-Content-Type-Options",
            "header.missing-referrer-policy": "Referrer-Policy",
            "header.missing-frame-options": "X-Frame-Options",
        }
        for rule_id, header_name in expected.items():
            finding = self.assert_single(report, rule_id)
            self.assertEqual(finding.header, header_name,
                             f"裁决 #13：{rule_id} 的 header 应为 {header_name!r}，"
                             f"实际 {finding.header!r}")


# ===========================================================================
# 第二轮：裁决 #6 Expires 固定基准 as_of（禁止用分析时刻）
# ===========================================================================
class TestExpiresAsOf(BlackboxCase):
    """裁决 #6：`as_of` 默认常量 2026-01-01，同一输入任何日期跑结论不变。

    边界日期按 2026-01-01 起算（2026 非闰年）：
    +400 天 = 2027-02-05（规格写"晚于 400 天"，边界不报）
    +401 天 = 2027-02-06（报）
    +405 天 = 2027-02-10（报；而按"今天"算只有 102 天——只有固定基准才会命中）
    """

    def _as_of_constant(self):
        module = sys.modules[analyze.__module__]
        self.assertTrue(hasattr(module, "DEFAULT_AS_OF"),
                        "裁决 #6：必须提供模块级常量 DEFAULT_AS_OF")
        return getattr(module, "DEFAULT_AS_OF")

    def _document(self, expires):
        return make_document(
            response_headers=[
                f"Set-Cookie: theme=dark; Expires={expires}; "
                "Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )

    def test_default_as_of_is_2026_01_01(self):
        """裁决 #6 只规定日期。datetime 实现（午夜 UTC）也算符合，不锁类型。"""
        constant = self._as_of_constant()
        as_date = constant.date() if isinstance(constant, datetime) else constant
        self.assertEqual(as_date, date(2026, 1, 1),
                         f"裁决 #6：DEFAULT_AS_OF 的日期必须是 2026-01-01，实际 {constant!r}")
        if isinstance(constant, datetime):
            self.assertEqual(constant.timetz().replace(tzinfo=None),
                             datetime(2026, 1, 1).time(),
                             f"DEFAULT_AS_OF 应指向 2026-01-01 零点，实际 {constant!r}")

    def test_far_beyond_400_days_is_low(self):
        report = self.analyze(
            self._document("Wed, 10 Feb 2027 00:00:00 GMT"), https_hint=True)
        self.assert_single(report, "cookie.expires-too-long", "low",
                           evidence_contains="10 Feb 2027")

    def test_exact_400_day_boundary_is_silent(self):
        report = self.analyze(
            self._document("Fri, 05 Feb 2027 00:00:00 GMT"), https_hint=True)
        self.assert_absent(report, "cookie.expires-too-long")

    def test_401_days_is_low(self):
        report = self.analyze(
            self._document("Sat, 06 Feb 2027 00:00:00 GMT"), https_hint=True)
        self.assert_single(report, "cookie.expires-too-long", "low",
                           evidence_contains="06 Feb 2027")

    def test_result_is_date_independent(self):
        """同一输入连续两次分析结论必须相同（不得受运行时刻影响）。"""
        document = self._document("Wed, 10 Feb 2027 00:00:00 GMT")
        first = self.analyze(document, https_hint=True).to_dict()
        second = self.analyze(document, https_hint=True).to_dict()
        self.assertEqual(first, second, "裁决 #6：同一输入两次结论必须完全相同")

    def test_as_of_parameter_shifts_the_window(self):
        """裁决 #6 的 `as_of` 参数必须真的生效：把基准推到 2028 年，2027-02 的过期时间就不再"过长"。"""
        as_of_default = self._as_of_constant()
        # 用与常量同类型的值，避免把"参数类型"这个未定项当成缺陷
        shifted = as_of_default.replace(year=2028)
        report = self.analyze(self._document("Wed, 10 Feb 2027 00:00:00 GMT"),
                              https_hint=True, as_of=shifted)
        self.assert_absent(report, "cookie.expires-too-long")


# ===========================================================================
# 第二轮：裁决书 §A 其余"改判/定案"条目
# ===========================================================================
class TestRulingAmendedItems(BlackboxCase):
    """#2 evidence 取起始行 + rationale 说明整行缺失；#10 明文下仍报 Secure；
    #11 空白名单零 finding；#12 未知 id 报错；#14 nosniff 值不对照样报；
    #15 属性名大小写不敏感；#16 `__Host-` 的 Path 必须恰为 `/`。"""

    def test_missing_rule_evidence_is_start_line(self):
        """裁决 #2：缺失类规则的 evidence = 报文起始行（永远可复核）。"""
        report = self.analyze(
            make_document(response_headers=["Content-Type: text/html"]),
            https_hint=True,
        )
        for rule_id in ("header.missing-hsts", "header.missing-nosniff",
                        "header.missing-referrer-policy", "header.missing-frame-options"):
            finding = self.assert_single(report, rule_id)
            self.assertEqual(finding.evidence, "HTTP/1.1 200 OK",
                             f"裁决 #2：{rule_id} 的 evidence 应为响应起始行")

    def test_missing_rule_rationale_says_header_absent(self):
        """裁决 #2：rationale 必须说明"该头整行不存在"。"""
        report = self.analyze(
            make_document(response_headers=["Content-Type: text/html"]),
            https_hint=True,
        )
        finding = self.assert_single(report, "header.missing-nosniff")
        self.assertIn("整行", finding.rationale,
                      f"裁决 #2：rationale 应写明该头整行不存在，实际：{finding.rationale!r}")

    def test_missing_secure_still_reported_over_plain_http(self):
        """裁决 #10：https_hint=False 时 cookie.missing-secure 照报，rationale 注明明文。"""
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=False)
        finding = self.assert_single(report, "cookie.missing-secure", "low",
                                     evidence_contains="lang=zh")
        self.assertIn("明文", finding.rationale,
                      f"裁决 #10：rationale 应注明明文传输，实际：{finding.rationale!r}")

    def test_empty_whitelist_yields_no_findings(self):
        """裁决 #11：rules=[] 是空白名单 → 零 finding（全开请传 None）。"""
        document = make_document(response_headers=["Set-Cookie: sessionid=abc"])
        report = self.analyze(document, https_hint=True, rules=[])
        self.assertEqual(report.findings, [],
                         f"裁决 #11：rules=[] 应零 finding，实际：{self.ids(report)}")
        self.assertEqual(sum(report.counters.values()), 0)
        reference = self.analyze(document, https_hint=True)
        self.assertTrue(reference.findings, "对照组：rules=None 时必须全开")

    def test_unknown_rule_id_raises_value_error(self):
        """裁决 #12：未知 rule_id 必须 ValueError，不得静默忽略。"""
        exchange = self.parse(make_document())
        with self.assertRaises(ValueError):
            analyze(exchange, https_hint=True, rules=["nope.fake"])

    def test_nosniff_with_wrong_value_still_reported(self):
        """裁决 #14：`X-Content-Type-Options: none` 不算 nosniff → low。"""
        report = self.analyze(
            make_document(response_headers=["X-Content-Type-Options: none"]),
            https_hint=True,
        )
        self.assert_single(report, "header.missing-nosniff", "low",
                           evidence_contains="X-Content-Type-Options: none")

    def test_cookie_attribute_names_are_case_insensitive(self):
        """裁决 #15：属性名大小写不敏感（RFC 6265）。"""
        document = make_document(
            response_headers=["Set-Cookie: a=1; HTTPONLY; SECURE; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.missing-httponly")
        self.assert_absent(report, "cookie.missing-secure")

    def test_host_prefix_requires_exact_path_root(self):
        """裁决 #16：`__Host-` 的 Path 必须恰为 `/`，`Path=/app` 违规。"""
        document = make_document(
            response_headers=[
                "Set-Cookie: __Host-id=1; Secure; Path=/app; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.prefix-violation", "medium",
                           evidence_contains="Path=/app")


# ===========================================================================
# 第三轮：裁决书 §E-R1 as_of 三型入口
# ===========================================================================
class TestAsOfTypes(BlackboxCase):
    """R1：`as_of` 必须同时接受 date / naive datetime / aware datetime，
    三型同值同结果；str/None/数字抛 TypeError 且消息写清接受什么。
    """

    EXPIRE = "Wed, 10 Feb 2027 00:00:00 GMT"

    def _document(self):
        return make_document(
            response_headers=[
                f"Set-Cookie: theme=dark; Expires={self.EXPIRE}; "
                "Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )

    def _report(self, **kwargs):
        return self.analyze(self._document(), https_hint=True, **kwargs)

    def test_three_types_give_identical_results(self):
        exchange = self.parse(self._document())
        reports = [
            analyze(exchange, https_hint=True, as_of=date(2031, 1, 1)),
            analyze(exchange, https_hint=True, as_of=datetime(2031, 1, 1)),
            analyze(exchange, https_hint=True,
                    as_of=datetime(2031, 1, 1, tzinfo=timezone.utc)),
        ]
        payloads = [report.to_dict() for report in reports]
        self.assertEqual(payloads[0], payloads[1],
                         "R1：date 与朴素 datetime 同值必须同结果")
        self.assertEqual(payloads[0], payloads[2],
                         "R1：date 与 aware datetime 同值必须同结果")
        self.assert_absent(reports[0], "cookie.expires-too-long")

    def test_each_type_is_accepted(self):
        for value in (date(2031, 1, 1),
                      datetime(2031, 1, 1),
                      datetime(2031, 1, 1, tzinfo=timezone.utc)):
            with self.subTest(as_of=repr(value)):
                report = self._report(as_of=value)
                self.assert_absent(report, "cookie.expires-too-long")

    def test_default_still_flags_the_same_input(self):
        """对照组：默认 as_of=2026-01-01 时同一输入必须报 low，证明 as_of 真起作用。"""
        self.assert_single(self._report(), "cookie.expires-too-long", "low")

    def test_illegal_types_raise_type_error(self):
        exchange = self.parse(self._document())
        for value in ("2031-01-01", None, 20310101):
            with self.subTest(as_of=repr(value)):
                with self.assertRaises(TypeError) as ctx:
                    analyze(exchange, https_hint=True, as_of=value)
                self.assertNotIn("unexpected keyword", str(ctx.exception).lower(),
                                 "as_of 必须是已实现的参数，而不是未知关键字")

    def test_type_error_message_lists_accepted_types(self):
        exchange = self.parse(self._document())
        with self.assertRaises(TypeError) as ctx:
            analyze(exchange, https_hint=True, as_of="2031-01-01")
        message = str(ctx.exception).lower()
        self.assertIn("date", message,
                      f"R1：TypeError 消息要写清接受哪三种类型，实际：{message!r}")


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ===========================================================================
# 2.6 规则补强 —— 按 `docs/2.6.1-裁决.md`（commit 2a5915d，**优先于规格**）重写
#
# 总原则（裁决 §总原则）：2.6 前后任何原本会报的信号不许变静默，只许换 rule_id
# 或升档。G1 的两条回归判据是这条原则的护栏，比新规则正例更重要。
#
# 每条规则仍然写足三类：正例（带前置）/ 反例 / 不适用（断言 coverage 而非"没报"）。
# ===========================================================================
try:  # 真实语料用例要读文件（公开加载器，不读实现体）
    from src.loader import load_exchange
except ImportError:  # pragma: no cover
    from loader import load_exchange

try:  # 公开接口，取 how/rationale 用（不读实现体）
    from actions import action_for as public_action_for
except ImportError:  # pragma: no cover
    from src.actions import action_for as public_action_for

HTML = "Content-Type: text/html; charset=utf-8"
JSON_TYPE = "Content-Type: application/json"


class Rule26Case(BlackboxCase):
    """2.6 公共脚手架。"""

    def report_for(self, *headers, status_line="HTTP/1.1 200 OK", https_hint=True, **kwargs):
        # https_hint 必须可覆盖：S1/S5 这类"明文 vs HTTPS"判据全靠它，
        # 写死 True 会让用例在错误的场景里跑（我第一次就把 S1 跑成了 HTTPS）。
        document = make_document(status_line=status_line, response_headers=list(headers))
        return document, self.analyze(document, https_hint=https_hint, **kwargs)

    def coverage_of(self, report, rule_id):
        self.assertIn(rule_id, report.coverage, f"{rule_id} 必须出现在 coverage 里")
        return report.coverage[rule_id]

    def assert_not_applicable(self, report, rule_id):
        self.assert_absent(report, rule_id)
        self.assertEqual(self.coverage_of(report, rule_id), "not-applicable",
                         f"{rule_id}: 不适用必须是 not-applicable（不是 clean，也不是没查到）")


# ---------------------------------------------------------------------------
# R1 `header.x-xss-protection-legacy`
# ---------------------------------------------------------------------------
class XXssCase(Rule26Case):
    RULE = "header.x-xss-protection-legacy"

    def report_with(self, *headers, **kwargs):
        return self.report_for(HTML, *headers, **kwargs)

    def action(self):
        return public_action_for(self.RULE)

    def assert_rationale_meets_spec(self, finding):
        """裁决 G4：rationale 必含三项 —— ①已移除/忽略 ②`0` 是关闭旧过滤器的写法 ③删除头不关闭它。"""
        text = finding.rationale
        self.assertTrue(any(word in text for word in ("废弃", "移除", "不再支持", "忽略")),
                        f"R1 G4①：rationale 必须说明该头已被现代浏览器移除/忽略，实际 {text!r}")
        self.assertIn("0", text, f"R1 G4②：rationale 必须说明 `0` 是正确写法，实际 {text!r}")
        self.assertTrue(any(word in text for word in ("删除", "不关闭", "仍默认启用", "不等于关闭")),
                        f"R1 G4③：rationale 必须说明删除头不关闭过滤器，实际 {text!r}")


class TestXXssProtectionLegacy(XXssCase):
    """R1：`X-XSS-Protection` 处于启用态。"""

    def test_enabled_value_one_is_info(self):
        document, report = self.report_with("X-XSS-Protection: 1")
        self.assertIn("X-XSS-Protection: 1", document, "前置：样本必须含该头")
        finding = self.assert_single(report, self.RULE, "info", where="response")
        self.assert_rationale_meets_spec(finding)

    def test_mode_block_still_reports(self):
        _, report = self.report_with("X-XSS-Protection: 1; mode=block")
        self.assert_single(report, self.RULE, "info")

    def test_evidence_is_the_whole_header_line(self):
        line = "X-XSS-Protection: 1; mode=block"
        _, report = self.report_with(line)
        self.assertEqual(self.assert_single(report, self.RULE).evidence, line,
                         "R1：evidence 必须是该头整行原文")

    def test_zero_is_correct_and_silent(self):
        document, report = self.report_with("X-XSS-Protection: 0")
        self.assertIn("X-XSS-Protection: 0", document, "前置：样本必须是 0 形态")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                         "R1：`0` 是查过且正确 -> clean（不是 hit / not-applicable）")

    def test_header_absent_is_not_triggered(self):
        document, report = self.report_with()
        self.assertNotIn("X-XSS-Protection", document, "前置：样本不得含该头")
        self.assertEqual(self.coverage_of(report, self.RULE), "not-triggered",
                         "头不存在 = 观测对象没出现 → not-triggered（边界统一）")

    def test_header_name_is_case_insensitive(self):
        _, report = self.report_with("x-xss-protection: 1")
        self.assert_single(report, self.RULE, "info")

    def test_dirty_value_does_not_claim_enabled(self):
        """裁决 G5：值无法识别时不得写"按启用态处理"，必须让人工确认。"""
        for value in ("2", "abc"):
            with self.subTest(value=value):
                _, report = self.report_with(f"X-XSS-Protection: {value}")
                finding = self.assert_single(report, self.RULE, "info")
                self.assertNotIn("按启用态", finding.rationale,
                                 f"G5：不得断言「已启用」，实际 {finding.rationale!r}")
                self.assertTrue(
                    any(word in finding.rationale for word in ("无法判断", "无法识别", "人工确认")),
                    f"G5：脏值必须要求人工确认，实际 {finding.rationale!r}")

    def test_empty_value_does_not_claim_enabled(self):
        _, report = self.report_with("X-XSS-Protection:")
        finding = self.assert_single(report, self.RULE, "info")
        self.assertNotIn("按启用态", finding.rationale,
                         f"G5：空值同样不得断言「已启用」，实际 {finding.rationale!r}")

    def test_how_recommends_setting_zero_not_deleting(self):
        """裁决 G4：`how` 第一句必须是"显式设为 0"；删除不得作为推荐动作。"""
        how = (self.action().how or "").strip()
        first = how.split("；")[0].split("。")[0]
        self.assertIn("0", first,
                      f"G4：how 第一个动作必须是「设为 0」，实际首句 {first!r}")
        self.assertIn("X-XSS-Protection", how, f"G4：how 必须点名该头，实际 {how!r}")
        if "删除" in how:
            tail = how[how.index("删除"):]
            self.assertTrue(any(word in tail for word in ("不关闭", "仍默认启用", "不等于关闭")),
                            f"G4：提到删除时必须紧跟「删除不等于关闭」的说明，实际 {how!r}")


# ---------------------------------------------------------------------------
# R2 `header.csp-missing`
# ---------------------------------------------------------------------------
class TestCspMissing(Rule26Case):
    """R2：HTML 响应没有生效的 CSP。裁决 G2 定死三种组合，G3 升 medium，G7 排除无正文状态码。"""

    RULE = "header.csp-missing"

    def test_html_without_any_csp_is_medium(self):
        """G3：severity 已从 low 升为 medium（缺失不低于配置错误）。"""
        document, report = self.report_for(HTML)
        self.assertIn("Content-Type: text/html", document, "前置：样本是 HTML")
        self.assertNotIn("Content-Security-Policy", document, "前置：样本无任何 CSP 头")
        finding = self.assert_single(report, self.RULE, "medium", where="response")
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK",
                         "R2：evidence 应是响应起始行")

    def test_report_only_alone_does_not_trigger_r2(self):
        """G2 第一种：CSP 完全不存在 + 有 Report-Only -> 只报 R4。"""
        _, report = self.report_for(HTML, "Content-Security-Policy-Report-Only: default-src 'self'")
        self.assert_absent(report, self.RULE)
        self.assert_single(report, "header.csp-report-only-only", "low")

    def test_empty_csp_reports_missing(self):
        """G2 第二种：存在但值为空 -> 报 R2，rationale 注明"头存在但值为空"。"""
        _, report = self.report_for(HTML, "Content-Security-Policy:")
        finding = self.assert_single(report, self.RULE, "medium")
        self.assertTrue(any(word in finding.rationale for word in ("为空", "空值")),
                        f"G2：空值必须在 rationale 里说明，实际 {finding.rationale!r}")

    def test_empty_csp_with_report_only_reports_both(self):
        """G2 第三种：空值 + 有 Report-Only -> R2 与 R4 同时报（不互斥）。"""
        _, report = self.report_for(
            HTML, "Content-Security-Policy:", "Content-Security-Policy-Report-Only: default-src 'self'")
        self.assert_single(report, self.RULE, "medium")
        self.assert_single(report, "header.csp-report-only-only", "low")

    def test_enforced_csp_present_is_silent(self):
        _, report = self.report_for(HTML, "Content-Security-Policy: default-src 'self'")
        self.assert_absent(report, self.RULE)

    def test_status_codes_without_body_are_not_applicable(self):
        """G7：1xx / 204 / 304 / 3xx 一律 not-applicable（断言 coverage，不是断言没报）。"""
        cases = [("HTTP/1.1 100 Continue", "100"), ("HTTP/1.1 204 No Content", "204"),
                 ("HTTP/1.1 304 Not Modified", "304"), ("HTTP/1.1 302 Found", "302")]
        for status_line, label in cases:
            with self.subTest(status=label):
                _, report = self.report_for(HTML, status_line=status_line)
                self.assert_not_applicable(report, self.RULE)

    def test_2xx_without_content_type_is_pseudo_html(self):
        """G7：2xx 无 CT 仍按 HTML，但 rationale 必须能读出"假档"提示。"""
        _, report = self.report_for("Server: nginx")
        finding = self.assert_single(report, self.RULE, "medium")
        self.assertTrue(
            any(word in finding.rationale for word in ("假档", "按 HTML", "人工确认")),
            f"G7：无 Content-Type 时必须注明按 HTML 假档处理，实际 {finding.rationale!r}")


# ---------------------------------------------------------------------------
# R3 `header.csp-wildcard-allowlist`
# ---------------------------------------------------------------------------
class TestCspWildcardAllowlist(Rule26Case):
    """R3：CSP 来源过宽。裁决 G1 分两档、G6 扩展命中形态、G9 多值并集。"""

    RULE = "header.csp-wildcard-allowlist"
    HIGH_RISK = ("script-src", "default-src", "object-src", "base-uri")

    def report_with_csp(self, *csp_lines):
        return self.report_for(HTML, *csp_lines)

    def assert_hits(self, csp_value, directive, severity):
        document, report = self.report_with_csp(f"Content-Security-Policy: {csp_value}")
        self.assertIn(f"Content-Security-Policy: {csp_value}", document, "前置：样本必须含该 CSP")
        finding = self.assert_single(report, self.RULE, severity, where="response")
        self.assertEqual(finding.evidence, f"Content-Security-Policy: {csp_value}",
                         "R3：evidence 必须是命中的那行 CSP 原文")
        self.assertIn(directive, finding.rationale,
                      f"R3：rationale 必须指出命中的指令，实际 {finding.rationale!r}")
        return report

    # ---- G1 两档 ----
    def test_high_risk_directives_are_medium(self):
        for directive in self.HIGH_RISK:
            with self.subTest(directive=directive):
                self.assert_hits(f"{directive} *", directive, "medium")

    def test_low_risk_directives_are_info(self):
        for directive in ("img-src", "connect-src", "frame-src", "form-action", "style-src"):
            with self.subTest(directive=directive):
                self.assert_hits(f"{directive} *", directive, "info")

    def test_mixed_directives_take_the_highest_severity(self):
        """同一响应多次命中只 emit 一次，严重度取最高档。"""
        _, report = self.report_with_csp("Content-Security-Policy: img-src *; script-src *")
        finding = self.assert_single(report, self.RULE, "medium")
        for directive in ("img-src", "script-src"):
            self.assertIn(directive, finding.rationale,
                          f"R3：多命中必须逐一列出，缺 {directive}：{finding.rationale!r}")

    # ---- G6 命中形态 ----
    def test_scheme_wildcard_is_hit(self):
        """`https://*` 等于放行任意 HTTPS 主机 —— 必须至少 info。"""
        for directive in ("script-src", "default-src"):
            with self.subTest(directive=directive):
                document, report = self.report_with_csp(
                    f"Content-Security-Policy: {directive} https://*")
                self.assertIn("https://*", document, "前置：样本必须含 https://*")
                finding = self.for_rule(report, self.RULE)
                self.assertTrue(finding, f"G6：{directive} https://* 必须命中")
                self.assertIn(finding[0].severity, ("info", "low", "medium"),
                              f"G6：命中严重度至少 info，实际 {finding[0].severity!r}")

    def test_scheme_source_is_hit(self):
        """`script-src https:` 同样等于放行任意 HTTPS 主机。"""
        document, report = self.report_with_csp("Content-Security-Policy: script-src https:")
        self.assertIn("script-src https:", document, "前置：样本必须含方案来源")
        self.assertTrue(self.for_rule(report, self.RULE), "G6：`script-src https:` 必须命中")

    def test_subdomain_wildcard_is_not_hit(self):
        """`*.example.com` 是明确域后缀，不算放行任意主机。"""
        _, report = self.report_with_csp("Content-Security-Policy: default-src *.example.com")
        self.assert_absent(report, self.RULE)

    def test_how_does_not_suggest_scheme_limiting(self):
        """G6：不得出现"至少限定方案（如 https:）"这种假修复建议。"""
        how = (public_action_for(self.RULE).how or "").strip()
        self.assertNotIn("至少限定方案", how,
                         f"G6：这是假修复（https: 等于放行任意 HTTPS 主机），实际 {how!r}")
        self.assertTrue(any(word in how for word in ("nonce", "hash", "具体主机")),
                        f"G6：how 必须给出真实收紧方式，实际 {how!r}")

    # ---- G9 多值并集 ----
    def test_second_csp_header_is_considered(self):
        """G9：两条 CSP 头时按并集判定，第二条里的 `script-src *` 必须命中。"""
        first = "Content-Security-Policy: default-src 'self'"
        second = "Content-Security-Policy: script-src *"
        document, report = self.report_with_csp(first, second)
        self.assertIn(second, document, "前置：样本必须含第二条 CSP")
        finding = self.assert_single(report, self.RULE, "medium")
        self.assertEqual(finding.evidence, second,
                         "G9：evidence 必须是命中的那一行（第二条），实际取错了行")
        duplicate_skips = [(rid, reason) for rid, reason in report.skipped
                           if any(token in reason for token in ("重复", "第一条", "只判"))]
        self.assertEqual(duplicate_skips, [],
                         f"G9：不得再记「重复头只判第一条」的 skipped，实际 {duplicate_skips!r}")

    def test_absent_csp_is_not_applicable(self):
        document, report = self.report_for(HTML)
        self.assertNotIn("Content-Security-Policy", document, "前置：样本无 CSP")
        self.assertEqual(self.coverage_of(report, self.RULE), "not-triggered")


# ---------------------------------------------------------------------------
# R4 `header.csp-report-only-only`
# ---------------------------------------------------------------------------
class TestCspReportOnlyOnly(Rule26Case):
    """R4：只有 Report-Only。裁决 G8 加 HTML 前提；G9 多值并集。"""

    RULE = "header.csp-report-only-only"
    RO_LINE = "Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp"

    def test_report_only_without_enforced_is_low(self):
        document, report = self.report_for(HTML, self.RO_LINE)
        self.assertIn(self.RO_LINE, document, "前置：样本必须含 Report-Only 原文")
        finding = self.assert_single(report, self.RULE, "low", where="response")
        self.assertEqual(finding.evidence, self.RO_LINE, "R4：evidence 必须是 Report-Only 整行")
        self.assertTrue(any(word in finding.rationale for word in ("不拦截", "只上报", "观察")),
                        f"R4：rationale 必须说明只上报不拦截，实际 {finding.rationale!r}")

    def test_non_html_with_only_report_only_is_not_applicable(self):
        """G8：R4 前提是 HTML —— 非 HTML 即使只有 Report-Only 也不报。"""
        document, report = self.report_for(JSON_TYPE, self.RO_LINE)
        self.assertIn("application/json", document, "前置：样本必须是非 HTML")
        self.assert_not_applicable(report, self.RULE)

    def test_enforced_and_report_only_together_is_silent(self):
        _, report = self.report_for(
            HTML, "Content-Security-Policy: default-src 'self'", self.RO_LINE)
        self.assert_absent(report, self.RULE)

    def test_no_report_only_is_not_applicable(self):
        document, report = self.report_for(HTML, "Content-Security-Policy: default-src 'self'")
        self.assertNotIn("Report-Only", document, "前置：样本不得含 Report-Only")
        self.assertEqual(self.coverage_of(report, self.RULE), "not-triggered")

    def test_how_does_not_tell_reader_to_add_report_only(self):
        """裁决 §十-1：读者已经有了 Report-Only，how 不能再让他"先加 Report-Only 观察"。"""
        how = (public_action_for(self.RULE).how or "").strip()
        self.assertNotIn("先加 Report-Only", how, f"§十-1：how 与前提矛盾，实际 {how!r}")
        self.assertTrue(any(word in how for word in ("复制", "强制", "同一", "同样")),
                        f"§十-1：how 应是「把现有策略串复制成强制版」，实际 {how!r}")


# ---------------------------------------------------------------------------
# R5 `header.missing-permissions-policy`
# ---------------------------------------------------------------------------
class TestMissingPermissionsPolicy(Rule26Case):
    """R5：HTML 响应缺该头（或值为空）。裁决 G7 排除无正文状态码。"""

    RULE = "header.missing-permissions-policy"

    def test_html_without_permissions_policy_is_info(self):
        document, report = self.report_for(HTML)
        self.assertNotIn("Permissions-Policy", document, "前置：样本不得含该头")
        finding = self.assert_single(report, self.RULE, "info", where="response")
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK", "R5：evidence 应是响应起始行")

    def test_present_but_empty_value_counts_as_missing(self):
        document, report = self.report_for(HTML, "Permissions-Policy:")
        self.assertIn("Permissions-Policy:", document, "前置：样本必须含空值形态")
        self.assert_single(report, self.RULE, "info")

    def test_present_with_value_is_silent(self):
        _, report = self.report_for(HTML, "Permissions-Policy: geolocation=(), camera=()")
        self.assert_absent(report, self.RULE)

    def test_status_codes_without_body_are_not_applicable(self):
        """G7：302 / 304 / 204 / 1xx 一律 not-applicable —— 3BOT 实测 302 上的 PP 命中是误报。"""
        cases = [("HTTP/1.1 100 Continue", "100"), ("HTTP/1.1 204 No Content", "204"),
                 ("HTTP/1.1 304 Not Modified", "304"), ("HTTP/1.1 302 Found", "302")]
        for status_line, label in cases:
            with self.subTest(status=label):
                _, report = self.report_for(HTML, status_line=status_line)
                self.assert_not_applicable(report, self.RULE)

    def test_non_html_is_not_applicable(self):
        _, report = self.report_for(JSON_TYPE)
        self.assert_not_applicable(report, self.RULE)


# ---------------------------------------------------------------------------
# G1 回归判据 + 规格 §三 去重
# ---------------------------------------------------------------------------
class TestCspRuleBoundary(Rule26Case):
    """裁决 G1 的护栏：2.6 前后原本会报的信号不许变静默，只许换 rule_id 或升档。"""

    WILDCARD = "header.csp-wildcard-allowlist"
    WEAK = "header.weak-csp"

    def report_with_csp(self, csp_value):
        return self.report_for(HTML, f"Content-Security-Policy: {csp_value}")

    def test_base_uri_star_still_has_a_signal(self):
        """回归判据：`base-uri *` 在 2.6 之前是 weak-csp/medium，之后必须仍有 medium 信号。"""
        document, report = self.report_with_csp("base-uri *")
        self.assertIn("base-uri *", document, "前置：样本必须含 base-uri *")
        finding = self.assert_single(report, self.WILDCARD, "medium")
        self.assertIn("base-uri", finding.rationale,
                      f"G1：rationale 必须指出 base-uri，实际 {finding.rationale!r}")

    def test_img_src_star_still_has_a_signal(self):
        """回归判据：`img-src *` 在 2.6 之前是 weak-csp/info，之后必须是 R3/info。"""
        document, report = self.report_with_csp("img-src *")
        self.assertIn("img-src *", document, "前置：样本必须含 img-src *")
        finding = self.assert_single(report, self.WILDCARD, "info")
        self.assertIn("img-src", finding.rationale,
                      f"G1：rationale 必须指出 img-src，实际 {finding.rationale!r}")

    def test_weak_csp_no_longer_owns_star(self):
        """规格 §三：`*` 归 R3，weak-csp 不再把它计入弱来源。"""
        value = "default-src *"
        document, report = self.report_with_csp(value)
        self.assertIn(value, document, "前置：样本必须含该 CSP")
        self.assertNotIn("unsafe-inline", value, "前置：样本不含 unsafe-*，不得走 weak-csp")
        self.assert_single(report, self.WILDCARD, "medium")
        self.assert_absent(report, self.WEAK)

    def test_unsafe_inline_still_belongs_to_weak_csp(self):
        _, report = self.report_with_csp("default-src 'unsafe-inline'")
        self.assert_single(report, self.WEAK)
        self.assert_absent(report, self.WILDCARD)

    def test_star_plus_unsafe_eval_triggers_both(self):
        _, report = self.report_with_csp("default-src *; script-src 'unsafe-eval'")
        self.assert_single(report, self.WILDCARD, "medium")
        self.assert_single(report, self.WEAK)

    def test_three_empty_html_reports_exactly_two_rules(self):
        """2xx 且无 CSP / 无 X-XSS-Protection / 无 Permissions-Policy -> 恰好 R2 + R5。"""
        document, report = self.report_for(HTML)
        reported = {rule for rule in self.ids(report)
                    if rule.startswith("header.csp") or rule.startswith("header.x-xss")
                    or rule == "header.missing-permissions-policy"}
        self.assertEqual(reported,
                         {"header.csp-missing", "header.missing-permissions-policy"},
                         f"2.6 规则集合不符预期，实际 {sorted(reported)}")


# ===========================================================================
# 2.6.2 裁决（`a1dc2b9`，优先于规格与 2.6.1）
#
# H1：`csp-missing` 的 how 必须是两步迁移（先 Report-Only 观察 → 再切强制），
#     且不得把"直接上最严模板"当成一步到位做法（存量站会白屏）。
# H4：`weak-csp` 也要遍历全部 CSP 头（G9 只并集了三条 CSP 规则，把它漏了）。
# H5：合成电池逐一断言 `meta.failed == 0` —— 红队实测过一个 NameError 让整份
#     报文作废、0 信号、rc=2，比漏一条规则严重得多。
# ===========================================================================
MIGRATION_TOKENS = ("Report-Only", "第一步", "先", "观察", "迁移")
CAUTION_TOKENS = ("白屏", "内联", "存量", "逐项放开", "按实际来源")


class TestCspMissingHowMigrates(Rule26Case):
    """H1：R2 的动作必须是两步迁移，与 R4 同构。"""

    RULE = "header.csp-missing"

    def how(self):
        return (public_action_for(self.RULE).how or "").strip()

    def test_how_mentions_report_only_migration(self):
        how = self.how()
        self.assertIn("Report-Only", how,
                      f"H1：how 必须提到先用 Report-Only 上线，实际 {how!r}")
        self.assertTrue(any(token in how for token in ("观察", "迁移", "第一步", "先")),
                        f"H1：how 必须含迁移语义（观察/先…再…），实际 {how!r}")

    def test_how_warns_against_one_step_template(self):
        """允许提模板，但必须带存量站警告 —— 单给模板就是"照做白屏"。"""
        how = self.how()
        if "default-src 'self'" in how:
            self.assertTrue(any(token in how for token in CAUTION_TOKENS),
                            f"H1：提到模板时必须同时给存量站警告（白屏/内联/逐项放开），实际 {how!r}")
        else:
            self.assertTrue(any(token in how for token in CAUTION_TOKENS),
                            f"H1：不给模板也要说明为何不能照抄，实际 {how!r}")

    def test_r2_and_r4_actions_are_isomorphic(self):
        """H1 末句：同一攻击面的两条建议必须同构（都走 Report-Only 迁移）。"""
        r2 = self.how()
        r4 = (public_action_for("header.csp-report-only-only").how or "")
        self.assertIn("Report-Only", r2, f"H1：R2 的 how 必须与 R4 同构，实际 {r2!r}")
        self.assertIn("强制", r4, f"H1：R4 的 how 必须指向切换成强制版，实际 {r4!r}")


class TestWildcardSeverityByDirective(Rule26Case):
    """A6 裁定：档位由**指令**决定，不由命中形态决定。

    高风险四条（script-src / default-src / object-src / base-uri）：
        `*` / `https://*` / `https:` → 一律 **medium**
    其余指令（img-src / connect-src / frame-src …）：
        以上三种形态 → 一律 **info**
    这样以后有人把 `script-src https:` 降成 info 也会被抓到（不是"至少 info"那种松判据）。
    """

    RULE = "header.csp-wildcard-allowlist"
    HIGH_RISK = ("script-src", "default-src", "object-src", "base-uri")
    LOW_RISK = ("img-src", "connect-src", "frame-src")
    FORMS = ("*", "https://*", "https:")

    def severity_for(self, directive, form):
        value = f"{directive} {form}"
        document, report = self.report_for(HTML, f"Content-Security-Policy: {value}")
        self.assertIn("Content-Security-Policy: " + value, document,
                      "前置：样本必须含该 CSP 原文")
        findings = self.for_rule(report, self.RULE)
        self.assertEqual(len(findings), 1,
                         f"前置：{value} 应恰好命中 1 条，实际 {len(findings)}")
        return findings[0].severity

    def test_high_risk_directives_are_medium_for_every_form(self):
        for directive in self.HIGH_RISK:
            for form in self.FORMS:
                with self.subTest(directive=directive, form=form):
                    self.assertEqual(self.severity_for(directive, form), "medium",
                                     f"A6：{directive} 的 `{form}` 必须是 medium")

    def test_other_directives_are_info_for_every_form(self):
        for directive in self.LOW_RISK:
            for form in self.FORMS:
                with self.subTest(directive=directive, form=form):
                    self.assertEqual(self.severity_for(directive, form), "info",
                                     f"A6：{directive} 的 `{form}` 必须是 info")


class TestFailedCountHasOneSourceOfTruth(Rule26Case):
    """H6 / B3：`failed` 只能有**一个**来源（`summary.failed`）。

    原先是 `meta.failed` 与 `summary.failed` 双写 —— **同一事实两个来源必然漂移**
    （今晚已经用"以为 CLI JSON 里有 coverage 键"栽过一次）。B3 直接把 `meta.failed`
    删掉了，所以断言从"两者相等"升级成两条更强的不变量：

    1. **`meta` 里不许再有 `failed`** —— 删字段容易，但没人拦得住下一个人
       "为了兼容"把它加回来；断言"字段不存在"通常比"字段等于某值"更重要。
    2. `summary.failed` 的三档计数（0 / 2 / 1）与退出码（0 / 2 / 1）仍要对。

    三种输入各验一次：全好 / 全坏 / 混合。
    """

    GOOD = ("HTTP/1.1 200 OK", ["Content-Type: text/html"])
    BAD = (chr(116) + "his is not a parseable capture at all" + chr(10)).encode("latin-1")

    def run_dir(self, samples):
        import json
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            for name, payload in samples.items():
                target = Path(folder) / name
                if isinstance(payload, bytes):
                    target.write_bytes(payload)
                else:
                    status_line, headers = payload
                    document = make_document(status_line=status_line, response_headers=headers)
                    target.write_bytes(document.encode("latin-1"))
            proc = subprocess.run(
                [sys.executable, "-m", "src.report", folder,
                 "--format", "json", "--no-timestamp"],
                cwd=str(root), capture_output=True, text=True, timeout=120)
        return proc

    def assert_one_source_of_truth(self, proc, expected_failed, expected_rc):
        import json
        payload = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, expected_rc,
                         f"H6：退出码应为 {expected_rc}，实际 {proc.returncode}")
        # B3 之后 `meta.failed` 已删除，唯一来源是 `summary.failed`。
        # 这条"字段不得存在"是删除留下的**唯一守卫**：删字段容易，
        # 但没人拦得住下一个人"为了兼容"把它加回来 —— 加回来就又变成两套口径。
        self.assertNotIn("failed", payload["meta"],
                         "B3：failed 只能有一个来源（summary.failed），meta 里不许再有")
        self.assertIn("failed", payload["summary"], "H6：summary 必须带 failed")
        self.assertEqual(payload["summary"]["failed"], expected_failed,
                         f"H6：失败计数应为 {expected_failed}，实际 {payload['summary']['failed']}")

    def test_all_good_inputs_agree(self):
        proc = self.run_dir({"a.raw": self.GOOD, "b.raw": self.GOOD})
        self.assert_one_source_of_truth(proc, 0, 0)

    def test_all_bad_inputs_agree(self):
        proc = self.run_dir({"a.raw": self.BAD, "b.raw": self.BAD})
        self.assert_one_source_of_truth(proc, 2, 2)

    def test_mixed_inputs_agree(self):
        proc = self.run_dir({"good.raw": self.GOOD, "bad.raw": self.BAD})
        self.assert_one_source_of_truth(proc, 1, 1)


class TestWeakCspUnion(TestCspWildcardAllowlist):
    """H4：`weak-csp` 也要遍历全部 CSP 头（G9 只做了三条 CSP 规则）。"""

    def test_second_csp_header_triggers_weak_csp(self):
        first = "Content-Security-Policy: default-src 'self'"
        second = "Content-Security-Policy: script-src 'unsafe-inline'"
        document, report = self.report_for(HTML, first, second)
        self.assertIn(second, document, "前置：样本必须含第二条 CSP 原文")
        finding = self.assert_single(report, "header.weak-csp", where="response")
        self.assertEqual(finding.evidence, second,
                         "H4：evidence 必须取命中的那一行（第二条），"
                         f"实际 {finding.evidence!r}")

    def test_single_header_unsafe_inline_still_works(self):
        """反向：单条头的既有行为不能被并集改坏。"""
        _, report = self.report_for(HTML, "Content-Security-Policy: script-src 'unsafe-inline'")
        self.assert_single(report, "header.weak-csp")


class TestCompositeBatteryNoCrash(Rule26Case):
    """H5：合成电池逐一断言 `meta.failed == 0`。

    走真实 CLI（`python -m src.report ... --format json`），因为 `meta` 是报告层的字段；
    断言口径是"整份报文没有被判为解析失败"，不是"有没有 finding"。
    """

    SAMPLES = {
        "304 无 CT": ("HTTP/1.1 304 Not Modified", []),
        "204 无 CT": ("HTTP/1.1 204 No Content", []),
        "302 无正文": ("HTTP/1.1 302 Found", ["Location: /login"]),
        "JSON 无 CT": ("HTTP/1.1 200 OK", ["Content-Type: application/json"]),
        "空 CSP + RO": ("HTTP/1.1 200 OK", [
            "Content-Type: text/html", "Content-Security-Policy:",
            "Content-Security-Policy-Report-Only: default-src 'self'"]),
        "两条 CSP": ("HTTP/1.1 200 OK", [
            "Content-Type: text/html",
            "Content-Security-Policy: default-src 'self'",
            "Content-Security-Policy: script-src 'unsafe-inline'"]),
    }

    def run_report(self, document):
        import json
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            sample = Path(folder) / "sample.raw"
            sample.write_bytes(document.encode("latin-1"))
            proc = subprocess.run(
                [sys.executable, "-m", "src.report", str(sample),
                 "--format", "json", "--no-timestamp"],
                cwd=str(root), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0,
                         f"H5：CLI 必须正常退出（rc=0），实际 rc={proc.returncode}；"
                         f"stderr={proc.stderr[-400:]!r}")
        payload = json.loads(proc.stdout)
        self.assertIn("meta", payload, "H5：JSON 必须带 meta 节")
        return payload

    def test_composite_battery_never_marks_inputs_failed(self):
        for label, (status_line, headers) in self.SAMPLES.items():
            with self.subTest(sample=label):
                document = make_document(status_line=status_line, response_headers=headers)
                payload = self.run_report(document)
                # 先确认字段存在，再看值 —— 否则字段缺失会报成"被判失败"，误导排查方向。
                # 正确路径是 summary.failed（裁决 2.6.2 原文写 meta 是笔误，已在 f845bdd 更正）
                self.assertIn("summary", payload, "H5：JSON 必须带 summary 节")
                self.assertIn("failed", payload["summary"],
                              f"H5：summary 必须显式给出 failed 计数，"
                              f"实际键 {sorted(payload['summary'])}")
                self.assertEqual(payload["summary"]["failed"], 0,
                                 f"H5：{label} 的报文被判为解析失败"
                                 f"（failed={payload['summary']['failed']}），整份信号会丢失")

    def test_empty_csp_with_report_only_still_yields_two_signals(self):
        """H5 的正面意义：不能"没崩但 0 信号"。"""
        status_line, headers = self.SAMPLES["空 CSP + RO"]
        payload = self.run_report(make_document(status_line=status_line, response_headers=headers))
        rule_ids = {f["rule_id"] for f in payload["findings"]}
        self.assertEqual(payload["summary"].get("failed"), 0, "H5：这份报文不能判失败")
        self.assertIn("header.csp-missing", rule_ids,
                      f"H5：空值必须报 csp-missing，实际 {sorted(rule_ids)}")
        self.assertIn("header.csp-report-only-only", rule_ids,
                      f"H5：同时必须报 csp-report-only-only，实际 {sorted(rule_ids)}")


# ===========================================================================
# 2.7 规格（`docs/2.7-规格.md`，commit 98d3373）：28 → 32 条
# **已按 2.7.2 裁决（`f126794`，优先于规格与 2.7.1）改写**：
#   D1  missing-corp 适用面反转：只对 **2xx 且非 HTML**（资源类响应）判，HTML 不报
#   D2  cross-domain-policies-not-none：前提不限内容类型；判据收紧为黑名单三值
#   D3  missing-coep 的 how 必须含"与 COOP 成对 / Safari 不支持 credentialless / iframe 仍需 CORP / 盘点"
#   D4  missing-coop 的 how 允许"被第三方开窗且依赖 opener"这类带条件的例外说明
#   D6  missing-coep low → info；COEP 存在且 COOP 缺失 → missing-coop 升 medium（跨源隔离白配）
# ===========================================================================
COOP_RULE = "header.missing-coop"
COEP_RULE = "header.missing-coep"
CORP_RULE = "header.missing-corp"
XCDP_RULE = "header.cross-domain-policies-not-none"

# 资源类响应（D1 的 CORP 适用面）
RESOURCE_TYPE = "Content-Type: image/png"
XCDP_HEADER = "X-Permitted-Cross-Domain-Policies"


class CrossOriginCase(Rule26Case):
    """R1–R3 的公共脚手架。

    **注意 D1 之后前提不同**：
    - COOP / COEP：HTML 且 2xx
    - CORP：**2xx 且非 HTML**（资源类），HTML 交给 missing-frame-options
    """

    def report_html(self, *headers, status_line="HTTP/1.1 200 OK"):
        return self.report_for(HTML, *headers, status_line=status_line)

    def report_resource(self, *headers, status_line="HTTP/1.1 200 OK"):
        return self.report_for(RESOURCE_TYPE, *headers, status_line=status_line)

    def assert_not_applicable_for(self, rule_id, *headers, status_line="HTTP/1.1 200 OK"):
        _, report = self.report_for(*headers, status_line=status_line)
        self.assert_not_applicable(report, rule_id)


class TestMissingCoop(CrossOriginCase):
    """R1 `header.missing-coop`：HTML 2xx 缺 COOP。

    D6 起 severity 是**动态**的：COEP 存在时 medium（跨源隔离白配），否则 low。
    """

    def test_html_without_coop_is_low(self):
        document, report = self.report_html()
        self.assertNotIn("Cross-Origin-Opener-Policy", document, "前置：样本不得含 COOP")
        self.assertNotIn("Cross-Origin-Embedder-Policy", document, "前置：样本不含 COEP（否则该升 medium）")
        finding = self.assert_single(report, COOP_RULE, "low", where="response")
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK", "R1：evidence 应是响应起始行")

    def test_empty_coop_counts_as_missing(self):
        document, report = self.report_html("Cross-Origin-Opener-Policy:")
        self.assertIn("Cross-Origin-Opener-Policy:", document, "前置：样本必须含空值形态")
        self.assert_single(report, COOP_RULE)

    def test_coep_present_without_coop_is_medium(self):
        """D6：已有 COEP 但缺 COOP —— 跨源隔离不成立，前面的配置白做，升 medium。"""
        document, report = self.report_html(
            "Cross-Origin-Embedder-Policy: require-corp")
        self.assertIn("Cross-Origin-Embedder-Policy: require-corp", document,
                      "前置：样本必须含 COEP（这是升档的触发条件）")
        self.assertNotIn("Cross-Origin-Opener-Policy", document, "前置：样本不得含 COOP")
        finding = self.assert_single(report, COOP_RULE, "medium")
        self.assertTrue(
            any(word in finding.rationale for word in ("COEP", "跨源隔离", "成对", "白做", "白配")),
            f"D6：升档必须说明理由，实际 {finding.rationale!r}")

    def test_same_origin_is_silent(self):
        _, report = self.report_html("Cross-Origin-Opener-Policy: same-origin")
        self.assert_absent(report, COOP_RULE)

    def test_same_origin_allow_popups_is_silent(self):
        _, report = self.report_html("Cross-Origin-Opener-Policy: same-origin-allow-popups")
        self.assert_absent(report, COOP_RULE)

    def test_non_html_is_not_applicable(self):
        self.assert_not_applicable_for(COOP_RULE, JSON_TYPE)

    def test_status_codes_without_body_are_not_applicable(self):
        for status_line in ("HTTP/1.1 302 Found", "HTTP/1.1 304 Not Modified",
                            "HTTP/1.1 204 No Content"):
            with self.subTest(status=status_line):
                self.assert_not_applicable_for(COOP_RULE, HTML, status_line=status_line)

    def test_how_never_suggests_unsafe_none(self):
        """R1 红线：`unsafe-none` 是关闭 COOP，等于没修。

        判据是"不能作为**推荐值**出现"，不是"文本里不出现"——否定式提醒是正确写法。
        """
        how = (public_action_for(COOP_RULE).how or "")
        if "unsafe-none" in how:
            index = how.index("unsafe-none")
            prefix = how[max(0, index - 12):index]
            self.assertTrue(
                any(neg in prefix for neg in ("不要", "禁止", "别用", "不得", "而不是", "而非", "退回")),
                f"R1：unsafe-none 只能以否定/条件形式出现，实际上下文 {prefix + 'unsafe-none'!r}")
        else:
            self.assertIn("same-origin", how, f"R1：how 必须给出正确取值，实际 {how!r}")

    def test_how_distinguishes_popup_pages(self):
        how = (public_action_for(COOP_RULE).how or "")
        self.assertIn("same-origin", how, f"R1：how 必须给出正确取值，实际 {how!r}")
        self.assertIn("same-origin-allow-popups", how,
                      f"R1：how 必须给出 OAuth/弹窗场景的取值，实际 {how!r}")
        self.assertTrue(any(word in how for word in ("OAuth", "弹窗", "开窗", "回调")),
                        f"R1：how 必须说明哪种页面用 allow-popups，实际 {how!r}")

    def test_how_mentions_the_opener_edge_case(self):
        """D4：有一类页面（被第三方开窗且依赖 window.opener 回传）无解。

        how 必须**承认这个边界**并指出替代做法，而不是让读者自己退回 `unsafe-none`。
        """
        how = (public_action_for(COOP_RULE).how or "")
        self.assertTrue(any(word in how for word in ("opener", "被第三方开窗", "弹窗被", "被嵌入打开")),
                        f"D4：how 必须承认 opener 场景的存在，实际 {how!r}")
        self.assertTrue(any(word in how for word in ("postMessage", "子域", "单独评估", "拆")),
                        f"D4：必须给出替代做法（postMessage / 拆子域 / 单独评估），实际 {how!r}")


class TestMissingCoep(CrossOriginCase):
    """R2 `header.missing-coep`：HTML 2xx 缺 COEP。D6 起 severity 降为 **info**。"""

    def test_html_without_coep_is_info(self):
        document, report = self.report_html()
        self.assertNotIn("Cross-Origin-Embedder-Policy", document, "前置：样本不得含 COEP")
        finding = self.assert_single(report, COEP_RULE, "info", where="response")
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK", "R2：evidence 应是响应起始行")

    def test_empty_coep_counts_as_missing(self):
        _, report = self.report_html("Cross-Origin-Embedder-Policy:")
        self.assert_single(report, COEP_RULE, "info")

    def test_require_corp_is_silent(self):
        _, report = self.report_html("Cross-Origin-Embedder-Policy: require-corp")
        self.assert_absent(report, COEP_RULE)

    def test_credentialless_is_silent(self):
        _, report = self.report_html("Cross-Origin-Embedder-Policy: credentialless")
        self.assert_absent(report, COEP_RULE)

    def test_non_html_is_not_applicable(self):
        self.assert_not_applicable_for(COEP_RULE, RESOURCE_TYPE)

    def test_status_codes_without_body_are_not_applicable(self):
        for status_line in ("HTTP/1.1 302 Found", "HTTP/1.1 304 Not Modified"):
            with self.subTest(status=status_line):
                self.assert_not_applicable_for(COEP_RULE, HTML, status_line=status_line)

    def test_how_warns_about_breaking_third_party_embeds(self):
        how = (public_action_for(COEP_RULE).how or "")
        self.assertIn("require-corp", how, f"R2：how 必须给出取值，实际 {how!r}")
        self.assertTrue(
            any(word in how for word in ("第三方", "嵌入", "加载失败", "残缺", "盘点")),
            f"R2：how 必须警告会打断第三方资源/嵌入，实际 {how!r}")

    def test_how_says_pair_with_coop(self):
        """D3①：只配 COEP 拿不到跨源隔离，必须写明与 COOP 成对。"""
        how = (public_action_for(COEP_RULE).how or "")
        self.assertTrue(any(word in how for word in ("成对", "COOP", "Cross-Origin-Opener-Policy")),
                        f"D3：how 必须说明要与 COOP 成对配置，实际 {how!r}")

    def test_how_mentions_safari_credentialless_gap(self):
        """D3②：`credentialless` 在 Safari 不生效，只能作过渡。"""
        how = (public_action_for(COEP_RULE).how or "")
        self.assertIn("credentialless", how, f"D3：how 必须提到 credentialless，实际 {how!r}")
        self.assertIn("Safari", how,
                      f"D3：how 必须点明 Safari 不支持 credentialless（否则读者以为已经隔离了），实际 {how!r}")

    def test_how_mentions_iframe_still_needs_corp(self):
        """D3③：即便用 credentialless，iframe 目标仍需带 CORP。"""
        how = (public_action_for(COEP_RULE).how or "")
        self.assertTrue(any(word in how for word in ("iframe", "嵌入框")),
                        f"D3：how 必须提到 iframe，实际 {how!r}")
        self.assertIn("CORP", how, f"D3：how 必须说明 iframe 目标仍需 CORP，实际 {how!r}")


class TestMissingCorp(CrossOriginCase):
    """R3 `header.missing-corp`：**D1 起只对 2xx 且非 HTML 的响应判**。

    CORP 只在 `no-cors` 子资源加载与被嵌套导航上生效，**顶层导航不检查**。
    所以"HTML 缺 CORP"落在唯一不起作用的场景——HTML 的嵌入问题交给
    `missing-frame-options`，不再由本规则承担。
    """

    def test_resource_without_corp_is_info(self):
        document, report = self.report_resource()
        self.assertIn("image/png", document, "前置：样本必须是资源类响应（非 HTML）")
        self.assertNotIn("Cross-Origin-Resource-Policy", document, "前置：样本不得含 CORP")
        finding = self.assert_single(report, CORP_RULE, "info", where="response")
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK", "R3：evidence 应是响应起始行")

    def test_html_without_corp_is_not_applicable(self):
        """D1 的核心：HTML 响应不再报 CORP 缺失。"""
        document, report = self.report_html()
        self.assertIn("text/html", document, "前置：样本必须是 HTML")
        self.assert_absent(report, CORP_RULE)
        self.assertEqual(self.coverage_of(report, CORP_RULE), "not-applicable",
                         "D1：HTML 响应的 CORP 必须记 not-applicable（不是 clean、更不是报）")

    def test_json_response_without_corp_is_reported(self):
        """D1 反向锚：`application/json` 2xx 无 CORP **必须报**。

        JSON 是最典型的 `no-cors` 子资源（fetch/字体/数据接口），
        正是 CORP 生效的场景 —— 不能因为"非 HTML 一律放过"而漏掉它。
        """
        document, report = self.report_for("Content-Type: application/json")
        self.assertIn("application/json", document, "前置：样本必须是 JSON（非 HTML）")
        self.assertNotIn("Cross-Origin-Resource-Policy", document, "前置：样本不得含 CORP")
        self.assert_single(report, CORP_RULE, "info")

    def test_empty_corp_on_resource_counts_as_missing(self):
        _, report = self.report_resource("Cross-Origin-Resource-Policy:")
        self.assert_single(report, CORP_RULE, "info")

    def test_same_origin_is_silent(self):
        _, report = self.report_resource("Cross-Origin-Resource-Policy: same-origin")
        self.assert_absent(report, CORP_RULE)

    def test_same_site_is_silent(self):
        _, report = self.report_resource("Cross-Origin-Resource-Policy: same-site")
        self.assert_absent(report, CORP_RULE)

    def test_how_gives_three_tiers_with_scenarios(self):
        """D1：三档必须分别说清适用场景（CDN/SSO 兄弟子域用 same-site）。"""
        how = (public_action_for(CORP_RULE).how or "")
        for token in ("same-origin", "same-site", "cross-origin"):
            self.assertIn(token, how, f"D1：how 必须列出 {token} 这一档，实际 {how!r}")
        for token in ("子域", "CDN", "兄弟", "SSO"):
            if token in how:
                break
        else:
            self.fail(f"D1：how 必须说明 same-site 的适用场景（兄弟子域/CDN），实际 {how!r}")


class TestCrossDomainPoliciesNotNone(Rule26Case):
    """R4 `header.cross-domain-policies-not-none`（info）。

    **D2 起**：前提只看"该头存在"（**不限内容类型**）；判据是黑名单三值：
    `all` / `by-content-type` / `by-ftp-filename` → 报；
    `none` / `master-only` → `clean`；未知值 → 不报并注明"值无法识别"。
    """

    RULE = XCDP_RULE
    BLACKLIST = ("all", "by-content-type", "by-ftp-filename")

    def test_blacklist_values_are_info(self):
        for value in self.BLACKLIST:
            with self.subTest(value=value):
                line = f"{XCDP_HEADER}: {value}"
                document, report = self.report_for(HTML, line)
                self.assertIn(line, document, "前置：样本必须含该头")
                finding = self.assert_single(report, self.RULE, "info", where="response")
                self.assertEqual(finding.evidence, line,
                                 f"R4：evidence 必须是该头整行原文，实际 {finding.evidence!r}")
                self.assertEqual(self.coverage_of(report, self.RULE), "hit",
                                 "R4：命中时 coverage 必须是 hit")

    def test_none_and_master_only_are_clean(self):
        """D2：`master-only` 与"缺失"同影响，两者都不报（否则缺失不报、显式写反报）。"""
        for value in ("none", "master-only", "NONE", " Master-Only "):
            with self.subTest(value=value):
                _, report = self.report_for(HTML, f"{XCDP_HEADER}: {value}")
                self.assert_absent(report, self.RULE)
                self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                                 f"D2：`{value}` 应记 clean（检查过、没问题）")

    def test_unknown_value_is_not_reported_but_explained(self):
        """D2：未知值不报，但 rationale 要注明"值无法识别"。"""
        _, report = self.report_for(HTML, f"{XCDP_HEADER}: by-filename")
        self.assert_absent(report, self.RULE)
        # 覆盖态只要不是 hit 即可（clean / not-applicable 两读法都不影响"不报"这条结论）
        self.assertNotEqual(self.coverage_of(report, self.RULE), "hit",
                            "D2：未知值不是命中，coverage 不得为 hit")

    def test_header_absent_is_not_reported(self):
        document, report = self.report_for(HTML)
        self.assertNotIn(XCDP_HEADER, document, "前置：样本不得含该头")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "not-triggered",
                         "R4：头不存在 = 观测对象没出现 → not-triggered（边界统一）")

    def test_non_html_document_is_still_judged(self):
        """D2：前提不限内容类型 —— PDF 上的 `all` 必须报（这正是该头的主场）。"""
        pdf = "Content-Type: application/pdf"
        line = f"{XCDP_HEADER}: all"
        document, report = self.report_for(pdf, line)
        self.assertIn("application/pdf", document, "前置：样本必须是 PDF（非 HTML）")
        self.assert_single(report, self.RULE, "info")

    def test_how_says_set_to_none(self):
        how = (public_action_for(self.RULE).how or "")
        self.assertIn("none", how, f"R4：how 必须给出 none，实际 {how!r}")

    def test_evidence_is_the_header_line_not_status_line(self):
        line = f"{XCDP_HEADER}: all"
        _, report = self.report_for(HTML, line)
        finding = self.assert_single(report, self.RULE)
        self.assertNotEqual(finding.evidence, "HTTP/1.1 200 OK",
                            "R4：evidence 不能是响应起始行，必须是该头整行")


class TestCrossOriginBatch(Rule26Case):
    """四条规则的横向组合（按 2.7.2 的适用面）。"""

    def test_bare_html_triggers_coop_and_coep_only(self):
        """HTML 三无：只报 COOP + COEP；CORP 不适用（D1）；X-Permitted 缺失不报（§二 R4）。"""
        document, report = self.report_for(HTML)
        for header in ("Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
                       "Cross-Origin-Resource-Policy", XCDP_HEADER):
            self.assertNotIn(header, document, f"前置：样本不得含 {header}")
        reported = {rid for rid in self.ids(report)
                    if rid in (COOP_RULE, COEP_RULE, CORP_RULE, XCDP_RULE)}
        self.assertEqual(reported, {COOP_RULE, COEP_RULE},
                         f"2.7.2 之后的规则集合不符预期，实际 {sorted(reported)}")

    def test_resource_response_reports_corp_only(self):
        """资源类响应（非 HTML）：CORP 该报，COOP/COEP 不适用。"""
        _, report = self.report_for(RESOURCE_TYPE)
        reported = {rid for rid in self.ids(report)
                    if rid in (COOP_RULE, COEP_RULE, CORP_RULE, XCDP_RULE)}
        self.assertEqual(reported, {CORP_RULE},
                         f"资源类响应应只报 CORP，实际 {sorted(reported)}")

    def test_fully_configured_response_is_silent(self):
        _, report = self.report_for(
            HTML,
            "Cross-Origin-Opener-Policy: same-origin",
            "Cross-Origin-Embedder-Policy: require-corp",
            "Cross-Origin-Resource-Policy: same-origin",
            f"{XCDP_HEADER}: none")
        reported = {rid for rid in self.ids(report)
                    if rid in (COOP_RULE, COEP_RULE, CORP_RULE, XCDP_RULE)}
        self.assertEqual(reported, set(), f"配齐后不该有 2.7 信号，实际 {sorted(reported)}")

# ===========================================================================
# 2.6.3 裁决（`ba71397`，优先于 2.6 系列，与 2.7 同批实施）
#
# N1：Report-Only 里的策略内容必须纳入判定 —— 以前完全没检查。
#     只在 RO 里命中 → 同 rule_id、severity 一律压到 **info**（不是 medium）。
#     两处都命中 → 取强制侧档位。evidence 取命中那一行（读者要能看出是哪一侧）。
# N2：R2 与 R4 的 how 统一成三步（RO 观察 → 单页/路径灰度 → 全量），
#     且 R2 必须有「切到 RO 后本规则变成有空再修，这是迁移中的正常状态」这句。
# N3：文案不许出现「零违规」，改成「每条违规都能说出它来自哪个第三方脚本或哪段内联代码」。
# ===========================================================================
WILDCARD_26 = "header.csp-wildcard-allowlist"
WEAK_26 = "header.weak-csp"
FORCED = "Content-Security-Policy"
REPORT_ONLY = "Content-Security-Policy-Report-Only"


class ReportOnlyContentCase(Rule26Case):
    """N1：RO 内容纳入判定的公共脚手架。"""

    def report_with(self, *headers):
        return self.report_for(HTML, *headers)

    def rule_state(self, report, rule_id):
        return self.coverage_of(report, rule_id)


class TestReportOnlyContentIsChecked(ReportOnlyContentCase):
    """N1：只在 Report-Only 里命中的策略，必须报，但压到 info。"""

    def test_report_only_bare_star_hits_wildcard_as_info(self):
        """RO 里含裸 `*` → csp-wildcard-allowlist，severity **info**（不是 medium）。"""
        line = f"{REPORT_ONLY}: default-src *"
        document, report = self.report_with(HTML, line)
        self.assertIn(line, document, "前置：样本必须含 RO 的 CSP 原文")
        finding = self.assert_single(report, WILDCARD_26, "info", where="response")
        self.assertEqual(finding.evidence, line,
                         f"N1：evidence 必须取 RO 那一行，实际 {finding.evidence!r}")
        self.assertTrue(
            any(word in finding.rationale for word in ("Report-Only", "尚未强制", "未生效")),
            f"N1：rationale 必须注明只在 RO 中出现，实际 {finding.rationale!r}")

    def test_report_only_scheme_wildcard_hits_as_info(self):
        line = f"{REPORT_ONLY}: script-src https://*"
        _, report = self.report_with(HTML, line)
        finding = self.assert_single(report, WILDCARD_26, "info")
        self.assertEqual(finding.evidence, line, "N1：evidence 必须是 RO 那一行")

    def test_report_only_unsafe_inline_hits_weak_csp_as_info(self):
        """RO 里含 `unsafe-inline` → weak-csp，severity **info**。"""
        line = f"{REPORT_ONLY}: script-src 'unsafe-inline'"
        document, report = self.report_with(HTML, line)
        self.assertIn(line, document, "前置：样本必须含 RO 的 unsafe-inline")
        finding = self.assert_single(report, WEAK_26, "info", where="response")
        self.assertEqual(finding.evidence, line, "N1：evidence 必须是 RO 那一行")

    def test_enforced_side_keeps_original_severity(self):
        """强制侧命中高风险指令仍按原档位 medium（不能被 RO 的降档逻辑带偏）。"""
        line = f"{FORCED}: script-src *"
        document, report = self.report_with(HTML, line)
        self.assertIn(line, document, "前置：样本必须含强制 CSP")
        self.assert_single(report, WILDCARD_26, "medium")

    def test_both_sides_hit_takes_enforced_severity(self):
        """两处都命中 → 取强制侧档位，evidence 必须指向强制那一行。"""
        forced = f"{FORCED}: default-src *"
        ro = f"{REPORT_ONLY}: default-src *"
        document, report = self.report_with(HTML, forced, ro)
        self.assertIn(forced, document, "前置：样本必须含强制 CSP")
        self.assertIn(ro, document, "前置：样本必须含 RO")
        finding = self.assert_single(report, WILDCARD_26, "medium")
        self.assertEqual(finding.evidence, forced,
                         f"N1：两处都命中时应取强制侧那行，实际 {finding.evidence!r}")

    def test_enforced_clean_but_report_only_wildcard_is_info(self):
        """强制策略干净、RO 里有裸 `*` —— 这正是 4 BOT 抓到的"完全无 CSP 信号"场景。"""
        forced = f"{FORCED}: default-src 'self'"
        ro = f"{REPORT_ONLY}: default-src *"
        document, report = self.report_with(HTML, forced, ro)
        self.assertIn(ro, document, "前置：样本必须含 RO")
        finding = self.assert_single(report, WILDCARD_26, "info")
        self.assertEqual(finding.evidence, ro, "N1：evidence 必须是 RO 那行，不能取强制行")


class TestMigrationTemplateIsThreeSteps(Rule26Case):
    """N2 / N3：R2 与 R4 的迁移模板必须真同构，且文案可自证。"""

    def how(self, rule_id):
        return (public_action_for(rule_id).how or "")

    def assert_three_steps(self, rule_id, label):
        how = self.how(rule_id)
        self.assertIn("Report-Only", how,
                      f"N2：{label} 第一步必须是先用 Report-Only 上线，实际 {how!r}")
        self.assertTrue(any(word in how for word in ("单个页面", "单页", "单个路径", "灰度")),
                        f"N2：{label} 第二步必须在单页/路径灰度，实际 {how!r}")
        self.assertTrue(any(word in how for word in ("全量", "全部切换", "再全站")),
                        f"N2：{label} 第三步必须描述全量切换，实际 {how!r}")

    def test_r2_how_has_three_steps(self):
        self.assert_three_steps("header.csp-missing", "R2 csp-missing")

    def test_r4_how_has_three_steps(self):
        self.assert_three_steps("header.csp-report-only-only", "R4 csp-report-only-only")

    def test_r2_how_warns_about_intermediate_optional_state(self):
        """N2 末句：切到 RO 后本规则会变成「有空再修」，必须告诉读者这是正常中间态。"""
        how = self.how("header.csp-missing")
        self.assertTrue(any(word in how for word in ("有空再修", "optional", "迁移中", "正常状态")),
                        f"N2：R2 必须提示中间态会降档、这不是问题已解决，实际 {how!r}")

    def test_r4_step_three_has_countable_criterion(self):
        """2.7.5-T2：R4 第三步的「稳定」必须可数 —— 行动层每一条都要能被第三方验收。"""
        how = self.how("header.csp-report-only-only")
        self.assertRegex(how, r"\d+\s*天",
                         f"T2：第三步必须给出可数的默认天数（如「连续 3 天」），实际 {how!r}")
        self.assertIn("无法解释来源", how,
                      f"T2：必须给出可判断的标准（无法解释来源的新违规），实际 {how!r}")

    def test_r4_keeps_skip_condition(self):
        """T2：可数标准不能把原来的跳过条件挤掉。"""
        how = self.how("header.csp-report-only-only")
        self.assertTrue(any(word in how for word in ("跳过", "直接切", "收敛")),
                        f"T2：「已收敛到能解释来源可跳过观察」这条必须保留，实际 {how!r}")

    def test_no_zero_violation_claim(self):
        """N3：存量站违规不可能清零，也不该要求读者自证清零。"""
        for rule_id in ("header.csp-missing", "header.csp-report-only-only", WILDCARD_26):
            with self.subTest(rule_id=rule_id):
                how = self.how(rule_id)
                self.assertNotIn("零违规", how,
                                 f"N3：文案不得出现「零违规」，实际 {how!r}")
                self.assertNotIn("0 违规", how, f"N3：文案不得出现「0 违规」，实际 {how!r}")


class TestReportOnlyDoesNotDowngradeEnforced(ReportOnlyContentCase):
    """N1 的反向守卫：RO 的存在不能让强制侧的问题变静默或变轻。"""

    def test_enforced_weak_csp_survives_report_only_presence(self):
        forced = f"{FORCED}: script-src 'unsafe-inline'"
        ro = f"{REPORT_ONLY}: default-src 'self'"
        _, report = self.report_with(HTML, forced, ro)
        finding = self.assert_single(report, WEAK_26)
        self.assertEqual(finding.evidence, forced, "N1：evidence 必须指向强制那行")
        self.assertIn(finding.severity, ("info", "low", "medium", "high"),
                      "N1：强制侧命中必须是合法 severity")

    def test_no_report_only_no_behaviour_change(self):
        """没有 RO 时，单条强制 CSP 的判定与 2.6 完全一致（不回归）。"""
        _, report = self.report_with(HTML, f"{FORCED}: base-uri *")
        self.assert_single(report, WILDCARD_26, "medium")


# ===========================================================================
# 2.7.1 裁决（`a359c48`）—— `unsafe-none` 必须算"关着"
#
# C1：COOP/COEP/CORP 值为 `unsafe-none` → 按缺失处理（仍 emit missing-*），
#     coverage 因此变 hit（不是 clean），evidence 取该头整行。
# C2：R4 的 `none` → coverage=clean（规格原写 hit，已作废）。
# C3：R2(COEP) 的 how 第一句必须是"会让第三方资源加载失败"（前 40 字内）。
# C4：R1(COOP) 的 how 必须解释"`unsafe-none` 等于关闭保护"。
# ===========================================================================
UNSAFE_NONE_RULES = (
    (COOP_RULE, "Cross-Origin-Opener-Policy", HTML),
    (COEP_RULE, "Cross-Origin-Embedder-Policy", HTML),
    # 2.7.2-D1 起 CORP 只对非 HTML 判，样本必须用资源类响应
    (CORP_RULE, "Cross-Origin-Resource-Policy", "Content-Type: image/png"),
)


class TestUnsafeNoneMeansOff(Rule26Case):
    """C1：`unsafe-none` 是非空值，但语义上等于关闭 —— 必须按缺失处理。"""

    def test_unsafe_none_reports_missing_rule_and_marks_hit(self):
        for rule_id, header, content_type in UNSAFE_NONE_RULES:
            with self.subTest(rule=rule_id):
                line = f"{header}: unsafe-none"
                document, report = self.report_for(content_type, line)
                self.assertIn(line, document, f"前置：样本必须含 {header}: unsafe-none")
                finding = self.assert_single(report, rule_id, where="response")
                # evidence 取该头整行（不是响应起始行）—— 读者要能看出是"写了却等于没写"
                self.assertEqual(finding.evidence, line,
                                 f"C1：evidence 必须是该头整行，实际 {finding.evidence!r}")
                self.assertTrue(
                    any(word in finding.rationale
                        for word in ("unsafe-none", "等于关闭", "与不设", "和没设", "等价")),
                    f"C1：rationale 必须点名 unsafe-none 等于关闭，实际 {finding.rationale!r}")
                # 关键：不能再记 clean（那会被 3.0 的覆盖审计读成"已受保护"）
                self.assertEqual(self.coverage_of(report, rule_id), "hit",
                                 f"C1：{rule_id} 命中后 coverage 必须是 hit，不是 clean")

    def test_same_origin_stays_clean(self):
        """反向：正确配置仍记 clean 且无 finding（不能因为 C1 就把 clean 一起改掉）。"""
        cases = ((COOP_RULE, "Cross-Origin-Opener-Policy: same-origin", HTML),
                 (COEP_RULE, "Cross-Origin-Embedder-Policy: require-corp", HTML),
                 (CORP_RULE, "Cross-Origin-Resource-Policy: same-origin", "Content-Type: image/png"))
        for rule_id, line, content_type in cases:
            with self.subTest(rule=rule_id):
                _, report = self.report_for(content_type, line)
                self.assert_absent(report, rule_id)
                self.assertEqual(self.coverage_of(report, rule_id), "clean",
                                 f"C1 反向：{rule_id} 正确配置时应是 clean")

    def test_unsafe_none_value_matching_is_case_insensitive(self):
        _, report = self.report_for(HTML, "Cross-Origin-Opener-Policy: UNSAFE-NONE")
        self.assert_single(report, COOP_RULE)


class TestR4CoverageIsClean(Rule26Case):
    """C2：R4 值已是 `none` → `clean`（检查过、没问题），**不是 hit**。"""

    def test_none_value_is_clean_not_hit(self):
        _, report = self.report_for(HTML, "X-Permitted-Cross-Domain-Policies: none")
        self.assert_absent(report, XCDP_RULE)
        self.assertEqual(self.coverage_of(report, XCDP_RULE), "clean",
                         "C2：`none` 是正确配置 -> clean。"
                         "写成 hit 的话，覆盖审计会把「没问题的规则」读成「命中问题」，"
                         "而这种写反不会有人发现")

    def test_non_none_value_is_hit(self):
        """反向：值不对时命中 → coverage=hit。"""
        _, report = self.report_for(HTML, "X-Permitted-Cross-Domain-Policies: all")
        self.assert_single(report, XCDP_RULE, "info")
        self.assertEqual(self.coverage_of(report, XCDP_RULE), "hit")


class TestHowOrderingAndExplanation(Rule26Case):
    """C3 / C4：警告必须前置、理由必须说清。"""

    def how(self, rule_id):
        return (public_action_for(rule_id).how or "").strip()

    def test_coep_warning_is_in_the_first_sentence(self):
        """C3：最关键的警告要在**前 40 字**内 —— 读者常常只读第一句就动手。"""
        how = self.how(COEP_RULE)
        head = how[:40]
        self.assertTrue(
            any(word in head for word in ("加载失败", "第三方", "打断", "缺")),
            f"C3：COEP 的「会打断第三方加载」必须在前 40 字内，实际开头 {head!r}")

    def test_coep_warning_is_first_and_steps_follow(self):
        """C3 加严：警告必须在前 40 字内，**且**其后必须跟三步标记。

        只断"含警告"不够——警告被挪回末尾时读者已经动手了；只断"含三步"也不够——
        三步可以写在警告前面。两条合起来才锁住"先劝退、再给路"的顺序。
        """
        how = self.how(COEP_RULE)
        head = how[:40]
        self.assertTrue(any(word in head for word in ("打断", "加载失败")),
                        f"C3：警告必须在前 40 字内，实际开头 {head!r}")
        steps = sum(1 for marker in ("第一步", "第二步", "第三步") if marker in how)
        alt = sum(1 for marker in ("①", "②", "③") if marker in how)
        self.assertTrue(steps >= 3 or alt >= 3,
                        f"C3：警告之后必须给出三步做法，实际 {how!r}")

    def test_r4_how_has_exit_condition(self):
        """R4：必须写"什么时候可以结束观察直接切强制" —— 否则读者会永远停在观察态。"""
        how = self.how("header.csp-report-only-only")
        self.assertTrue(any(word in how for word in ("收敛", "直接切")),
                        f"R4：how 必须给出收尾条件（收敛到能解释来源即可直接切），实际 {how!r}")

    def test_coop_explains_why_not_unsafe_none(self):
        """C4：不能只说"不要用"，要说明"等于关闭"。"""
        how = self.how(COOP_RULE)
        self.assertIn("unsafe-none", how, f"C4：how 必须提到 unsafe-none，实际 {how!r}")
        self.assertTrue(any(word in how for word in ("等于关闭", "等于没设", "和没设", "与不设", "关闭保护")),
                        f"C4：how 必须解释 unsafe-none 等于关闭，实际 {how!r}")


# ===========================================================================
# 2.7.3 裁决（`9ba188b`，S1–S5）—— 明文 HSTS / max-age=0 / gzip 误豁免 / private 误报 / Secure 顺序
#
# S1 明文响应上 HSTS 不适用（RFC 6797 §8）→ missing-hsts 与 hsts-short-max-age 都 not-applicable，
#    **不许记 clean**（clean = 检查过且正确，而这里根本没生效）
# S2 max-age=0 是删除策略 → 等同关闭 → missing-hsts low
# S3 gzip 只影响触发点①（正文含敏感字面量 → skipped），②（会话 Cookie 名）③（带 Cookie 的 GET）不受影响
# S4 Cache-Control: private 已禁止共享缓存 → cache-on-sensitive 记 clean
# S5 明文站上 cookie.missing-secure 的 how 必须"先切 HTTPS 再加 Secure"
#
# 纪律：`skipped` 与 `not-applicable` 现在有语义区别 ——
#   not-applicable = 这条规则对这个响应不适用
#   skipped        = 规则适用，但某一部分判不了
# 混用会让"漏报"看起来像"不适用"。
# ===========================================================================
CACHE_ON_SENSITIVE = "header.cache-on-sensitive"
MISSING_HSTS = "header.missing-hsts"
SHORT_HSTS = "header.hsts-short-max-age"
MISSING_SECURE = "cookie.missing-secure"


class TestPlaintextHstsNotApplicable(Rule26Case):
    """S1：明文响应上的 HSTS 头，浏览器会忽略（RFC 6797 §8），因此两条 HSTS 规则都不适用。"""

    def test_plaintext_hsts_is_not_applicable_not_clean(self):
        # 明文场景必须显式 https_hint=False（Rule26Case.report_for 默认按 HTTPS 分析）
        document, report = self.report_for(
            HTML, "Strict-Transport-Security: max-age=60", https_hint=False)
        self.assertIn("Strict-Transport-Security: max-age=60", document,
                      "前置：样本必须含 HSTS 头（否则测的是「缺头」不是「明文不适用」）")
        self.assert_absent(report, SHORT_HSTS)
        self.assert_absent(report, MISSING_HSTS)
        for rule_id in (SHORT_HSTS, MISSING_HSTS):
            self.assertEqual(self.coverage_of(report, rule_id), "not-applicable",
                             f"S1：明文时 {rule_id} 必须 not-applicable —— "
                             f"记 clean 会被读成「检查过且正确」，而这个头根本没生效")
            self.assertNotEqual(self.coverage_of(report, rule_id), "clean",
                                f"S1：{rule_id} 不得记 clean")

    def test_https_hsts_short_is_still_reported(self):
        """反向：HTTPS 上同样的 max-age=60 仍要报 short-max-age（S1 只针对明文）。"""
        _, report = self.report_for(HTML, "Strict-Transport-Security: max-age=60")
        report = self.analyze(
            make_document(response_headers=[HTML, "Strict-Transport-Security: max-age=60"]),
            https_hint=True)
        self.assert_single(report, SHORT_HSTS)


class TestMaxAgeZeroIsMissing(Rule26Case):
    """S2：`max-age=0` 是删除已下发策略，与不设该头等价（同 2.7.1-C1 的原则）。"""

    def test_max_age_zero_reports_missing_hsts(self):
        document, report = self.report_for(
            HTML, "Strict-Transport-Security: max-age=0")
        self.assertIn("max-age=0", document, "前置：样本必须含 max-age=0")
        finding = self.assert_single(report, MISSING_HSTS, "low")
        self.assertTrue(
            any(word in finding.rationale for word in ("max-age=0", "删除", "等同", "等价")),
            f"S2：rationale 必须说明 max-age=0 等于删除策略，实际 {finding.rationale!r}")

    def test_reasonable_max_age_is_silent(self):
        _, report = self.report_for(
            HTML, "Strict-Transport-Security: max-age=31536000")
        self.assert_absent(report, MISSING_HSTS)
        self.assert_absent(report, SHORT_HSTS)


class TestGzipOnlySkipsBodyTrigger(Rule26Case):
    """S3：压缩只让触发点①判不了，②③不受影响。"""

    def test_gzip_with_session_cookie_still_reports(self):
        """② 会话类 Cookie 名不需要正文 —— 压缩时照常报 low。"""
        document, report = self.report_for(
            HTML, "Content-Encoding: gzip", "Set-Cookie: sid=abc")
        self.assertIn("Content-Encoding: gzip", document, "前置：样本必须是压缩响应")
        self.assertIn("Set-Cookie: sid=abc", document, "前置：样本必须含会话类 Cookie")
        finding = self.assert_single(report, CACHE_ON_SENSITIVE, "low")
        self.assertIn("sid=abc", finding.evidence,
                      f"S3：证据应指向会话 Cookie，实际 {finding.evidence!r}")
        self.assertEqual(self.coverage_of(report, CACHE_ON_SENSITIVE), "hit",
                         "S3：命中时 coverage 必须是 hit")

    def test_gzip_authenticated_get_still_reports(self):
        """③ 带 Cookie 的 GET 也不需要正文 —— 压缩时照常报（2.3-裁决 R3 要求 body 非空）。

        这条是我先漏掉的一条：③ 的触发条件是"请求带 Cookie + 响应缺 no-store +
        **响应体非空**"，我第一次探针没给正文，看到零信号差点报成"③ 未实现"。
        """
        body = "hello"
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=abc"],
            response_headers=[HTML, "Content-Encoding: gzip",
                              f"Content-Length: {len(body)}"],
            response_body=body)
        report = self.analyze(document, https_hint=True)
        self.assertIn("Cookie: sid=abc", document, "前置：请求必须带 Cookie")
        self.assertIn("Content-Encoding: gzip", document, "前置：响应必须是压缩的")
        self.assertGreater(len(body), 0, "前置：响应体必须非空（R3 的触发条件）")
        self.assert_single(report, CACHE_ON_SENSITIVE, "info")
        self.assertEqual(self.coverage_of(report, CACHE_ON_SENSITIVE), "hit",
                         "S3：③ 在压缩响应上照常命中，不得被一并豁免")

    def test_authenticated_get_without_body_is_silent(self):
        """反向：响应体为空时 ③ 不触发（2.3-R3 明确要求 body_length > 0）。"""
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=abc"],
            response_headers=[HTML])
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, CACHE_ON_SENSITIVE)

    def test_gzip_body_literal_is_skipped_not_not_applicable(self):
        """① 正文触发点判不了 → **skipped**（规则适用，只是这部分判不了）。"""
        body = "password=abc"
        document = make_document(
            response_headers=[HTML, "Content-Encoding: gzip",
                              f"Content-Length: {len(body)}"],
            response_body=body)
        report = self.analyze(document, https_hint=True)
        self.assertIn("Content-Encoding: gzip", document, "前置：样本必须是压缩响应")
        self.assert_absent(report, CACHE_ON_SENSITIVE)
        self.assertEqual(self.coverage_of(report, CACHE_ON_SENSITIVE), "skipped",
                         "S3：压缩正文里的敏感字面量判不了 -> skipped，"
                         "记 not-applicable 会把「判不了」说成「不适用」")

    def test_uncompressed_body_literal_is_reported(self):
        """反向：不压缩时同一份正文必须报（证明 skipped 只发生在压缩场景）。"""
        body = "password=abc"
        document = make_document(
            response_headers=[HTML, f"Content-Length: {len(body)}"],
            response_body=body)
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, CACHE_ON_SENSITIVE, "low")


class TestPrivateCacheControlIsClean(Rule26Case):
    """S4：`Cache-Control: private` 已禁止共享缓存存储（RFC 9111 §5.2.2.7）→ 不报。"""

    def test_private_with_session_cookie_is_clean(self):
        document, report = self.report_for(
            HTML, "Cache-Control: private, max-age=60", "Set-Cookie: sid=abc")
        self.assertIn("private", document, "前置：样本必须含 private")
        self.assertIn("Set-Cookie: sid=abc", document,
                      "前置：样本必须含本会触发规则的会话 Cookie（否则测不到误报）")
        self.assert_absent(report, CACHE_ON_SENSITIVE)
        self.assertEqual(self.coverage_of(report, CACHE_ON_SENSITIVE), "clean",
                         "S4：private 已禁止共享缓存 -> clean")

    def test_no_cache_control_with_session_cookie_still_reports(self):
        """反向：没有 Cache-Control 时同一枚 Cookie 必须报（证明是 private 起了作用）。"""
        _, report = self.report_for(HTML, "Set-Cookie: sid=abc")
        self.assert_single(report, CACHE_ON_SENSITIVE, "low")


class TestPlaintextSecureCookieOrder(Rule26Case):
    """S5：明文站上"补 Secure"是执行不了的 —— 非安全源会被浏览器拒绝，先切 HTTPS。"""

    def test_how_starts_with_switching_to_https(self):
        how = (public_action_for(MISSING_SECURE).how or "").strip()
        head = how[:60]
        self.assertTrue(any(token in head for token in ("先切", "先把站点切", "第一步", "先升级")),
                        f"S5：how 首句必须先是「切到 HTTPS」，实际开头 {head!r}")
        self.assertIn("HTTPS", how, f"S5：how 必须提到 HTTPS，实际 {how!r}")

    def test_how_explains_dropping_cookie_risk(self):
        """理由必须说清：照做会直接丢登录态（否则读者不理解为什么不能直接加）。"""
        how = (public_action_for(MISSING_SECURE).how or "")
        self.assertTrue(
            any(word in how for word in ("丢登录态", "丢 cookie", "会被浏览器拒绝", "直接丢", "丢登录")),
            f"S5：how 必须说明「照做会丢 Cookie」，实际 {how!r}")

    def test_finding_still_reported_on_plaintext(self):
        """结论不变：明文上的会话 Cookie 仍报 missing-secure（只是执行有前置条件）。"""
        document, report = self.report_for(HTML, "Set-Cookie: sid=abc")
        self.assertIn("Set-Cookie: sid=abc", document, "前置：样本必须含会话 Cookie")
        self.assert_single(report, MISSING_SECURE)


# ===========================================================================
# 2.7.4 裁决（`a944258`，E1–E5）—— 「等价关闭值被当成合规」
#
# 与 C1（`unsafe-none`）、S2（`max-age=0`）同族：
#   头存在、值是合法字符串，但语义上等于把这项保护关掉 / 放宽到无意义。
# 后果不在 finding，而在 `coverage` 被记成 `clean` —— 3.0 做覆盖审计时会读成"已受保护"。
#
# E1  XFO 非法值（如 ALLOWALL）→ missing-frame-options medium + hit
# E2  CSP frame-ancestors 为任意来源形态 → 同上；限定来源 / 'none' / 'self' 照旧 clean
# E4  新增 header.referrer-policy-unsafe：unsafe-url → low，no-referrer-when-downgrade → info，
#     六种安全值 → clean，缺失仍归 missing-referrer-policy
# E5  CORP: cross-origin 保持 clean（不采纳，属合法公开资源配置）——反向锚写在这里
# ===========================================================================
FRAME_RULE = "header.missing-frame-options"
REFERRER_MISSING = "header.missing-referrer-policy"
REFERRER_UNSAFE = "header.referrer-policy-unsafe"

# E4：裁决里点名的六种安全值（保持 clean）
SAFE_REFERRER_VALUES = (
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "origin",
    "origin-when-cross-origin",
)


class TestFrameOptionsEquivalentOff(Rule26Case):
    """E1 / E2：帧保护「写了但等于没写」必须报，且 coverage 是 `hit` 不是 `clean`。"""

    def test_illegal_xfo_value_reports_medium(self):
        """E1：`ALLOWALL` 不是合法值，浏览器按无效值处理 = 没有帧保护。"""
        document, report = self.report_for(HTML, "X-Frame-Options: ALLOWALL")
        self.assertIn("X-Frame-Options: ALLOWALL", document, "前置：样本必须含该头")
        finding = self.assert_single(report, FRAME_RULE, "medium")
        self.assertEqual(self.coverage_of(report, FRAME_RULE), "hit",
                         "E1：命中后必须 hit —— 记 clean 会让覆盖审计读成「已受保护」")
        self.assertTrue(
            any(word in finding.rationale for word in ("ALLOWALL", "非法", "无效", "忽略", "没有帧保护")),
            f"E1：rationale 必须点名该值无效，实际 {finding.rationale!r}")

    def test_legal_xfo_values_stay_clean(self):
        """反向：DENY / SAMEORIGIN 是正确配置，必须 clean 且不报。"""
        # 2.7.9-Z1：XFO 的合法值**只有** DENY / SAMEORIGIN；ALLOW-FROM 已作废（见 Z1 用例）
        for value in ("DENY", "SAMEORIGIN"):
            with self.subTest(value=value):
                _, report = self.report_for(HTML, f"X-Frame-Options: {value}")
                self.assert_absent(report, FRAME_RULE)
                self.assertEqual(self.coverage_of(report, FRAME_RULE), "clean",
                                 f"E1 反向：`{value}` 是合法配置，应 clean")

    def test_frame_ancestors_wildcard_reports_medium(self):
        """E2：`frame-ancestors *` = 任意站点可嵌 = 等于关闭。"""
        document, report = self.report_for(
            HTML, "Content-Security-Policy: frame-ancestors *")
        self.assertIn("frame-ancestors *", document, "前置：样本必须含 frame-ancestors *")
        self.assert_single(report, FRAME_RULE, "medium")
        self.assertEqual(self.coverage_of(report, FRAME_RULE), "hit",
                         "E2：任意来源可嵌必须 hit，不能记 clean")

    def test_frame_ancestors_wildcard_keeps_csp_wildcard_info(self):
        """E2：`csp-wildcard-allowlist` 的 info 保留 —— 两条规则说的是两件事。"""
        _, report = self.report_for(
            HTML, "Content-Security-Policy: frame-ancestors *")
        self.assertTrue(self.for_rule(report, "header.csp-wildcard-allowlist"),
                        "E2：任意来源列表的那条 info 不该被吞掉（与帧保护缺失是两件事）")

    def test_frame_ancestors_limited_source_stays_clean(self):
        """E2 反向锚：限定来源照旧 clean —— 不许把「有来源限制」也判成关闭。"""
        document, report = self.report_for(
            HTML, "Content-Security-Policy: frame-ancestors https://partner.test")
        self.assertIn("partner.test", document, "前置：样本必须是限定来源")
        self.assert_absent(report, FRAME_RULE)
        self.assertEqual(self.coverage_of(report, FRAME_RULE), "clean",
                         "E2 反向：限定来源是正确配置，必须 clean")

    def test_frame_ancestors_none_and_self_stay_clean(self):
        for value in ("'none'", "'self'"):
            with self.subTest(value=value):
                _, report = self.report_for(
                    HTML, f"Content-Security-Policy: frame-ancestors {value}")
                self.assert_absent(report, FRAME_RULE)
                self.assertEqual(self.coverage_of(report, FRAME_RULE), "clean",
                                 f"E2 反向：frame-ancestors {value} 应 clean")


class TestReferrerPolicyUnsafe(Rule26Case):
    """E4：新规则 `header.referrer-policy-unsafe`（「写错了」与「没写」是两个 finding）。"""

    def test_unsafe_url_is_low(self):
        document, report = self.report_for(HTML, "Referrer-Policy: unsafe-url")
        self.assertIn("Referrer-Policy: unsafe-url", document, "前置：样本必须含 unsafe-url")
        finding = self.assert_single(report, REFERRER_UNSAFE, "low")
        self.assertEqual(self.coverage_of(report, REFERRER_UNSAFE), "hit",
                         "E4：命中后 coverage 必须是 hit")
        self.assertNotEqual(self.coverage_of(report, REFERRER_MISSING), "hit",
                            "E4：写错了不该同时被记成「缺失」（两条 finding 互斥）")

    def test_no_referrer_when_downgrade_is_info(self):
        """E4：不如浏览器默认值，但不是最差 —— info。"""
        _, report = self.report_for(HTML, "Referrer-Policy: no-referrer-when-downgrade")
        self.assert_single(report, REFERRER_UNSAFE, "info")

    def test_safe_values_are_clean_and_silent(self):
        for value in SAFE_REFERRER_VALUES:
            with self.subTest(value=value):
                _, report = self.report_for(HTML, f"Referrer-Policy: {value}")
                self.assert_absent(report, REFERRER_UNSAFE)
                self.assertEqual(self.coverage_of(report, REFERRER_UNSAFE), "clean",
                                 f"E4：`{value}` 是安全值，应 clean")

    def test_missing_header_still_belongs_to_missing_rule(self):
        """E4：缺失仍归 `missing-referrer-policy`，新规则此时不适用。"""
        document, report = self.report_for(HTML)
        self.assertNotIn("Referrer-Policy", document, "前置：样本不得含该头")
        self.assert_single(report, REFERRER_MISSING, "info")
        self.assert_absent(report, REFERRER_UNSAFE)
        self.assertEqual(self.coverage_of(report, REFERRER_UNSAFE), "not-triggered",
                         "E4：没这个头时新规则应 not-triggered（不是 clean）——观测对象没出现，不是「这份报文不适用」")

    def test_unrecognized_value_is_silent(self):
        """E4：无法识别的值不报（与 XFO 不同：XFO 的未知值等于关闭，这里不是）。"""
        _, report = self.report_for(HTML, "Referrer-Policy: some-future-value")
        self.assert_absent(report, REFERRER_UNSAFE)


class TestCorpCrossOriginIsNotReported(Rule26Case):
    """E5（不采纳，记录）：`CORP: cross-origin` 是公开资源的合法配置，保持 clean。"""

    def test_cross_origin_corp_stays_clean(self):
        _, report = self.report_for(
            "Content-Type: image/png", "Cross-Origin-Resource-Policy: cross-origin")
        self.assert_absent(report, CORP_RULE)
        self.assertEqual(self.coverage_of(report, CORP_RULE), "clean",
                         "E5：公开 CDN 资源用 cross-origin 是合法配置，报它就是误报")

# ===========================================================================
# 2.7.6 裁决（U1 / U2）
#
# U1  取值判定必须先按 `;` 切第一段再 strip+lower —— 否则
#     `unsafe-none; report-to=default` 这种**合法写法**会被整串比较漏掉，
#     一行参数就能绕过 C1（"显式关闭"被读成"合规"）。
#     参数段保留在 evidence 原文里，不参与判定。
# U2  解释必须放在读者实际所在的那一节：R4 的 how 末尾要自带
#     "本项显示为「有空再修」只是档位体现，不代表已经修好；强制策略生效前这个洞仍然存在。"
#     —— 读者在状态 1 打开报告时读不到 R2 的 how。
# ===========================================================================
PARAM_COOP = "Cross-Origin-Opener-Policy"
PARAM_COEP = "Cross-Origin-Embedder-Policy"
PARAM_XCDP = XCDP_HEADER


class TestParameterizedValuesAreSplit(Rule26Case):
    """U1：`;` 之后的参数段不参与判定，但必须留在 evidence 原文里。"""

    def test_unsafe_none_with_parameter_still_reports(self):
        line = f"{PARAM_COOP}: unsafe-none; report-to=default"
        document, report = self.report_for(HTML, line)
        self.assertIn(line, document, "前置：样本必须是参数化取值（含 `;`）")
        finding = self.assert_single(report, COOP_RULE, "low")
        self.assertEqual(self.coverage_of(report, COOP_RULE), "hit",
                         "U1：带参数的 unsafe-none 也必须命中 —— 否则一行参数就绕过 C1")
        self.assertEqual(finding.evidence, line,
                         f"U1：参数段必须保留在 evidence 原文里，实际 {finding.evidence!r}")

    def test_coep_require_corp_with_parameter_stays_clean(self):
        """反向：合法值加参数仍是合法（不能因为"带参数"就一律报）。"""
        line = f"{PARAM_COEP}: require-corp; x=y"
        document, report = self.report_for(HTML, line)
        self.assertIn(line, document, "前置：样本必须是参数化取值")
        self.assert_absent(report, COEP_RULE)
        self.assertEqual(self.coverage_of(report, COEP_RULE), "clean",
                         "U1 反向：`require-corp; x=y` 仍应 clean")

    def test_x_permitted_blacklist_with_parameter_reports(self):
        line = f"{PARAM_XCDP}: all; x=y"
        document, report = self.report_for(HTML, line)
        self.assertIn(line, document, "前置：样本必须是参数化取值")
        self.assert_single(report, XCDP_RULE, "info")

    def test_x_permitted_none_with_parameter_stays_clean(self):
        line = f"{PARAM_XCDP}: none; x=y"
        _, report = self.report_for(HTML, line)
        self.assert_absent(report, XCDP_RULE)
        self.assertEqual(self.coverage_of(report, XCDP_RULE), "clean",
                         "U1：`none; x=y` 的第一段是 none，应 clean")

    def test_parameter_does_not_change_corp_applicability(self):
        """资源类响应 + `unsafe-none; x=y` 也要命中（CORP 侧同一判据）。"""
        line = "Cross-Origin-Resource-Policy: unsafe-none; report-to=default"
        document, report = self.report_for(RESOURCE_TYPE, line)
        self.assertIn("image/png", document, "前置：CORP 只判非 HTML，样本必须是资源类")
        self.assert_single(report, CORP_RULE, "info")


class TestReportOnlyExplainsDowngradeInPlace(Rule26Case):
    """U2：降档说明必须写在读者所在的那一节（R4 自己的 how）。"""

    def test_r4_how_explains_optional_is_only_a_label(self):
        how = (public_action_for("header.csp-report-only-only").how or "")
        self.assertTrue(
            any(word in how for word in ("不代表已经修好", "不代表修好", "只是档位体现")),
            f"U2：R4 的 how 必须自带「降档只是标签、不代表修好」的说明，实际 {how!r}")

    def test_r4_how_keeps_the_consequence(self):
        how = (public_action_for("header.csp-report-only-only").how or "")
        self.assertTrue(
            any(word in how for word in ("仍然存在", "洞仍然", "强制策略生效前")),
            f"U2：还必须说明后果（强制策略生效前这个洞仍然存在），实际 {how!r}")

# ===========================================================================
# 2.7.7 裁决（X1–X5）：把"未知/配置错误"与"安全风险"分开
#
# X1 hint=None → 两条 HSTS 规则都 skipped（不是 clean）
# X2 公共后缀 Domain → info（浏览器直接丢弃 Cookie，属配置错误不是安全风险）
# X3 `missing-permissions-policy` 的 impact 说反了（默认 allowlist 是 self）
# X4 `cache-on-sensitive` 触发点②：登录页表单不算（要 name=value 且 value 非空、且在标签外）
# X5 触发点③：只认会话类 Cookie 名（`_ga` 之类分析 Cookie 不触发）
#
# 这批在真实语料上**全部测不出来**（25 份里 cache 3 条、hsts-short 0、domain-too-wide 0），
# 只能靠合成用例 —— 登记为"未在真实数据上验证"。
# ===========================================================================


class TestHstsUnknownHintIsSkipped(Rule26Case):
    """X1：`https_hint=None` 时"是否生效"未知 → 两条规则都 `skipped`，不得记 `clean`。"""

    def test_unknown_hint_marks_both_rules_skipped(self):
        document, report = self.report_for(HTML, https_hint=None)
        self.assertIn("Content-Type: text/html", document, "前置：样本是 HTML")
        for rule_id in (MISSING_HSTS, SHORT_HSTS):
            with self.subTest(rule=rule_id):
                self.assertEqual(self.coverage_of(report, rule_id), "skipped",
                                 f"X1：{rule_id} 在传输方式未知时必须 skipped（clean 会被读成「查过了」）")
                self.assertNotEqual(self.coverage_of(report, rule_id), "clean",
                                    f"X1：{rule_id} 不得记 clean")

    def test_confirmed_plaintext_is_not_applicable(self):
        """反向：确认明文（hint=False）仍是 not-applicable，不是 skipped。"""
        _, report = self.report_for(HTML, https_hint=False)
        for rule_id in (MISSING_HSTS, SHORT_HSTS):
            with self.subTest(rule=rule_id):
                self.assertEqual(self.coverage_of(report, rule_id), "not-applicable",
                                 f"X1 反向：确认明文时 {rule_id} 应 not-applicable")


class TestPublicSuffixDomainIsConfigError(Rule26Case):
    """X2：公共后缀 Domain → info，impact 讲"Cookie 被丢弃"，不讲"任意子域可收到"。"""

    RULE = "cookie.domain-too-wide"

    def test_public_suffix_is_info(self):
        document, report = self.report_for(
            HTML, "Set-Cookie: a=1; Domain=com; Path=/")
        self.assertIn("Domain=com", document, "前置：样本必须是公共后缀域")
        finding = self.assert_single(report, self.RULE, "info")
        self.assertTrue(
            any(word in finding.rationale for word in ("丢弃", "公共后缀", "不会保存")),
            f"X2：rationale 必须说明浏览器会丢弃该 Cookie，实际 {finding.rationale!r}")

    def test_impact_is_config_error_not_security_risk(self):
        """impact 必须讲功能失效，不能讲"同一主域下任意子域都能收到"。"""
        impact = (public_action_for(self.RULE).impact or "")
        self.assertTrue(any(word in impact for word in ("丢弃", "不会保存", "配置错误")),
                        f"X2：impact 必须讲 Cookie 被丢弃/配置错误，实际 {impact!r}")
        self.assertNotIn("任意子域", impact,
                         f"X2：不得说「任意子域都能收到」（Cookie 根本没存），实际 {impact!r}")


class TestPermissionsPolicyImpactIsCorrect(Rule26Case):
    """X3：默认 allowlist 是 `self` —— 缺头不会让跨源 iframe 拿到摄像头。"""

    RULE = "header.missing-permissions-policy"

    def test_impact_says_cannot_tighten_further(self):
        impact = (public_action_for(self.RULE).impact or "")
        self.assertTrue(
            any(word in impact for word in ("无法进一步收紧", "不能进一步收紧", "收紧")),
            f"X3：impact 必须落在「无法进一步收紧」上，实际 {impact!r}")
        self.assertNotIn("默认可申请", impact,
                         f"X3：不得说「默认可申请」（默认 allowlist 是 self），实际 {impact!r}")


class TestCacheOnSensitiveTriggers(Rule26Case):
    """X4 / X5：正文触发点要排除标签内文本；Cookie 触发点只认会话名。"""

    RULE = CACHE_ON_SENSITIVE

    def cached_form(self, body):
        return self.analyze(
            make_document(
                response_headers=[HTML, f"Content-Length: {len(body)}"],
                response_body=body),
            https_hint=True)

    def test_login_form_is_not_reported(self):
        """X4：登录页表单里的 `name="password"` 是字段名，不是敏感数据。"""
        body = '<form><input type="password" name="password"></form>'
        report = self.cached_form(body)
        self.assertIn("password", body, "前置：样本必须含 password 字面量（否则测不到误报）")
        self.assert_absent(report, self.RULE)

    def test_name_value_with_nonempty_value_is_reported(self):
        """X4 反向：标签外的 `password=hunter2` 才算。"""
        body = "note: password=hunter2"
        report = self.cached_form(body)
        self.assert_single(report, self.RULE, "low")

    def test_empty_value_is_not_reported(self):
        """X4：`password=`（value 为空）不算。"""
        body = "note: password="
        report = self.cached_form(body)
        self.assert_absent(report, self.RULE)

    def test_analytics_cookie_does_not_trigger(self):
        """X5：分析类 Cookie（`_ga`）不该触发 —— 它几乎存在于每个访问请求。"""
        document = make_document(
            request_headers=["Host: example.com", "Cookie: _ga=GA1.2.123"],
            response_headers=[HTML, "Content-Length: 5"],
            response_body="hello")
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, self.RULE)

    def test_session_cookie_triggers(self):
        """X5 反向：会话类 Cookie 名仍触发（复用同一份会话名名单）。"""
        document = make_document(
            request_headers=["Host: example.com", "Cookie: sid=abc"],
            response_headers=[HTML, "Content-Length: 5"],
            response_body="hello")
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, self.RULE, "info")

# ===========================================================================
# 2.7.9 裁决（Z1 / Z2）：判"最终哪个生效"，而不是"哪个头发了"
#
# 根因：XFO 与 CSP `frame-ancestors` 是同一攻击面的两把锁，浏览器只按**生效的那一把**执行。
#   - `frame-ancestors` 存在时**覆盖** XFO（CSP L2 §7.2）
#   - `ALLOW-FROM …` 现代浏览器不认，且**失败是 fail open**（整个头被丢弃）→ 等于没有帧保护
# Z1  `ALLOW-FROM` 与 `ALLOWALL` 同待遇（2.7.4-E1 把它列为合法值，那句作废）
# Z2  判定顺序：有强制 CSP 且含 frame-ancestors → 只看它；否则看 XFO
#     Report-Only 里的 frame-ancestors **不算生效**
# ===========================================================================


class TestFrameAncestorsOverridesXfo(Rule26Case):
    """Z1 / Z2：六种组合逐条钉死（就是裁决里"实测"那三条的反面 + 三个 clean 对照）。"""

    RULE = "header.missing-frame-options"

    def test_allow_from_is_treated_as_no_protection(self):
        """Z1：`ALLOW-FROM` 已被浏览器丢弃（fail open），旧代码里最常见。"""
        document, report = self.report_for(
            HTML, "X-Frame-Options: ALLOW-FROM https://partner.test")
        self.assertIn("ALLOW-FROM", document, "前置：样本必须用 ALLOW-FROM 形态")
        finding = self.assert_single(report, self.RULE, "medium")
        self.assertEqual(self.coverage_of(report, self.RULE), "hit",
                         "Z1：ALLOW-FROM 必须 hit，记 clean 会让覆盖审计读成「已受保护」")
        self.assertTrue(
            any(word in finding.rationale for word in ("ALLOW-FROM", "废弃", "丢弃", "fail", "没有帧保护")),
            f"Z1：rationale 必须点名 ALLOW-FROM 会被丢弃，实际 {finding.rationale!r}")

    def test_deny_with_wildcard_frame_ancestors_reports(self):
        """Z2：CSP `frame-ancestors *` 覆盖 XFO: DENY —— 前面的 DENY 不再生效。"""
        document, report = self.report_for(
            HTML,
            "X-Frame-Options: DENY",
            "Content-Security-Policy: frame-ancestors *")
        self.assertIn("X-Frame-Options: DENY", document, "前置：样本必须同时有 DENY")
        self.assertIn("frame-ancestors *", document, "前置：样本必须有任意来源的 frame-ancestors")
        self.assert_single(report, self.RULE, "medium")
        self.assertEqual(self.coverage_of(report, self.RULE), "hit",
                         "Z2：被覆盖后必须 hit —— 只看 XFO 会判成 clean（漏报）")

    def test_allowall_with_self_frame_ancestors_is_clean(self):
        """Z2 反向：CSP `frame-ancestors 'self'` 有效，XFO 的 ALLOWALL 不再重要。"""
        document, report = self.report_for(
            HTML,
            "X-Frame-Options: ALLOWALL",
            "Content-Security-Policy: frame-ancestors 'self'")
        self.assertIn("frame-ancestors 'self'", document, "前置：样本必须有 'self'")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                         "Z2 反向：'self' 是有效保护，报它就是误报（读者改对了还一直红）")

    def test_deny_with_self_frame_ancestors_is_clean(self):
        _, report = self.report_for(
            HTML,
            "X-Frame-Options: DENY",
            "Content-Security-Policy: frame-ancestors 'self'")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                         "Z2：两把锁都有效 → clean")

    def test_sameorigin_alone_is_clean(self):
        _, report = self.report_for(HTML, "X-Frame-Options: SAMEORIGIN")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                         "Z1：SAMEORIGIN 仍是合法值")

    def test_frame_ancestors_none_alone_is_clean(self):
        _, report = self.report_for(
            HTML, "Content-Security-Policy: frame-ancestors 'none'")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                         "Z2：只有 'none' 时也是有效保护")

    def test_report_only_frame_ancestors_does_not_override(self):
        """Z2：Report-Only 里的 frame-ancestors **不算生效** —— 仍按 XFO 判。"""
        document, report = self.report_for(
            HTML,
            "X-Frame-Options: DENY",
            "Content-Security-Policy-Report-Only: frame-ancestors *")
        self.assertIn("Report-Only", document, "前置：样本必须把 frame-ancestors 放在 Report-Only 里")
        self.assert_absent(report, self.RULE)
        self.assertEqual(self.coverage_of(report, self.RULE), "clean",
                         "Z2：Report-Only 不算生效，DENY 仍应判 clean（不能据 RO 判 red）")


# ===========================================================================
# 真实语料分支覆盖（3.1 新语料 data/wire + data/wire-tls）
#
# 此前这些分支**只有合成证据**：XPDP、第二条 CSP 头、ALLOW-FROM、公共后缀
# Cookie、真实 gzip、max-age=0、COEP 有/COOP 缺。合成样本能证明"机制存在"，
# 证明不了"真实报文上这套机制还成立"。
#
# 两条写法要求（主管指定，也是本项目的基线）：
#   1. 前置断言：先在**文件原文**里找到那行头，再断 finding —— 否则语料一改，
#      用例会静默空过。
#   2. evidence 必须是文件原文的子串 —— 真实语料顺手验一次证据铁律。
# ===========================================================================
WIRE = PROJECT_ROOT / "data" / "wire"
WIRE_TLS = PROJECT_ROOT / "data" / "wire-tls"


@unittest.skipUnless(WIRE.is_dir(), "缺少 data/wire 语料")
class RealCorpusCase(BlackboxCase):
    """用真实报文替代手写 raw。"""

    def load(self, name, corpus=WIRE):
        path = corpus / name
        self.assertTrue(path.exists(), f"语料缺失：{path}")
        loaded = load_exchange(path)
        return path.read_bytes(), analyze(loaded.exchange, https_hint=True)

    def finding_of(self, report, rule_id):
        for finding in report.findings:
            if finding.rule_id == rule_id:
                return finding
        return None

    def assert_branch(self, name, rule_id, severity, header_line, corpus=WIRE):
        """正例：文件里确有该头行 → 必须命中该规则、该档位、证据取自原文。"""
        raw, report = self.load(name, corpus)
        text = raw.decode("utf-8", "replace")
        self.assertIn(header_line, text,
                      f"前置：{name} 里必须真有 `{header_line}`（语料改了就重挑样本，"
                      f"否则本用例会空过）")
        finding = self.finding_of(report, rule_id)
        self.assertIsNotNone(finding,
                             f"{name} 上必须命中 {rule_id}，实际命中 "
                             f"{sorted({f.rule_id for f in report.findings})}")
        self.assertEqual(finding.severity, severity,
                         f"{name}：{rule_id} 档位应为 {severity}，实际 {finding.severity}")
        self.assertIn(finding.evidence, text,
                      f"{name}：evidence 必须是文件原文的子串，实际 {finding.evidence!r}")
        return finding

    def assert_clean(self, name, rule_id, header_line, corpus=WIRE):
        """反例：文件里确有该头行、但值是对的 → 必须不报且 coverage=clean。"""
        raw, report = self.load(name, corpus)
        text = raw.decode("utf-8", "replace")
        self.assertIn(header_line, text,
                      f"前置：{name} 里必须真有 `{header_line}`（否则反例是空过）")
        self.assertIsNone(self.finding_of(report, rule_id),
                          f"{name} 不该命中 {rule_id}")
        self.assertEqual(report.coverage.get(rule_id), "clean",
                         f"{name}：查过且没问题必须是 clean，实际 "
                         f"{report.coverage.get(rule_id)}")


class TestWireCorpusBranches(RealCorpusCase):
    """八个正例分支。"""

    def test_xpdp_all_is_reported_as_info(self):
        self.assert_branch("wire_xpdp-all.raw", "header.cross-domain-policies-not-none",
                           "info", "X-Permitted-Cross-Domain-Policies: all")

    def test_second_csp_header_is_checked(self):
        finding = self.assert_branch(
            "wire_csp-two-headers.raw", "header.weak-csp", "medium",
            "Content-Security-Policy: script-src 'unsafe-inline'")
        # evidence 必须取自**第二条** CSP 头，不能取第一条
        raw, _ = self.load("wire_csp-two-headers.raw")
        csp_lines = [line for line in raw.decode("utf-8", "replace").splitlines()
                     if line.lower().startswith("content-security-policy:")]
        self.assertGreaterEqual(len(csp_lines), 2,
                                f"前置：这份语料必须有两个 CSP 头，实际 {csp_lines}")
        self.assertEqual(finding.evidence, csp_lines[1],
                         f"evidence 必须取第二条 CSP 头那一行，实际 {finding.evidence!r}")

    def test_xfo_allow_from_fails_open(self):
        self.assert_branch("wire_xfo-allow-from.raw", "header.missing-frame-options",
                           "medium", "X-Frame-Options: ALLOW-FROM")

    def test_public_suffix_cookie_domain_is_info(self):
        self.assert_branch("wire_cookie-domain-public-suffix.raw",
                           "cookie.domain-too-wide", "info", "Domain=.com")

    def test_gzip_session_cookie_still_triggers_cache_rule(self):
        """真实 gzip 正文 + 会话 Cookie：正文触发点判不了，但 Cookie 触发点照常。"""
        self.assert_branch("wire_gzip-session.raw", "header.cache-on-sensitive",
                           "low", "Set-Cookie: sid=abc")

    def test_hsts_zero_means_off(self):
        self.assert_branch("wiretls_hsts-zero.raw", "header.missing-hsts",
                           "low", "Strict-Transport-Security: max-age=0", corpus=WIRE_TLS)

    def test_hsts_short_max_age_is_info(self):
        self.assert_branch("wiretls_hsts-short.raw", "header.hsts-short-max-age",
                           "info", "Strict-Transport-Security: max-age=60", corpus=WIRE_TLS)

    def test_coep_without_coop_is_escalated_to_medium(self):
        """D6 动态升档：COEP 有 + COOP 缺 → medium（不是 low）。"""
        raw, report = self.load("wiretls_coep-without-coop.raw", WIRE_TLS)
        text = raw.decode("utf-8", "replace")
        self.assertIn("Cross-Origin-Embedder-Policy", text, "前置：必须已有 COEP")
        self.assertNotIn("Cross-Origin-Opener-Policy", text, "前置：必须没有 COOP")
        finding = self.finding_of(report, "header.missing-coop")
        self.assertIsNotNone(finding, "D6：COEP 有而 COOP 缺，必须命中 missing-coop")
        self.assertEqual(finding.severity, "medium",
                         f"D6：该情形应升到 medium，实际 {finding.severity}")


class TestWireCorpusNegativeAnchors(RealCorpusCase):
    """四条反向锚：正确的值必须不被报。"""

    def test_xpdp_master_only_is_clean(self):
        self.assert_clean("wire_xpdp-master-only.raw",
                          "header.cross-domain-policies-not-none",
                          "X-Permitted-Cross-Domain-Policies: master-only")

    def test_frame_ancestors_self_makes_xfo_clean(self):
        """Z2：有 `frame-ancestors 'self'` 时，非法 XFO 不再算问题。"""
        raw, report = self.load("wire_xfo-allowall-fa-self.raw")
        text = raw.decode("utf-8", "replace")
        self.assertIn("frame-ancestors 'self'", text, "前置：必须真有 frame-ancestors 'self'")
        self.assertIsNone(self.finding_of(report, "header.missing-frame-options"),
                          "Z2：frame-ancestors 'self' 生效时不该再报 missing-frame-options")
        self.assertEqual(report.coverage.get("header.missing-frame-options"), "clean")

    def test_cache_private_is_clean(self):
        self.assert_clean("wire_cache-private.raw", "header.cache-on-sensitive",
                          "Cache-Control: private")

    def test_login_page_is_not_cache_on_sensitive(self):
        """字段名是 `password` 但属于登录表单本身，不是泄漏的凭据。"""
        raw, report = self.load("wire_login-page.raw")
        text = raw.decode("utf-8", "replace")
        self.assertIn("password", text, "前置：正文里必须真有 password 字样")
        self.assertIsNone(self.finding_of(report, "header.cache-on-sensitive"),
                          "登录页里的 password 字段名不该被判成凭据响应")


class TestWireCorpusFramePolicy(RealCorpusCase):
    """Z1/Z2 在真实报文上的四种组合（此前只有合成证据）。"""

    def test_allowall_is_treated_as_no_protection(self):
        self.assert_branch("wire_xfo-allowall.raw", "header.missing-frame-options",
                           "medium", "X-Frame-Options: ALLOWALL")

    def test_enforced_frame_ancestors_overrides_deny(self):
        """Z2：强制 CSP 的 `frame-ancestors *` 覆盖 XFO: DENY → 仍算无保护。"""
        finding = self.assert_branch("wire_xfo-deny-fa-star.raw",
                                     "header.missing-frame-options", "medium",
                                     "Content-Security-Policy: frame-ancestors *")
        self.assertIn("frame-ancestors", finding.rationale,
                      f"Z2：rationale 必须说明是 CSP frame-ancestors 覆盖了 XFO，"
                      f"实际 {finding.rationale!r}")

    def test_report_only_frame_ancestors_does_not_count(self):
        """反向锚：Report-Only 里的 `frame-ancestors *` 不生效，XFO: DENY 仍然有效。"""
        raw, report = self.load("wire_ro-fa-star-xfo-deny.raw")
        text = raw.decode("utf-8", "replace")
        self.assertIn("Content-Security-Policy-Report-Only: frame-ancestors *", text,
                      "前置：必须真有 RO 里的 frame-ancestors *")
        self.assertIn("X-Frame-Options: DENY", text, "前置：必须真有 XFO: DENY")
        self.assertIsNone(self.finding_of(report, "header.missing-frame-options"),
                          "Z2 反向锚：RO 不算生效，DENY 仍有效，不该报")
        self.assertEqual(report.coverage.get("header.missing-frame-options"), "clean")

    def test_empty_xfo_with_enforced_self_is_clean(self):
        """空值 XFO + 强制 CSP `frame-ancestors 'self'` → 判定完成且有效（clean）。"""
        raw, report = self.load("wire_empty-xfo-fa-self.raw")
        text = raw.decode("utf-8", "replace")
        self.assertIn("X-Frame-Options: \n", text.replace("\r\n", "\n"),
                      "前置：XFO 头必须存在但值为空")
        self.assertIsNone(self.finding_of(report, "header.missing-frame-options"))
        self.assertEqual(report.coverage.get("header.missing-frame-options"), "clean",
                         "Z2：'self' 是有效取值，判定应完成（clean），不是 skipped")


class TestWireCorpusXpdpPdf(RealCorpusCase):
    """D2 主场：PDF 响应上的 X-Permitted 判定（此前只有合成证据）。"""

    def test_pdf_with_all_is_reported(self):
        finding = self.assert_branch("wire_xpdp-pdf-all.raw",
                                     "header.cross-domain-policies-not-none", "info",
                                     "X-Permitted-Cross-Domain-Policies: all")
        raw, _ = self.load("wire_xpdp-pdf-all.raw")
        self.assertIn("application/pdf", raw.decode("utf-8", "replace"),
                      "前置：这份语料必须是 PDF 响应（D2 的主场）")
        self.assertIn("all", finding.evidence.lower(),
                      f"evidence 必须能看出是 `all` 这个取值，实际 {finding.evidence!r}")


class TestWireCorpusGetWithCookie(RealCorpusCase):
    """缓存规则触发点③（带 Cookie 的 GET）在真实报文上的一正一反。

    2.3-R3：请求带 Cookie、响应缺 `Cache-Control: no-store`、响应体非空
    → `header.cache-on-sensitive` **info**（命中名单的 Set-Cookie 仍是 low，两条并存）。
    """

    def test_session_cookie_get_is_info(self):
        finding = self.assert_branch("wire_get_with_session_cookie.raw",
                                     "header.cache-on-sensitive", "info",
                                     "Cookie: sid=abc")
        # 2.3-R3：证据取自**请求的 Cookie 行**，不是响应起始行
        self.assertIn("sid=abc", finding.evidence,
                      f"触发点③的证据必须取自请求的 Cookie 行，实际 {finding.evidence!r}")

    def test_analytics_cookie_get_is_silent(self):
        """反向锚：分析类 Cookie（`_ga`）不是会话凭据 → 不该触发。"""
        raw, report = self.load("wire_get_with_analytics_cookie.raw")
        text = raw.decode("utf-8", "replace")
        self.assertIn("Cookie: _ga", text, "前置：必须真有分析类 Cookie")
        self.assertIsNone(self.finding_of(report, "header.cache-on-sensitive"),
                          "分析类 Cookie 的 GET 不该被判成敏感响应缓存问题")


# ===========================================================================
# 3.0-B.2 E4 采纳部分：值的语义（"头存在"不等于"有保护"）
#
# 这几条是 4 BOT 实测确认"我们做对了"的形态，钉住是为了防止将来被
# **顺手统一**改坏 —— 尤其是 HttpOnly 那条：改成"空值也报"会引导读者
# 给 CSRF token cookie 加 HttpOnly，2.6 已证明那会打断前端读取。
# ===========================================================================
class TestHeaderValueSemantics(BlackboxCase):
    """无效值 = 没有保护；flag 属性的值被浏览器忽略。"""

    def analyze_headers(self, *headers):
        document = make_document(response_headers=[HTML, *headers])
        return document, self.analyze(document, https_hint=True)

    def test_nosniff_zero_is_reported(self):
        _, report = self.analyze_headers("X-Content-Type-Options: 0")
        self.assert_single(report, "header.missing-nosniff", "low")

    def test_nosniff_off_is_reported(self):
        _, report = self.analyze_headers("X-Content-Type-Options: off")
        self.assert_single(report, "header.missing-nosniff", "low")

    def test_nosniff_correct_is_silent(self):
        _, report = self.analyze_headers("X-Content-Type-Options: nosniff")
        self.assert_absent(report, "header.missing-nosniff")
        self.assertEqual(report.coverage.get("header.missing-nosniff"), "clean")

    def test_nosniff_value_is_case_insensitive(self):
        _, report = self.analyze_headers("X-Content-Type-Options: NOSNIFF")
        self.assert_absent(report, "header.missing-nosniff")

    def test_httponly_flag_variants_are_silent(self):
        """flag 属性：`HttpOnly=` / `HttpOnly=0` / 重复出现 都不算缺失。

        **不能改成报**：HttpOnly 是 flag，值被浏览器忽略；而给 CSRF token
        cookie 加 HttpOnly 会让前端读不到 token（2.6 已验证会打断功能）。
        """
        for attribute in ("HttpOnly=", "HttpOnly=0", "HttpOnly; HttpOnly"):
            with self.subTest(attribute=attribute):
                raw_cookie = f"Set-Cookie: sid=abc; {attribute}; Secure; SameSite=Lax"
                _, report = self.analyze_headers(raw_cookie, "X-Content-Type-Options: nosniff")
                self.assertEqual(self.for_rule(report, "cookie.missing-httponly"), [],
                                 f"`{attribute}` 是 flag 属性的合法写法，不该报缺失")

    def test_httponly_really_missing_is_reported(self):
        """反向锚：真的没写 HttpOnly 时必须照旧报，否则上一条会被"永远不报"糊弄。"""
        _, report = self.analyze_headers("Set-Cookie: sid=abc; Secure; SameSite=Lax")
        self.assert_single(report, "cookie.missing-httponly", "medium")


# ===========================================================================
# 3.1 / 3.0-B.2-E4：SameSite 取值白名单
#
# 裁决：`strict` / `lax` / `none`（大小写不敏感）→ 不报；
# **其它值（含空值、Banana）→ 按"未设置"处理**，报 cookie.missing-samesite，
# 档位与缺失相同；rationale 必须写明双面事实：
#   无法识别的值会被浏览器忽略、等同未设置；现代浏览器默认 Lax，旧内核默认 None（可被 CSRF）。
#
# 为什么"非法值也要报"：我们对"完全不写"是报的，若"写了非法值"反而不报，
# 同一处境两种判法 —— 而且非法值的处境更差（作者以为设了）。
#
# 若将来决定"缺失也不报"，两条必须同时改 —— 所以这里把两者绑在同一条用例里。
# ===========================================================================
SAMESITE_SAFE = ("Strict", "Lax", "None", "strict", "lax", "none", "STRICT", "Lax ")
SAMESITE_UNSAFE = ("Banana", "", "Invalid", "Strictly")


class TestSameSiteWhitelist(BlackboxCase):
    """裁决 3.1：白名单之外一律按"未设置"处理。"""

    def report_with_cookie(self, cookie):
        document = make_document(response_headers=[HTML, cookie])
        return self.analyze(document, https_hint=True)

    def test_whitelisted_values_are_silent(self):
        for value in SAMESITE_SAFE:
            with self.subTest(samesite=value):
                report = self.report_with_cookie(
                    f"Set-Cookie: sid=abc; SameSite={value}; Secure")
                self.assert_absent(report, "cookie.missing-samesite")
                self.assertEqual(report.coverage.get("cookie.missing-samesite"), "clean",
                                 f"SameSite={value!r} 是合法取值，应记 clean（查过且没问题）")

    def test_unrecognized_values_are_reported_like_missing(self):
        missing_report = self.report_with_cookie("Set-Cookie: sid=abc; Secure")
        missing = self.for_rule(missing_report, "cookie.missing-samesite")
        self.assertEqual(len(missing), 1, "前置：完全缺失时必须报一条")
        for value in SAMESITE_UNSAFE:
            with self.subTest(samesite=value):
                report = self.report_with_cookie(
                    f"Set-Cookie: sid=abc; SameSite={value}; Secure")
                found = self.for_rule(report, "cookie.missing-samesite")
                self.assertEqual(len(found), 1,
                                 f"SameSite={value!r} 无法识别，必须按未设置处理并报出")
                self.assertEqual(found[0].severity, missing[0].severity,
                                 f"非法值的档位必须与缺失相同（{missing[0].severity}），"
                                 f"实际 {found[0].severity}")

    def test_unrecognized_rationale_states_both_facts(self):
        """rationale 必须同时说明：浏览器忽略该属性 + 旧内核默认 None 可被 CSRF。"""
        report = self.report_with_cookie("Set-Cookie: sid=abc; SameSite=Banana; Secure")
        finding = self.for_rule(report, "cookie.missing-samesite")[0]
        text = finding.rationale
        self.assertTrue(any(word in text for word in ("忽略", "无法识别", "等同")),
                        f"rationale 必须说明该值会被忽略/等同未设置，实际 {text!r}")
        self.assertTrue(any(word in text for word in ("Lax", "默认")),
                        f"rationale 必须说明浏览器默认策略，实际 {text!r}")
        self.assertTrue(any(word in text for word in ("CSRF", "跨站")),
                        f"rationale 必须说明后果（可被 CSRF / 跨站带 Cookie），实际 {text!r}")

    def test_missing_and_invalid_are_judged_consistently(self):
        """反向守卫：这两条必须同进退 —— 一条报另一条不报是不可接受的。"""
        missing_hits = len(self.for_rule(
            self.report_with_cookie("Set-Cookie: sid=abc; Secure"), "cookie.missing-samesite"))
        invalid_hits = len(self.for_rule(
            self.report_with_cookie("Set-Cookie: sid=abc; SameSite=Banana; Secure"),
            "cookie.missing-samesite"))
        self.assertEqual(missing_hits, invalid_hits,
                         f"缺失报 {missing_hits} 条、非法值报 {invalid_hits} 条 —— "
                         f"同一处境两种判法；要改必须两条一起改")


class TestWireCorpusXpdpNoneAndSamesite(RealCorpusCase):
    """定点：`X-Permitted: none` 必须不报；SameSite 非法值/空值必须报。

    前者的意义是**"等于关闭"也算合法值**（不报但要记 clean）；
    后者的意义是 `95dce27` 之后这两份语料从"静默"变成"有 finding"——
    **改判据时必须同步扫"依赖它的既有样本"**，否则一条用例会从"验正确"退化成"验不适用"。
    """

    def test_xpdp_none_is_clean(self):
        self.assert_clean("wire_xpdp-none.raw",
                          "header.cross-domain-policies-not-none",
                          "X-Permitted-Cross-Domain-Policies: none")

    def test_samesite_invalid_value_is_reported(self):
        finding = self.assert_branch("wire_cookie-samesite-invalid.raw",
                                     "cookie.missing-samesite", "low", "SameSite=Banana")
        self.assertIn("Banana", finding.rationale,
                      f"rationale 必须点名那个无法识别的取值，实际 {finding.rationale[:120]!r}")

    def test_samesite_empty_value_is_reported(self):
        finding = self.assert_branch("wire_cookie-samesite-empty.raw",
                                     "cookie.missing-samesite", "low", "SameSite=")
        self.assertTrue(any(word in finding.rationale for word in ("空", "未设置", "忽略")),
                        f"空值必须按「未设置」解释，实际 {finding.rationale[:120]!r}")
