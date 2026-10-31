"""CyberMate 阶段 2.3 黑盒测试（2 BOT 独立编写）。

信息源：``docs/2.3-规格.md``（唯一）。写本文件时**没有**读 ``src/analyzer.py``。

不越界声明：
* 只 import 规格 §2 的公开接口 ``analyze`` / ``Finding`` / ``AnalysisReport``；
  不 import 分析器内部任何符号（规则表、私有函数、常量一律不碰）。
* 输入全部经 ``http_parser.parse_http_bytes`` 构造——这本身是规格 §2 规定的入参形状。
* 断言只写规格明文（rule_id / severity / evidence / skipped / 排序 / 幂等 / 过滤），
  规格没写的字段不猜。规格中"两种读法都成立"的条目，处理方式记在
  ``docs/2.3-审查报告.md`` 的歧义清单里，本文件对未定条目不做断言。

运行：``python -m unittest discover -s tests -q``
"""

import dataclasses
import json
import sys
import unittest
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
        document = make_document(
            response_headers=[
                "Set-Cookie: auth_token=t0k; Path=/; HttpOnly; SameSite=Lax",
            ],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-secure", "medium",
                           evidence_contains="auth_token=t0k")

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
    """§3.1 注：Domain 判据的三个边界（主管点名要的三条）。"""

    def test_single_label_domain_is_high(self):
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=com; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.domain-too-wide", "high",
                           evidence_contains="Domain=com")

    def test_leading_dot_two_labels_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=.example.com; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "cookie.domain-too-wide")

    def test_leading_dot_single_label_is_high(self):
        """去掉前导 . 后只剩一段 -> 仍算过宽。"""
        document = make_document(
            response_headers=["Set-Cookie: a=1; Domain=.com; Path=/"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.domain-too-wide", "high",
                           evidence_contains="Domain=.com")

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
# §3.2 响应头安全项（十一条）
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
        self.assertIn("未知是否 HTTPS", reason,
                      f"skipped 原因必须写「未知是否 HTTPS」，实际：{reason!r}")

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
        report = self._report("default-src *")
        self.assert_single(report, "header.weak-csp", "medium",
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

    def test_wildcard_with_credentials_is_high(self):
        document = make_document(
            response_headers=["Access-Control-Allow-Origin: *",
                              "Access-Control-Allow-Credentials: true"],
        )
        report = self.analyze(document, https_hint=True)
        finding = self.assert_single(
            report, "header.cors-wildcard-with-credentials", "high",
            evidence_contains="Access-Control-Allow-Origin: *")
        self.assertEqual(finding.category, "response-header")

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

    def test_reflection_without_credentials_is_silent(self):
        """§3.2：反射必须**同时**有 ACAC: true。"""
        document = make_document(
            request_headers=["Host: example.com", "Origin: https://evil.example"],
            response_headers=["Access-Control-Allow-Origin: https://evil.example"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cors-reflect-origin")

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
    """header.missing-referrer-policy。"""

    def test_missing_is_info(self):
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.missing-referrer-policy", "info")

    def test_present_is_silent(self):
        document = make_document(
            response_headers=["X-Content-Type-Options: nosniff",
                              "Referrer-Policy: no-referrer"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.missing-referrer-policy")


class TestCacheOnSensitive(BlackboxCase):
    """header.cache-on-sensitive：响应含 Set-Cookie 或带 cookie 的 GET，且缺 no-store。"""

    def test_set_cookie_without_no_store_is_low(self):
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; Secure; HttpOnly; SameSite=Lax"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cache-on-sensitive", "low",
                           evidence_contains="Set-Cookie: lang=zh")

    def test_no_store_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; Secure; HttpOnly; SameSite=Lax",
                              "Cache-Control: no-store"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_no_store_among_other_directives_is_silent(self):
        document = make_document(
            response_headers=["Set-Cookie: lang=zh; Path=/; Secure; HttpOnly; SameSite=Lax",
                              "Cache-Control: private, no-store"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_get_with_cookie_and_no_store_present_is_silent(self):
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Cache-Control: no-store"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_absent(report, "header.cache-on-sensitive")

    def test_get_with_cookie_without_no_store_is_low(self):
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=1"],
            response_headers=["Content-Type: text/html"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "header.cache-on-sensitive", "low")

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
    """§4.1 重复头只判第一条 + skipped；§4.4 畸形 Set-Cookie 进 skipped。"""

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
        self.assertIn("重复头只判第一条", self.any_skipped_reason(report),
                      f"skipped 必须记「重复头只判第一条」，实际：{report.skipped!r}")

    def test_malformed_set_cookie_is_skipped_not_guessed(self):
        document = make_document(response_headers=["Set-Cookie: novalue"])
        report = self.analyze(document, https_hint=True)
        self.assertTrue(report.skipped, "畸形的 name=value 必须进 skipped，不猜")
        self.assertEqual([f for f in report.findings if f.rule_id.startswith("cookie.")],
                         [], f"畸形 cookie 不该产生 cookie.* finding：{self.ids(report)}")

    def test_malformed_cookie_does_not_block_sibling_cookie(self):
        document = make_document(
            response_headers=["Set-Cookie: novalue", "Set-Cookie: lang=zh"],
        )
        report = self.analyze(document, https_hint=True)
        self.assert_single(report, "cookie.missing-httponly", "low",
                           evidence_contains="lang=zh")
        self.assertTrue(report.skipped)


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

    def test_cookie_over_http_is_info(self):
        document = make_document(
            request_line="GET /profile HTTP/1.1",
            request_headers=["Host: example.com", "Cookie: sid=abc"],
        )
        report = self.analyze(document, https_hint=False)
        finding = self.assert_single(report, "request.cookie-over-http", "info")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
