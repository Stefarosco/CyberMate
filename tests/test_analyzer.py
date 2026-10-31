"""CyberMate 2.3 分析层单元测试（1 BOT 实现方自测）。

分层说明：
1. 数据模型：Finding / AnalysisReport 字段与导出形状（两个 BOT 共用接口）。
2. 排序与确定性：severity 降序 → rule_id 升序 → 生成顺序；两次分析完全相同。
3. 证据铁律：每条 finding 的 evidence 必须是输入文本的子串。
4. 规则开关：白名单 / "!" 排除 / 未知 ID。
5. https_hint 三态：True 报、False 不适用、None 进 skipped。
6. Cookie 解析与 8 条 Cookie 规则（逐条正反例）。
7. 响应头 11 条规则（逐条正反例）。
8. 请求侧 4 条规则（逐条正反例）。
9. 重复头策略、skipped 语义、渲染（markdown / dict）。
10. CLI：退出码、--json、--min-severity、--rules、--https、参数错。

运行：python -m unittest discover -s tests -q
"""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"
SAMPLE_FILE = PROJECT_ROOT / "data" / "sample_http.txt"

sys.path.insert(0, str(SRC_DIR))

import http_parser as hp      # noqa: E402
import analyzer as az         # noqa: E402


REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="


# ---------------------------------------------------------------------------
# 测试辅助
# ---------------------------------------------------------------------------
def make_doc(*, req_line="GET / HTTP/1.1", req_headers=(), req_body="",
             status="HTTP/1.1 200 OK", resp_headers=(), resp_body=""):
    """拼一份最小可用报文文本（LF 行尾，两段都可带正文）。"""
    lines = [REQUEST_MARKER, req_line]
    lines += [f"{name}: {value}" for name, value in req_headers]
    lines += [""]
    text = "\n".join(lines) + "\n" + req_body
    if req_body and not req_body.endswith("\n"):
        text += "\n"
    lines = [RESPONSE_MARKER, status]
    lines += [f"{name}: {value}" for name, value in resp_headers]
    lines += [""]
    return text + "\n".join(lines) + "\n" + resp_body


def exchange_of(text):
    return hp.parse_http_bytes(text.encode("latin-1"))


def analyze_text(text, **kwargs):
    return az.analyze(exchange_of(text), **kwargs)


def ids_of(report):
    return [finding.rule_id for finding in report.findings]


def load_sample(name):
    return (SAMPLES_DIR / name).read_bytes()


def sample_text(name):
    return load_sample(name).decode("latin-1")


def analyze_sample(name, **kwargs):
    return az.analyze(hp.parse_http_bytes(load_sample(name)), **kwargs)


def only(report, rule_id):
    return [finding for finding in report.findings if finding.rule_id == rule_id]


def skipped_reasons(report, rule_id):
    return [reason for rid, reason in report.skipped if rid == rule_id]


ALL_SAMPLES = sorted(path.name for path in SAMPLES_DIR.iterdir())


# ---------------------------------------------------------------------------
# 1. 数据模型
# ---------------------------------------------------------------------------
class TestFindingModel(unittest.TestCase):

    def test_finding_fields_exact(self):
        finding = az.Finding(
            rule_id="r", severity="info", category="cookie", title="t",
            evidence="e", where="response", header=None, rationale="w", refs=("x",),
        )
        self.assertEqual(
            [field for field in finding.__dataclass_fields__],
            ["rule_id", "severity", "category", "title", "evidence", "where",
             "header", "rationale", "refs"],
        )

    def test_finding_is_frozen(self):
        finding = az.Finding("r", "info", "cookie", "t", "e", "response", None, "w")
        with self.assertRaises(Exception):
            finding.rule_id = "other"

    def test_refs_defaults_to_empty_tuple(self):
        finding = az.Finding("r", "info", "cookie", "t", "e", "response", None, "w")
        self.assertEqual(finding.refs, ())

    def test_all_findings_carry_refs_and_severity(self):
        report = analyze_sample("cookie_session.txt")
        for finding in report.findings:
            with self.subTest(rule_id=finding.rule_id):
                self.assertIn(finding.severity, az.SEVERITY_ORDER)
                self.assertIn(finding.category, ("cookie", "response-header", "request"))
                self.assertIn(finding.where, ("request", "response"))
                self.assertTrue(finding.refs)

    def test_report_dataclass_fields(self):
        self.assertEqual(
            list(az.AnalysisReport.__dataclass_fields__),
            ["findings", "skipped", "counters"],
        )

    def test_report_to_dict_shape(self):
        payload = analyze_sample("cookie_session.txt").to_dict()
        self.assertEqual(set(payload), {"findings", "skipped", "counters"})
        self.assertIsInstance(payload["findings"], list)
        self.assertIsInstance(payload["skipped"], list)
        self.assertIsInstance(payload["counters"], dict)

    def test_report_to_dict_finding_keys(self):
        payload = analyze_sample("cookie_session.txt").to_dict()
        self.assertEqual(
            set(payload["findings"][0]),
            {"rule_id", "severity", "category", "title", "evidence", "where",
             "header", "rationale", "refs"},
        )

    def test_report_to_dict_is_json_serializable(self):
        payload = analyze_sample("cookie_session.txt").to_dict()
        self.assertIsInstance(json.dumps(payload, ensure_ascii=False), str)

    def test_skipped_entries_are_pairs(self):
        report = analyze_sample("cookie_session.txt")
        self.assertTrue(report.skipped)
        for entry in report.skipped:
            self.assertEqual(len(entry), 2)
            self.assertIsInstance(entry[0], str)
            self.assertIsInstance(entry[1], str)

    def test_counters_have_all_four_keys(self):
        counters = analyze_sample("clean.txt").counters
        self.assertEqual(set(counters), {"high", "medium", "low", "info"})

    def test_counters_sum_equals_findings(self):
        report = analyze_sample("cookie_prefix.txt")
        self.assertEqual(sum(report.counters.values()), len(report.findings))

    def test_counters_match_severity_distribution(self):
        report = analyze_sample("cookie_prefix.txt")
        for severity in az.SEVERITY_DISPLAY:
            expected = len([f for f in report.findings if f.severity == severity])
            self.assertEqual(report.counters[severity], expected)


# ---------------------------------------------------------------------------
# 2. 排序与确定性
# ---------------------------------------------------------------------------
class TestOrdering(unittest.TestCase):

    def test_severity_descending(self):
        report = analyze_sample("cookie_prefix.txt", https_hint=True)
        ranks = [az.SEVERITY_ORDER[finding.severity] for finding in report.findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_rule_id_ascending_within_severity(self):
        report = analyze_sample("cookie_prefix.txt", https_hint=True)
        for severity in az.SEVERITY_DISPLAY:
            group = [f.rule_id for f in report.findings if f.severity == severity]
            self.assertEqual(group, sorted(group))

    def test_same_rule_keeps_generation_order(self):
        report = analyze_sample("cookie_prefix.txt")
        httponly = [f.evidence for f in only(report, "cookie.missing-httponly")]
        self.assertEqual(len(httponly), 2)
        self.assertIn("__Host-sid", httponly[0])
        self.assertIn("__Secure-token", httponly[1])

    def test_two_runs_identical(self):
        first = analyze_sample("cookie_prefix.txt", https_hint=True).to_dict()
        second = analyze_sample("cookie_prefix.txt", https_hint=True).to_dict()
        self.assertEqual(first, second)

    def test_two_runs_identical_json(self):
        first = json.dumps(analyze_sample("request_side.txt").to_dict())
        second = json.dumps(analyze_sample("request_side.txt").to_dict())
        self.assertEqual(first, second)

    def test_order_stable_for_all_samples(self):
        for name in ALL_SAMPLES:
            with self.subTest(sample=name):
                first = [f.rule_id for f in analyze_sample(name, https_hint=True).findings]
                second = [f.rule_id for f in analyze_sample(name, https_hint=True).findings]
                self.assertEqual(first, second)

    def test_high_severity_first_for_domain_wide(self):
        report = analyze_sample("cookie_domain_wide.txt")
        self.assertEqual(report.findings[0].rule_id, "cookie.domain-too-wide")
        self.assertEqual(report.findings[0].severity, "high")

    def test_findings_never_duplicate_identical_tuples(self):
        report = analyze_sample("cookie_prefix.txt")
        triples = [(f.rule_id, f.evidence) for f in report.findings]
        self.assertEqual(len(triples), len(set(triples)))


# ---------------------------------------------------------------------------
# 3. 证据铁律（§6）
# ---------------------------------------------------------------------------
class TestEvidenceIronRule(unittest.TestCase):

    def test_every_finding_evidence_is_substring_all_samples(self):
        for name in ALL_SAMPLES:
            text = sample_text(name)
            for hint in (None, True, False):
                report = analyze_sample(name, https_hint=hint)
                for finding in report.findings:
                    with self.subTest(sample=name, hint=hint,
                                      rule_id=finding.rule_id):
                        self.assertIn(finding.evidence, text)

    def test_evidence_non_empty_everywhere(self):
        for name in ALL_SAMPLES:
            for finding in analyze_sample(name, https_hint=True).findings:
                with self.subTest(sample=name, rule_id=finding.rule_id):
                    self.assertTrue(finding.evidence.strip())

    def test_main_sample_evidence_is_substring(self):
        text = SAMPLE_FILE.read_bytes().decode("latin-1")
        report = az.analyze(hp.parse_http_file(SAMPLE_FILE), https_hint=True)
        for finding in report.findings:
            with self.subTest(rule_id=finding.rule_id):
                self.assertIn(finding.evidence, text)

    def test_missing_header_rules_use_start_line_as_evidence(self):
        report = analyze_text(
            make_doc(resp_headers=[("X-Content-Type-Options", "nosniff")])
        )
        finding = only(report, "header.missing-referrer-policy")[0]
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK")

    def test_header_rules_use_raw_header_line_when_present(self):
        report = analyze_text(
            make_doc(resp_headers=[("X-Content-Type-Options", "nosniff"),
                                   ("Server", "nginx/1.2.3")])
        )
        finding = only(report, "header.server-version-leak")[0]
        self.assertEqual(finding.evidence, "Server: nginx/1.2.3")

    def test_unlocatable_evidence_falls_back_to_skipped(self):
        """构造一个 evidence 必然找不到的场景：直接调用内部 emit。"""
        report = analyze_text(make_doc())
        ctx = az._Context(exchange_of(make_doc()), None, frozenset(az.RULE_IDS),
                          None)
        ctx.emit(
            "header.missing-nosniff", evidence="这句话不在报文里", where="response",
            rationale="测试用",
        )
        self.assertEqual(ctx._records, [])
        self.assertIn(("header.missing-nosniff", "证据无法在输入文本中定位"),
                      ctx.skipped)
        self.assertTrue(report is not None)


# ---------------------------------------------------------------------------
# 4. 规则开关
# ---------------------------------------------------------------------------
class TestRuleSelection(unittest.TestCase):

    def test_default_runs_all_rules(self):
        self.assertEqual(az.resolve_rules(None), frozenset(az.RULE_IDS))

    def test_rule_count_is_23(self):
        self.assertEqual(len(az.RULE_IDS), 23)
        self.assertEqual(len(set(az.RULE_IDS)), 23)

    def test_whitelist_only_keeps_listed(self):
        report = analyze_sample("cookie_session.txt",
                                rules=["cookie.missing-httponly"])
        self.assertEqual(set(ids_of(report)), {"cookie.missing-httponly"})

    def test_whitelist_skips_other_rules_entirely(self):
        report = analyze_text(make_doc(), rules=["cookie.missing-httponly"])
        self.assertEqual(
            {rule_id for rule_id, _ in report.skipped},
            {"cookie.missing-httponly"},
        )
        self.assertEqual(report.findings, [])

    def test_exclusion_prefix_keeps_rest(self):
        report = analyze_sample("cookie_session.txt",
                                rules=["!cookie.missing-httponly"])
        self.assertNotIn("cookie.missing-httponly", ids_of(report))
        self.assertIn("cookie.missing-secure", ids_of(report))

    def test_exclusion_only_list_still_runs_everything_else(self):
        enabled = az.resolve_rules(["!header.missing-referrer-policy"])
        self.assertEqual(len(enabled), len(az.RULE_IDS) - 1)

    def test_unknown_rule_raises(self):
        with self.assertRaises(ValueError):
            az.resolve_rules(["cookie.not-a-rule"])

    def test_unknown_exclusion_raises(self):
        with self.assertRaises(ValueError):
            az.resolve_rules(["!nope.nope"])

    def test_whitelist_and_exclusion_combined(self):
        enabled = az.resolve_rules(
            ["cookie.missing-secure", "cookie.missing-httponly",
             "!cookie.missing-httponly"]
        )
        self.assertEqual(enabled, frozenset({"cookie.missing-secure"}))

    def test_partial_group_enable_still_judges(self):
        """只开组内一条时，该组实现仍要跑（不能被整组跳过）。"""
        report = analyze_sample("cookie_session.txt",
                                rules=["cookie.missing-samesite"])
        self.assertEqual(ids_of(report), ["cookie.missing-samesite"])

    def test_partial_response_group_enable(self):
        report = analyze_sample("headers_missing.txt",
                                rules=["header.server-version-leak"])
        self.assertEqual(ids_of(report), ["header.server-version-leak"])

    def test_partial_request_group_enable(self):
        report = analyze_sample("request_side.txt",
                                rules=["request.duplicate-param"])
        self.assertEqual(ids_of(report), ["request.duplicate-param"])


# ---------------------------------------------------------------------------
# 5. https_hint 三态
# ---------------------------------------------------------------------------
class TestHttpsHint(unittest.TestCase):

    def test_none_puts_hsts_in_skipped(self):
        report = analyze_sample("headers_missing.txt", https_hint=None)
        self.assertIn("未知是否 HTTPS",
                      skipped_reasons(report, "header.missing-hsts"))
        self.assertNotIn("header.missing-hsts", ids_of(report))

    def test_true_reports_missing_hsts(self):
        report = analyze_sample("headers_missing.txt", https_hint=True)
        self.assertIn("header.missing-hsts", ids_of(report))

    def test_false_does_not_report_hsts(self):
        report = analyze_sample("headers_missing.txt", https_hint=False)
        self.assertNotIn("header.missing-hsts", ids_of(report))

    def test_false_records_not_applicable(self):
        report = analyze_sample("headers_missing.txt", https_hint=False)
        self.assertIn("明文 HTTP，HSTS 不适用",
                      skipped_reasons(report, "header.missing-hsts"))

    def test_hsts_present_is_not_reported_under_true(self):
        report = analyze_sample("clean.txt", https_hint=True)
        self.assertNotIn("header.missing-hsts", ids_of(report))

    def test_invalid_https_hint_raises(self):
        with self.assertRaises(ValueError):
            az.analyze(exchange_of(make_doc()), https_hint="yes")

    def test_cookie_over_http_only_when_false(self):
        self.assertIn("request.cookie-over-http",
                      ids_of(analyze_sample("request_side.txt", https_hint=False)))
        self.assertNotIn("request.cookie-over-http",
                         ids_of(analyze_sample("request_side.txt", https_hint=True)))

    def test_cookie_over_http_skipped_when_unknown(self):
        report = analyze_sample("request_side.txt", https_hint=None)
        self.assertIn("未知是否 HTTPS",
                      skipped_reasons(report, "request.cookie-over-http"))


# ---------------------------------------------------------------------------
# 6a. Cookie 解析
# ---------------------------------------------------------------------------
class TestCookieParsing(unittest.TestCase):

    def test_name_and_value(self):
        cookie = az.parse_set_cookie("Set-Cookie", " sid=abc; HttpOnly; Secure")
        self.assertEqual(cookie.name, "sid")
        self.assertEqual(cookie.value, "abc")
        self.assertFalse(cookie.malformed)

    def test_bare_attribute_has_none_value(self):
        cookie = az.parse_set_cookie("Set-Cookie", " sid=abc; HttpOnly")
        self.assertIn(("httponly", None), cookie.attributes)
        self.assertIsNone(cookie.get("httponly"))

    def test_attribute_with_value(self):
        cookie = az.parse_set_cookie("Set-Cookie", " a=1; Path=/; SameSite=None")
        self.assertEqual(cookie.get("path"), "/")
        self.assertEqual(cookie.get("samesite"), "None")

    def test_attribute_names_lowercased(self):
        cookie = az.parse_set_cookie("Set-Cookie", " a=1; HTTPONLY; SECURE")
        self.assertTrue(cookie.has("httponly"))
        self.assertTrue(cookie.has("secure"))

    def test_value_may_contain_equals(self):
        cookie = az.parse_set_cookie("Set-Cookie", " a=b=c; HttpOnly")
        self.assertEqual(cookie.value, "b=c")

    def test_empty_segments_ignored(self):
        cookie = az.parse_set_cookie("Set-Cookie", " a=1;;  ;Secure")
        self.assertTrue(cookie.has("secure"))

    def test_missing_equals_is_malformed(self):
        cookie = az.parse_set_cookie("Set-Cookie", " noequals")
        self.assertTrue(cookie.malformed)

    def test_empty_name_is_malformed(self):
        cookie = az.parse_set_cookie("Set-Cookie", " =1; Secure")
        self.assertTrue(cookie.malformed)

    def test_raw_line_preserves_spacing(self):
        cookie = az.parse_set_cookie("Set-Cookie", " a=1; Secure")
        self.assertEqual(cookie.raw_line, "Set-Cookie: a=1; Secure")

    def test_session_name_predicate(self):
        for name in ("PHPSESSID", "sid", "session", "mytoken", "AUTH", "jwt_x",
                     "login_id", "csrf_token"):
            with self.subTest(name=name):
                self.assertTrue(az.is_session_name(name))

    def test_non_session_names(self):
        for name in ("theme", "lang", "userid", "pref"):
            with self.subTest(name=name):
                self.assertFalse(az.is_session_name(name))


# ---------------------------------------------------------------------------
# 6b. Cookie 规则（逐条正反例）
# ---------------------------------------------------------------------------
class TestCookieRules(unittest.TestCase):

    def cookie_report(self, set_cookie_values, *, extra_response=(), **kwargs):
        headers = [("Set-Cookie", value) for value in set_cookie_values]
        headers += list(extra_response)
        return analyze_text(make_doc(resp_headers=headers), **kwargs)

    # cookie.missing-httponly
    def test_missing_httponly_fires(self):
        report = self.cookie_report([" sid=1; Secure; SameSite=Lax"])
        self.assertIn("cookie.missing-httponly", ids_of(report))

    def test_missing_httponly_present_does_not_fire(self):
        report = self.cookie_report([" sid=1; HttpOnly; Secure; SameSite=Lax"])
        self.assertNotIn("cookie.missing-httponly", ids_of(report))

    def test_missing_httponly_session_is_medium(self):
        report = self.cookie_report([" sid=1"])
        finding = only(report, "cookie.missing-httponly")[0]
        self.assertEqual(finding.severity, "medium")

    def test_missing_httponly_plain_cookie_is_low(self):
        report = self.cookie_report([" theme=dark"])
        finding = only(report, "cookie.missing-httponly")[0]
        self.assertEqual(finding.severity, "low")

    # cookie.missing-secure
    def test_missing_secure_fires(self):
        report = self.cookie_report([" sid=1; HttpOnly; SameSite=Lax"])
        self.assertIn("cookie.missing-secure", ids_of(report))

    def test_missing_secure_present_does_not_fire(self):
        report = self.cookie_report([" sid=1; HttpOnly; Secure; SameSite=Lax"])
        self.assertNotIn("cookie.missing-secure", ids_of(report))

    def test_missing_secure_plain_cookie_is_low(self):
        finding = only(self.cookie_report([" theme=dark"]), "cookie.missing-secure")[0]
        self.assertEqual(finding.severity, "low")

    # cookie.missing-samesite
    def test_missing_samesite_fires(self):
        report = self.cookie_report([" sid=1; HttpOnly; Secure"])
        self.assertIn("cookie.missing-samesite", ids_of(report))

    def test_missing_samesite_present_does_not_fire(self):
        report = self.cookie_report([" sid=1; HttpOnly; Secure; SameSite=Lax"])
        self.assertNotIn("cookie.missing-samesite", ids_of(report))

    def test_missing_samesite_is_low(self):
        finding = only(self.cookie_report([" sid=1"]), "cookie.missing-samesite")[0]
        self.assertEqual(finding.severity, "low")

    # cookie.samesite-none-without-secure
    def test_samesite_none_without_secure_fires(self):
        report = self.cookie_report([" sid=1; HttpOnly; SameSite=None"])
        self.assertIn("cookie.samesite-none-without-secure", ids_of(report))

    def test_samesite_none_value_case_insensitive(self):
        report = self.cookie_report([" sid=1; SameSite=none"])
        self.assertIn("cookie.samesite-none-without-secure", ids_of(report))

    def test_samesite_none_with_secure_does_not_fire(self):
        report = self.cookie_report([" sid=1; SameSite=None; Secure"])
        self.assertNotIn("cookie.samesite-none-without-secure", ids_of(report))

    # cookie.domain-too-wide
    def test_domain_single_label_fires_high(self):
        report = self.cookie_report([" a=1; Domain=com; Secure; HttpOnly; SameSite=Lax"])
        finding = only(report, "cookie.domain-too-wide")[0]
        self.assertEqual(finding.severity, "high")

    def test_domain_leading_dot_single_label_fires(self):
        report = self.cookie_report([" a=1; Domain=.com; Secure; HttpOnly; SameSite=Lax"])
        self.assertIn("cookie.domain-too-wide", ids_of(report))

    def test_domain_two_labels_does_not_fire(self):
        report = self.cookie_report(
            [" a=1; Domain=example.com; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.domain-too-wide", ids_of(report))

    def test_domain_localhost_goes_to_skipped(self):
        report = self.cookie_report([" a=1; Domain=localhost"])
        self.assertNotIn("cookie.domain-too-wide", ids_of(report))
        self.assertIn("Domain=localhost 本地场景不判定",
                      skipped_reasons(report, "cookie.domain-too-wide"))

    def test_domain_empty_goes_to_skipped(self):
        report = self.cookie_report([" a=1; Domain="])
        self.assertIn("Domain 值为空，无法判定",
                      skipped_reasons(report, "cookie.domain-too-wide"))

    # cookie.expires-too-long
    def test_max_age_over_one_year_fires(self):
        report = self.cookie_report(
            [" a=1; Max-Age=63072000; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertIn("cookie.expires-too-long", ids_of(report))

    def test_max_age_below_one_year_does_not_fire(self):
        report = self.cookie_report(
            [" a=1; Max-Age=3600; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.expires-too-long", ids_of(report))

    def test_max_age_boundary_is_not_over(self):
        report = self.cookie_report(
            [" a=1; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.expires-too-long", ids_of(report))

    def test_expires_long_fires(self):
        report = self.cookie_report(
            [" a=1; Expires=Wed, 09 Jun 2100 10:18:14 GMT; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertIn("cookie.expires-too-long", ids_of(report))

    def test_expires_near_does_not_fire(self):
        report = self.cookie_report(
            [" a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.expires-too-long", ids_of(report))

    def test_max_age_unparsable_skipped(self):
        report = self.cookie_report([" a=1; Max-Age=forever"])
        self.assertIn("Max-Age 不是整数，不判定",
                      skipped_reasons(report, "cookie.expires-too-long"))

    def test_expires_unparsable_skipped(self):
        report = self.cookie_report([" a=1; Expires=not-a-date"])
        self.assertIn("Expires 无法解析，不判定",
                      skipped_reasons(report, "cookie.expires-too-long"))

    # cookie.prefix-violation
    def test_secure_prefix_without_secure_fires(self):
        report = self.cookie_report([" __Secure-a=1; Path=/; HttpOnly; SameSite=Lax"])
        self.assertIn("cookie.prefix-violation", ids_of(report))

    def test_secure_prefix_with_secure_does_not_fire(self):
        report = self.cookie_report(
            [" __Secure-a=1; Secure; Path=/; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.prefix-violation", ids_of(report))

    def test_host_prefix_with_domain_fires(self):
        report = self.cookie_report(
            [" __Host-a=1; Secure; Path=/; Domain=example.com"]
        )
        self.assertIn("cookie.prefix-violation", ids_of(report))

    def test_host_prefix_without_path_slash_fires(self):
        report = self.cookie_report([" __Host-a=1; Secure; Path=/sub"])
        self.assertIn("cookie.prefix-violation", ids_of(report))

    def test_host_prefix_fully_valid_does_not_fire(self):
        report = self.cookie_report(
            [" __Host-a=1; Secure; Path=/; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.prefix-violation", ids_of(report))

    def test_prefix_violation_is_medium(self):
        finding = only(
            self.cookie_report([" __Secure-a=1"]), "cookie.prefix-violation"
        )[0]
        self.assertEqual(finding.severity, "medium")

    def test_no_prefix_no_violation(self):
        self.assertNotIn(
            "cookie.prefix-violation",
            ids_of(self.cookie_report([" a=1; Secure; HttpOnly; SameSite=Lax"])),
        )

    # cookie.session-cookie-on-auth
    def test_session_cookie_without_persistence_fires_info(self):
        report = self.cookie_report([" sid=1; Secure; HttpOnly; SameSite=Lax"])
        finding = only(report, "cookie.session-cookie-on-auth")[0]
        self.assertEqual(finding.severity, "info")

    def test_session_cookie_with_max_age_does_not_fire(self):
        report = self.cookie_report(
            [" sid=1; Max-Age=3600; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.session-cookie-on-auth", ids_of(report))

    def test_plain_cookie_without_persistence_does_not_fire(self):
        report = self.cookie_report([" theme=dark; Secure; HttpOnly; SameSite=Lax"])
        self.assertNotIn("cookie.session-cookie-on-auth", ids_of(report))

    # 多值 / 畸形
    def test_multiple_set_cookie_judged_independently(self):
        report = self.cookie_report([
            " sid=1; HttpOnly; Secure; SameSite=Lax",
            " theme=dark",
        ])
        httponly_evidence = [f.evidence for f in only(report, "cookie.missing-httponly")]
        self.assertEqual(len(httponly_evidence), 1)
        self.assertTrue(httponly_evidence[0].endswith("theme=dark"))

    def test_malformed_set_cookie_goes_to_skipped(self):
        report = self.cookie_report([" noequals"])
        self.assertIn("Set-Cookie 缺少 name=value，不猜",
                      skipped_reasons(report, "cookie.missing-httponly"))
        self.assertNotIn("cookie.missing-httponly", ids_of(report))

    def test_no_set_cookie_all_cookie_rules_skipped(self):
        report = analyze_text(make_doc())
        reasons = skipped_reasons(report, "cookie.missing-httponly")
        self.assertEqual(reasons, ["响应没有 Set-Cookie"])

    def test_cookie_category_is_cookie(self):
        report = self.cookie_report([" sid=1"])
        for finding in report.findings:
            if finding.rule_id.startswith("cookie."):
                self.assertEqual(finding.category, "cookie")


# ---------------------------------------------------------------------------
# 7. 响应头规则（逐条正反例）
# ---------------------------------------------------------------------------
class TestResponseHeaderRules(unittest.TestCase):

    GOOD = [
        ("Strict-Transport-Security", "max-age=63072000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
    ]

    def report_with(self, headers, **kwargs):
        return analyze_text(make_doc(resp_headers=list(headers)),
                            https_hint=True, **kwargs)

    def ids_with(self, headers, **kwargs):
        return set(ids_of(self.report_with(headers, **kwargs)))

    def test_baseline_good_headers_have_no_header_findings(self):
        found = {rule for rule in self.ids_with(self.GOOD)
                 if rule.startswith("header.")}
        self.assertEqual(found, set())

    def test_missing_hsts(self):
        headers = [("X-Content-Type-Options", "nosniff")]
        self.assertIn("header.missing-hsts", self.ids_with(headers))

    def test_hsts_short_max_age_fires(self):
        headers = [("Strict-Transport-Security", "max-age=300")]
        self.assertIn("header.hsts-short-max-age", self.ids_with(headers))

    def test_hsts_long_max_age_does_not_fire(self):
        headers = [("Strict-Transport-Security", "max-age=63072000")]
        self.assertNotIn("header.hsts-short-max-age", self.ids_with(headers))

    def test_hsts_max_age_boundary(self):
        headers = [("Strict-Transport-Security", "max-age=15552000")]
        self.assertNotIn("header.hsts-short-max-age", self.ids_with(headers))

    def test_hsts_without_max_age_skipped(self):
        headers = [("Strict-Transport-Security", "includeSubDomains")]
        report = self.report_with(headers)
        self.assertIn("HSTS 缺少可解析的 max-age",
                      skipped_reasons(report, "header.hsts-short-max-age"))

    def test_hsts_short_is_info(self):
        headers = [("Strict-Transport-Security", "max-age=60")]
        finding = only(self.report_with(headers), "header.hsts-short-max-age")[0]
        self.assertEqual(finding.severity, "info")

    def test_missing_nosniff(self):
        headers = [("X-Frame-Options", "DENY")]
        self.assertIn("header.missing-nosniff", self.ids_with(headers))

    def test_nosniff_wrong_value_fires(self):
        headers = [("X-Content-Type-Options", "sniff")]
        self.assertIn("header.missing-nosniff", self.ids_with(headers))

    def test_nosniff_case_insensitive(self):
        headers = [("X-Content-Type-Options", "NoSniff")]
        self.assertNotIn("header.missing-nosniff", self.ids_with(headers))

    def test_nosniff_multiple_tokens(self):
        headers = [("X-Content-Type-Options", "nosniff, nosniff")]
        self.assertNotIn("header.missing-nosniff", self.ids_with(headers))

    def test_missing_frame_options(self):
        headers = [("X-Content-Type-Options", "nosniff")]
        self.assertIn("header.missing-frame-options", self.ids_with(headers))

    def test_csp_frame_ancestors_satisfies_frame_protection(self):
        headers = [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")]
        self.assertNotIn("header.missing-frame-options", self.ids_with(headers))

    def test_empty_frame_options_counts_as_invalid(self):
        headers = [("X-Frame-Options", ""), ("X-Content-Type-Options", "nosniff")]
        report = self.report_with(headers)
        finding = only(report, "header.missing-frame-options")[0]
        self.assertEqual(finding.evidence.rstrip(), "X-Frame-Options:")
        self.assertIn("值为空", finding.rationale)

    def test_frame_options_present_does_not_fire(self):
        headers = [("X-Frame-Options", "SAMEORIGIN")]
        self.assertNotIn("header.missing-frame-options", self.ids_with(headers))

    def test_weak_csp_unsafe_inline(self):
        headers = [("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")]
        self.assertIn("header.weak-csp", self.ids_with(headers))

    def test_weak_csp_unsafe_eval(self):
        headers = [("Content-Security-Policy", "script-src 'unsafe-eval'")]
        self.assertIn("header.weak-csp", self.ids_with(headers))

    def test_weak_csp_standalone_star(self):
        headers = [("Content-Security-Policy", "default-src *")]
        self.assertIn("header.weak-csp", self.ids_with(headers))

    def test_csp_wildcard_subdomain_not_star(self):
        headers = [("Content-Security-Policy", "default-src *.example.com")]
        self.assertNotIn("header.weak-csp", self.ids_with(headers))

    def test_strong_csp_does_not_fire(self):
        headers = [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")]
        self.assertNotIn("header.weak-csp", self.ids_with(headers))

    def test_csp_missing_skipped(self):
        report = analyze_text(make_doc(), https_hint=True)
        self.assertIn("响应没有 Content-Security-Policy",
                      skipped_reasons(report, "header.weak-csp"))

    def test_cors_wildcard_with_credentials(self):
        headers = [("Access-Control-Allow-Origin", "*"),
                   ("Access-Control-Allow-Credentials", "true")]
        self.assertIn("header.cors-wildcard-with-credentials", self.ids_with(headers))

    def test_cors_wildcard_without_credentials_ok(self):
        headers = [("Access-Control-Allow-Origin", "*")]
        self.assertNotIn("header.cors-wildcard-with-credentials",
                         self.ids_with(headers))

    def test_cors_credentials_case_insensitive(self):
        headers = [("Access-Control-Allow-Origin", "*"),
                   ("Access-Control-Allow-Credentials", "TRUE")]
        self.assertIn("header.cors-wildcard-with-credentials", self.ids_with(headers))

    def test_cors_reflect_origin(self):
        text = make_doc(
            req_headers=[("Origin", "https://evil.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://evil.example"),
                          ("Access-Control-Allow-Credentials", "true")],
        )
        report = analyze_text(text)
        self.assertIn("header.cors-reflect-origin", ids_of(report))

    def test_cors_fixed_origin_does_not_fire(self):
        text = make_doc(
            req_headers=[("Origin", "https://a.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://b.example"),
                          ("Access-Control-Allow-Credentials", "true")],
        )
        self.assertNotIn("header.cors-reflect-origin", ids_of(analyze_text(text)))

    def test_cors_reflect_without_credentials_does_not_fire(self):
        text = make_doc(
            req_headers=[("Origin", "https://a.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://a.example")],
        )
        self.assertNotIn("header.cors-reflect-origin", ids_of(analyze_text(text)))

    def test_cors_no_origin_header_skipped(self):
        report = analyze_text(
            make_doc(resp_headers=[("Access-Control-Allow-Origin", "https://a.example")])
        )
        self.assertIn("请求无 Origin 头，无法判定反射",
                      skipped_reasons(report, "header.cors-reflect-origin"))

    def test_cors_null_origin(self):
        report = analyze_text(
            make_doc(resp_headers=[("Access-Control-Allow-Origin", "null")])
        )
        self.assertIn("header.cors-null-origin", ids_of(report))

    def test_cors_null_origin_is_medium(self):
        report = analyze_text(
            make_doc(resp_headers=[("Access-Control-Allow-Origin", "null")])
        )
        self.assertEqual(only(report, "header.cors-null-origin")[0].severity, "medium")

    def test_cors_absent_skipped(self):
        report = analyze_text(make_doc())
        self.assertIn("响应没有 Access-Control-Allow-Origin",
                      skipped_reasons(report, "header.cors-null-origin"))

    def test_server_version_leak(self):
        report = analyze_text(make_doc(resp_headers=[("Server", "Apache/2.4.1")]))
        self.assertIn("header.server-version-leak", ids_of(report))

    def test_powered_by_version_leak(self):
        report = analyze_text(make_doc(resp_headers=[("X-Powered-By", "PHP/7.4.3")]))
        self.assertIn("header.server-version-leak", ids_of(report))

    def test_server_without_version_does_not_fire(self):
        report = analyze_text(make_doc(resp_headers=[("Server", "nginx")]))
        self.assertNotIn("header.server-version-leak", ids_of(report))

    def test_missing_referrer_policy(self):
        self.assertIn("header.missing-referrer-policy",
                      self.ids_with([("X-Content-Type-Options", "nosniff")]))

    def test_referrer_policy_any_value_satisfies(self):
        self.assertNotIn("header.missing-referrer-policy",
                         self.ids_with([("Referrer-Policy", "unsafe-url")]))

    def test_cache_on_sensitive_with_set_cookie(self):
        headers = [("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Lax")]
        self.assertIn("header.cache-on-sensitive", self.ids_with(headers))

    def test_cache_on_sensitive_with_no_store_does_not_fire(self):
        headers = [("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Lax"),
                   ("Cache-Control", "no-store")]
        self.assertNotIn("header.cache-on-sensitive", self.ids_with(headers))

    def test_cache_on_sensitive_get_with_request_cookie(self):
        text = make_doc(req_headers=[("Cookie", "sid=1")])
        self.assertIn("header.cache-on-sensitive",
                      ids_of(analyze_text(text, https_hint=True)))

    def test_cache_on_sensitive_no_store_in_list(self):
        text = make_doc(
            req_headers=[("Cookie", "sid=1")],
            resp_headers=[("Cache-Control", "private, no-store")],
        )
        self.assertNotIn("header.cache-on-sensitive", ids_of(analyze_text(text)))

    def test_cache_on_sensitive_skipped_when_not_applicable(self):
        report = analyze_text(make_doc())
        self.assertIn("既无 Set-Cookie，也不是带 Cookie 的 GET",
                      skipped_reasons(report, "header.cache-on-sensitive"))

    def test_post_with_cookie_does_not_trigger_cache_rule(self):
        text = make_doc(req_line="POST /x HTTP/1.1", req_headers=[("Cookie", "sid=1")])
        self.assertNotIn("header.cache-on-sensitive", ids_of(analyze_text(text)))

    def test_header_findings_are_response_where(self):
        report = self.report_with([("Server", "nginx/1.2")])
        for finding in report.findings:
            if finding.category == "response-header":
                self.assertEqual(finding.where, "response")

    def test_duplicate_hsts_only_first_judged(self):
        headers = [("Strict-Transport-Security", "max-age=63072000"),
                   ("Strict-Transport-Security", "max-age=100")]
        report = self.report_with(headers)
        self.assertIn("重复头只判第一条",
                      skipped_reasons(report, "header.missing-hsts"))
        self.assertNotIn("header.hsts-short-max-age", ids_of(report))


# ---------------------------------------------------------------------------
# 8. 请求侧规则
# ---------------------------------------------------------------------------
class TestRequestRules(unittest.TestCase):

    def test_sensitive_param_in_url(self):
        text = make_doc(req_line="GET /p?sid=abc HTTP/1.1")
        report = analyze_text(text)
        self.assertIn("request.sensitive-param-in-url", ids_of(report))

    def test_sensitive_param_empty_value_does_not_fire(self):
        text = make_doc(req_line="GET /p?sid= HTTP/1.1")
        self.assertNotIn("request.sensitive-param-in-url", ids_of(analyze_text(text)))

    def test_sensitive_param_plain_key_does_not_fire(self):
        text = make_doc(req_line="GET /p?page=2 HTTP/1.1")
        self.assertNotIn("request.sensitive-param-in-url", ids_of(analyze_text(text)))

    def test_sensitive_param_is_medium(self):
        text = make_doc(req_line="GET /p?token=abc HTTP/1.1")
        finding = only(analyze_text(text), "request.sensitive-param-in-url")[0]
        self.assertEqual(finding.severity, "medium")

    def test_sensitive_param_evidence_is_param_pair(self):
        text = make_doc(req_line="GET /p?token=abc&x=1 HTTP/1.1")
        finding = only(analyze_text(text), "request.sensitive-param-in-url")[0]
        self.assertEqual(finding.evidence, "token=abc")

    def test_get_with_body(self):
        text = make_doc(req_headers=[("Content-Length", "3")], req_body="abc")
        report = analyze_text(text)
        self.assertIn("request.get-with-body", ids_of(report))

    def test_get_without_body_does_not_fire(self):
        self.assertNotIn("request.get-with-body", ids_of(analyze_text(make_doc())))

    def test_head_with_body_fires(self):
        text = make_doc(req_line="HEAD /x HTTP/1.1",
                        req_headers=[("Content-Length", "3")], req_body="abc")
        self.assertIn("request.get-with-body", ids_of(analyze_text(text)))

    def test_post_with_body_does_not_fire(self):
        text = make_doc(req_line="POST /x HTTP/1.1",
                        req_headers=[("Content-Length", "3")], req_body="abc")
        self.assertNotIn("request.get-with-body", ids_of(analyze_text(text)))

    def test_cookie_over_http(self):
        text = make_doc(req_headers=[("Cookie", "sid=1")])
        self.assertIn("request.cookie-over-http",
                      ids_of(analyze_text(text, https_hint=False)))

    def test_cookie_over_https_does_not_fire(self):
        text = make_doc(req_headers=[("Cookie", "sid=1")])
        self.assertNotIn("request.cookie-over-http",
                         ids_of(analyze_text(text, https_hint=True)))

    def test_duplicate_param(self):
        text = make_doc(req_line="GET /p?q=1&q=2 HTTP/1.1")
        self.assertIn("request.duplicate-param", ids_of(analyze_text(text)))

    def test_duplicate_param_same_value_does_not_fire(self):
        text = make_doc(req_line="GET /p?q=1&q=1 HTTP/1.1")
        self.assertNotIn("request.duplicate-param", ids_of(analyze_text(text)))

    def test_duplicate_param_evidence_is_query(self):
        text = make_doc(req_line="GET /p?q=1&q=2 HTTP/1.1")
        finding = only(analyze_text(text), "request.duplicate-param")[0]
        self.assertEqual(finding.evidence, "q=1&q=2")

    def test_request_findings_where_is_request(self):
        text = make_doc(req_line="GET /p?token=abc HTTP/1.1")
        for finding in analyze_text(text).findings:
            if finding.category == "request":
                self.assertEqual(finding.where, "request")

    def test_no_request_side_skipped_when_response_only(self):
        text = RESPONSE_MARKER + "\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n"
        report = az.analyze(hp.parse_http_bytes(text.encode("latin-1"),
                                                strict_markers=False))
        self.assertIn("无请求报文，无法判定",
                      skipped_reasons(report, "request.get-with-body"))


# ---------------------------------------------------------------------------
# 9. 渲染
# ---------------------------------------------------------------------------
class TestRendering(unittest.TestCase):

    def test_markdown_has_title_and_counts(self):
        markdown = analyze_sample("cookie_session.txt").to_markdown()
        self.assertIn("# CyberMate 分析报告", markdown)
        self.assertIn("信号总数", markdown)

    def test_markdown_lists_rule_ids(self):
        markdown = analyze_sample("cookie_session.txt").to_markdown()
        for rule_id in ids_of(analyze_sample("cookie_session.txt")):
            self.assertIn(rule_id, markdown)

    def test_markdown_lists_skipped(self):
        markdown = analyze_sample("cookie_session.txt").to_markdown()
        self.assertIn("跳过项", markdown)

    def test_markdown_no_findings_message(self):
        report = analyze_text(make_doc(resp_headers=[
            ("Strict-Transport-Security", "max-age=63072000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", "no-store"),
        ]), https_hint=True)
        self.assertIn("（无信号）", report.to_markdown())

    def test_markdown_ends_with_newline(self):
        self.assertTrue(analyze_sample("clean.txt").to_markdown().endswith("\n"))

    def test_markdown_contains_evidence(self):
        report = analyze_sample("cookie_session.txt")
        finding = report.findings[0]
        self.assertIn(finding.evidence, report.to_markdown())


# ---------------------------------------------------------------------------
# 10. CLI
# ---------------------------------------------------------------------------
class TestCli(unittest.TestCase):

    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = az.main(argv)
        return code, buffer.getvalue()

    def test_cli_default_exit_zero(self):
        code, output = self.run_cli([str(SAMPLE_FILE)])
        self.assertEqual(code, 0)
        self.assertIn("# CyberMate 分析报告", output)

    def test_cli_exit_zero_even_with_high_findings(self):
        code, _ = self.run_cli([str(SAMPLES_DIR / "cookie_domain_wide.txt")])
        self.assertEqual(code, 0)

    def test_cli_json_is_valid(self):
        code, output = self.run_cli([str(SAMPLE_FILE), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertIn("findings", payload)
        self.assertIn("counters", payload)

    def test_cli_json_findings_and_counters_consistent(self):
        code, output = self.run_cli([str(SAMPLE_FILE), "--json"])
        payload = json.loads(output)
        self.assertEqual(len(payload["findings"]), sum(payload["counters"].values()))

    def test_cli_json_evidence_substring(self):
        path = SAMPLES_DIR / "cookie_session.txt"
        code, output = self.run_cli([str(path), "--json"])
        payload = json.loads(output)
        text = path.read_bytes().decode("latin-1")
        for finding in payload["findings"]:
            self.assertIn(finding["evidence"], text)

    def test_cli_min_severity_filters(self):
        code, output = self.run_cli([str(SAMPLES_DIR / "cookie_session.txt"),
                                     "--json", "--min-severity", "medium"])
        payload = json.loads(output)
        for finding in payload["findings"]:
            self.assertIn(finding["severity"], ("medium", "high"))
        self.assertEqual(payload["counters"]["low"], 0)

    def test_cli_min_severity_info_keeps_all(self):
        _, full = self.run_cli([str(SAMPLES_DIR / "cookie_session.txt"), "--json"])
        _, filtered = self.run_cli([str(SAMPLES_DIR / "cookie_session.txt"),
                                    "--json", "--min-severity", "info"])
        self.assertEqual(json.loads(full)["findings"], json.loads(filtered)["findings"])

    def test_cli_rules_whitelist(self):
        code, output = self.run_cli([
            str(SAMPLES_DIR / "cookie_session.txt"), "--json",
            "--rules", "cookie.missing-secure",
        ])
        payload = json.loads(output)
        self.assertEqual({finding["rule_id"] for finding in payload["findings"]},
                         {"cookie.missing-secure"})

    def test_cli_rules_with_https(self):
        code, output = self.run_cli([
            str(SAMPLES_DIR / "headers_missing.txt"), "--json",
            "--rules", "cookie.missing-secure,header.missing-hsts", "--https", "yes",
        ])
        payload = json.loads(output)
        self.assertIn("header.missing-hsts",
                      {finding["rule_id"] for finding in payload["findings"]})

    def test_cli_https_unknown_skips_hsts(self):
        code, output = self.run_cli([str(SAMPLES_DIR / "headers_missing.txt"), "--json"])
        payload = json.loads(output)
        self.assertIn(["header.missing-hsts", "未知是否 HTTPS"], payload["skipped"])

    def test_cli_unknown_rule_exit_two(self):
        code, _ = self.run_cli([str(SAMPLE_FILE), "--rules", "nope.nope"])
        self.assertEqual(code, 2)

    def test_cli_missing_file_exit_two(self):
        code, _ = self.run_cli([str(PROJECT_ROOT / "data" / "nope_12345.txt")])
        self.assertEqual(code, 2)

    def test_cli_unparsable_file_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.txt"
            path.write_bytes(b"no markers here\n")
            code, _ = self.run_cli([str(path)])
        self.assertEqual(code, 2)

    def test_cli_min_severity_invalid_choice(self):
        with self.assertRaises(SystemExit) as ctx:
            az.main([str(SAMPLE_FILE), "--min-severity", "critical"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_cli_module_entry_point(self):
        result = subprocess.run(
            [sys.executable, "-m", "src.analyzer", "data/sample_http.txt"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CyberMate 分析报告", result.stdout)

    def test_cli_module_json_pipeline(self):
        result = subprocess.run(
            [sys.executable, "-m", "src.analyzer", "data/sample_http.txt", "--json"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIsInstance(payload["findings"], list)
        self.assertIsInstance(payload["counters"], dict)


# ---------------------------------------------------------------------------
# 11. 与解析层的契约（不改 http_parser）
# ---------------------------------------------------------------------------
class TestParserContract(unittest.TestCase):

    def test_analyzer_only_reads_public_parser_api(self):
        """分析层用到的解析层属性都必须存在于 HttpExchange / HttpMessage。"""
        exchange = hp.parse_http_bytes(make_doc().encode("latin-1"))
        for name in ("request", "response", "data", "encoding"):
            self.assertTrue(hasattr(exchange, name), name)
        for name in ("headers", "start_line", "body_kind", "target", "method"):
            self.assertTrue(hasattr(exchange.request, name), name)
        for name in ("get_all", "get_all_raw", "pairs"):
            self.assertTrue(hasattr(exchange.request.headers, name), name)

    def test_analyze_rejects_non_exchange(self):
        with self.assertRaises(TypeError):
            az.analyze({"method": "GET"})

    def test_analyze_accepts_file_parsed_exchange(self):
        report = az.analyze(hp.parse_http_file(SAMPLE_FILE))
        self.assertIsInstance(report, az.AnalysisReport)

    def test_all_rules_registered_have_specs(self):
        self.assertEqual(set(az.RULE_IDS), set(az.RULE_SPECS))

    def test_rules_sorted_registry_order_matches_groups(self):
        group_members = [member for members in az._GROUP_MEMBERS.values()
                         for member in members]
        self.assertEqual(sorted(group_members), sorted(az.RULE_IDS))


if __name__ == "__main__":
    unittest.main(verbosity=2)
