"""CyberMate 2.3 分析层测试（按 `docs/2.3-裁决.md` 整改后的语义）。

分层：
1. 数据模型：Finding（含 transaction）/ AnalysisReport（含 coverage）与导出形状。
2. 排序：severity 降序 → rule_id → evidence 偏移 → 事务 → 生成顺序；两次分析相同。
3. 证据铁律：evidence 必须是输入文本子串。
4. 覆盖率（F3）：每条规则各一个状态，skipped 只放「证据不足」。
5. 规则开关：None 全开 / [] 零 finding / 白名单 / "!" 排除 / 未知 ID 抛错。
6. https_hint 三态（含 False = 不适用，不进 skipped）。
7. F1 会话名两级 + F8 请求侧收窄。
8. Cookie 解析与 8 条规则（含 F4 Domain 降级、畸形 parse-error）。
9. 响应头规则（含 F5 Content-Type 分流、F6 CSP 分级、F7 跨站反射、F8 收窄；条数不写死）。
10. F2 逐事务分析。
11. 渲染与 CLI。

运行：python -m unittest discover -s tests -q
"""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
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
             status="HTTP/1.1 200 OK", resp_headers=(), resp_body="",
             extra_segments=()):
    """拼一份报文文本：可带请求/响应正文，也可追加额外 (方向, 块) 段。"""
    lines = [REQUEST_MARKER, req_line]
    lines += [f"{name}: {value}" for name, value in req_headers]
    lines += [""]
    text = "\n".join(lines) + "\n" + req_body
    if req_body and not req_body.endswith("\n"):
        text += "\n"
    lines = [RESPONSE_MARKER, status]
    lines += [f"{name}: {value}" for name, value in resp_headers]
    lines += [""]
    text += "\n".join(lines) + "\n" + resp_body
    for kind, block in extra_segments:
        marker = REQUEST_MARKER if kind == "request" else RESPONSE_MARKER
        if not text.endswith("\n"):
            text += "\n"
        text += marker + "\n" + block
    return text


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
            list(finding.__dataclass_fields__),
            ["rule_id", "severity", "category", "title", "evidence", "where",
             "header", "rationale", "refs", "transaction", "verified_by"],
        )
        # v1.5-C：`verified_by` 默认必须是 tool——只有 `--confirm` 命中的才叫 human。
        # 这条断言的作用是防止"默认值被改成 human"，那等于把工具发现说成人工确认。
        self.assertEqual(finding.verified_by, "tool")

    def test_transaction_defaults_to_zero(self):
        finding = az.Finding("r", "info", "cookie", "t", "e", "response", None, "w")
        self.assertEqual(finding.transaction, 0)

    def test_finding_is_frozen(self):
        finding = az.Finding("r", "info", "cookie", "t", "e", "response", None, "w")
        with self.assertRaises(Exception):
            finding.rule_id = "other"

    def test_refs_defaults_to_empty_tuple(self):
        finding = az.Finding("r", "info", "cookie", "t", "e", "response", None, "w")
        self.assertEqual(finding.refs, ())

    def test_report_dataclass_fields(self):
        self.assertEqual(
            list(az.AnalysisReport.__dataclass_fields__),
            ["findings", "skipped", "counters", "coverage", "message_warnings"],
        )

    def test_report_to_dict_keys(self):
        payload = analyze_sample("cookie_session.txt").to_dict()
        self.assertEqual(set(payload),
                         {"findings", "skipped", "counters", "coverage",
                          "message_warnings"})

    def test_report_to_dict_finding_keys(self):
        payload = analyze_sample("cookie_session.txt").to_dict()
        self.assertEqual(
            set(payload["findings"][0]),
            {"rule_id", "severity", "category", "title", "evidence", "where",
             "header", "rationale", "refs", "transaction"},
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

    def test_counters_have_all_four_keys(self):
        counters = analyze_sample("clean.txt").counters
        self.assertEqual(set(counters), {"high", "medium", "low", "info"})

    def test_counters_sum_equals_findings(self):
        report = analyze_sample("cookie_prefix.txt")
        self.assertEqual(sum(report.counters.values()), len(report.findings))

    def test_all_findings_carry_refs(self):
        for name in ALL_SAMPLES:
            for finding in analyze_sample(name, https_hint=True).findings:
                self.assertTrue(finding.refs, finding.rule_id)

    def test_where_values(self):
        for name in ALL_SAMPLES:
            for finding in analyze_sample(name, https_hint=True).findings:
                self.assertIn(finding.where, ("request", "response"))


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

    def test_evidence_offset_is_third_key(self):
        text = "AAAA BBBB CCCC"
        later = az.Finding("r.a", "info", "cookie", "t", "CCCC", "response", None, "w")
        earlier = az.Finding("r.a", "info", "cookie", "t", "AAAA", "response", None, "w")
        ordered = az._sort_findings([later, earlier], text)
        self.assertEqual([f.evidence for f in ordered], ["AAAA", "CCCC"])

    def test_transaction_is_fourth_key(self):
        text = "HTTP/1.1 200 OK"
        first = az.Finding("r.a", "info", "cookie", "t", text, "response", None, "w",
                           transaction=1)
        second = az.Finding("r.a", "info", "cookie", "t", text, "response", None, "w",
                            transaction=0)
        ordered = az._sort_findings([first, second], text)
        self.assertEqual([f.transaction for f in ordered], [0, 1])

    def test_first_offset_helper(self):
        self.assertEqual(az._first_offset("abcabc", "cab"), 2)
        self.assertEqual(az._first_offset("abc", "zzz"), 3)

    def test_two_runs_identical(self):
        first = analyze_sample("cookie_prefix.txt", https_hint=True).to_dict()
        second = analyze_sample("cookie_prefix.txt", https_hint=True).to_dict()
        self.assertEqual(first, second)

    def test_two_runs_identical_json(self):
        first = analyze_sample("request_side.txt").to_json()
        second = analyze_sample("request_side.txt").to_json()
        self.assertEqual(first, second)

    def test_order_stable_for_all_samples(self):
        for name in ALL_SAMPLES:
            with self.subTest(sample=name):
                first = [f.rule_id for f in analyze_sample(name, https_hint=True).findings]
                second = [f.rule_id for f in analyze_sample(name, https_hint=True).findings]
                self.assertEqual(first, second)

    def test_same_rule_and_different_transactions_keep_order(self):
        report = analyze_sample("cookie_session.txt")
        for rule_id in {f.rule_id for f in report.findings}:
            txns = [f.transaction for f in only(report, rule_id)]
            self.assertEqual(txns, sorted(txns))


# ---------------------------------------------------------------------------
# 3. 证据铁律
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
                self.assertTrue(finding.evidence.strip(), finding.rule_id)

    def test_main_sample_evidence_is_substring(self):
        text = SAMPLE_FILE.read_bytes().decode("latin-1")
        report = az.analyze(hp.parse_http_file(SAMPLE_FILE), https_hint=True)
        for finding in report.findings:
            self.assertIn(finding.evidence, text)

    def test_missing_header_rules_use_start_line(self):
        report = analyze_text(
            make_doc(resp_headers=[("X-Content-Type-Options", "nosniff")])
        )
        finding = only(report, "header.missing-referrer-policy")[0]
        self.assertEqual(finding.evidence, "HTTP/1.1 200 OK")

    def test_missing_header_rules_name_the_missing_header(self):
        report = analyze_text(
            make_doc(resp_headers=[("Content-Type", "text/html")]), https_hint=True
        )
        expected = {
            "header.missing-hsts": "Strict-Transport-Security",
            "header.missing-nosniff": "X-Content-Type-Options",
            "header.missing-frame-options": "X-Frame-Options",
            "header.missing-referrer-policy": "Referrer-Policy",
        }
        for rule_id, header_name in expected.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(only(report, rule_id)[0].header, header_name)
                self.assertIn("不存在", only(report, rule_id)[0].rationale)

    def test_header_rules_use_raw_header_line(self):
        report = analyze_text(
            make_doc(resp_headers=[("X-Content-Type-Options", "nosniff"),
                                   ("Server", "nginx/1.2.3")])
        )
        self.assertEqual(only(report, "header.server-version-leak")[0].evidence,
                         "Server: nginx/1.2.3")

    def test_unlocatable_evidence_falls_back_to_skipped(self):
        ctx = az._Context(exchange_of(make_doc()), None, frozenset(az.RULE_IDS),
                          az.DEFAULT_AS_OF)
        ctx.emit("header.missing-nosniff", evidence="不在报文里的内容",
                 where="response", rationale="测试")
        self.assertEqual(ctx._records, [])
        self.assertIn(("header.missing-nosniff", "证据无法在输入文本中定位"),
                      ctx.skipped)


# ---------------------------------------------------------------------------
# 4. 覆盖率（F3）
# ---------------------------------------------------------------------------
class TestCoverage(unittest.TestCase):

    def test_coverage_covers_all_rules(self):
        coverage = analyze_sample("clean.txt").coverage
        self.assertEqual(set(coverage), set(az.RULE_IDS))
        self.assertEqual(len(coverage), 34)

    def test_coverage_states_are_known(self):
        for name in ALL_SAMPLES:
            for state in analyze_sample(name, https_hint=True).coverage.values():
                self.assertIn(state, az.COVERAGE_STATES)

    def test_hit_state(self):
        coverage = analyze_sample("cookie_domain_wide.txt").coverage
        self.assertEqual(coverage["cookie.domain-too-wide"], "hit")

    def test_clean_state(self):
        coverage = analyze_sample("clean.txt").coverage
        self.assertEqual(coverage["header.missing-nosniff"], "clean")

    def test_skipped_state(self):
        coverage = analyze_sample("clean.txt").coverage
        self.assertEqual(coverage["request.cookie-over-http"], "skipped")

    def test_not_triggered_state(self):
        # 边界统一（第三批）：观测对象（ACAO 头）没出现 = not-triggered，
        # 与 cookie 无 Set-Cookie、CSP 无头同口径；not-applicable 留给"定义域排除"
        # （非 HTML / 无正文 / 明文）。
        coverage = analyze_sample("clean.txt").coverage
        self.assertEqual(coverage["header.cors-null-origin"], "not-triggered")

    def test_no_set_cookie_is_not_triggered_not_skipped(self):
        report = analyze_text(make_doc(), https_hint=True)
        self.assertEqual(report.skipped, [])
        for rule_id in az.RULE_IDS:
            if rule_id.startswith("cookie."):
                self.assertEqual(report.coverage[rule_id], "not-triggered")

    def test_no_request_is_not_applicable_not_skipped(self):
        text = RESPONSE_MARKER + "\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n"
        report = az.analyze(hp.parse_http_bytes(text.encode("latin-1"),
                                                strict_markers=False))
        self.assertEqual(skipped_reasons(report, "request.get-with-body"), [])
        self.assertEqual(report.coverage["request.get-with-body"], "not-applicable")

    def test_skipped_only_holds_evidence_shortage(self):
        allowed = {
            "传输方式未知",
            "重复头只判第一条",
            "Domain=localhost 本地场景不判定",
            "Domain 值为空，无法判定",
            "HSTS 缺少可解析的 max-age",
            "Max-Age 不是整数，不判定",
            "Expires 无法解析，不判定",
            "空 XFO，但 CSP frame-ancestors 已提供保护",
            "缺 Origin 或 Host 头，无法判定是否跨站",
            "Origin 或 Host 无法解析出主机名",
            "Set-Cookie 缺少 name=value，不猜",
            "证据无法在输入文本中定位",
        }
        for name in ALL_SAMPLES:
            for _, reason in analyze_sample(name, https_hint=True).skipped:
                self.assertIn(reason, allowed, name)

    def test_clean_sample_skipped_at_most_five(self):
        self.assertLessEqual(len(analyze_sample("clean.txt").skipped), 5)

    def test_coverage_narrowed_by_rules(self):
        coverage = analyze_sample("clean.txt", rules=["cookie.missing-secure"]).coverage
        self.assertEqual(set(coverage), {"cookie.missing-secure"})

    def test_coverage_marks_whitelisted_rule_clean_or_hit(self):
        coverage = analyze_sample("clean.txt", rules=["cookie.missing-secure"]).coverage
        self.assertIn(coverage["cookie.missing-secure"], ("clean", "hit"))


# ---------------------------------------------------------------------------
# 5. 规则开关
# ---------------------------------------------------------------------------
class TestRuleSelection(unittest.TestCase):

    def test_default_runs_all_rules(self):
        self.assertEqual(az.resolve_rules(None), frozenset(az.RULE_IDS))

    def test_rule_count_is_32(self):
        self.assertEqual(len(az.RULE_IDS), 34)
        self.assertEqual(len(set(az.RULE_IDS)), 34)

    def test_empty_whitelist_means_zero_findings(self):
        self.assertEqual(az.resolve_rules([]), frozenset())
        self.assertEqual(analyze_sample("cookie_session.txt", rules=[]).findings, [])

    def test_empty_whitelist_has_empty_coverage(self):
        self.assertEqual(analyze_sample("clean.txt", rules=[]).coverage, {})

    def test_whitelist_only_keeps_listed(self):
        report = analyze_sample("cookie_session.txt",
                                rules=["cookie.missing-httponly"])
        self.assertEqual(set(ids_of(report)), {"cookie.missing-httponly"})

    def test_exclusion_prefix_keeps_rest(self):
        report = analyze_sample("cookie_session.txt",
                                rules=["!cookie.missing-httponly"])
        self.assertNotIn("cookie.missing-httponly", ids_of(report))
        self.assertIn("cookie.missing-secure", ids_of(report))

    def test_exclusion_only_list_runs_everything_else(self):
        self.assertEqual(len(az.resolve_rules(["!header.missing-referrer-policy"])),
                         len(az.RULE_IDS) - 1)

    def test_unknown_rule_raises(self):
        with self.assertRaises(ValueError):
            az.resolve_rules(["cookie.not-a-rule"])

    def test_unknown_exclusion_raises(self):
        with self.assertRaises(ValueError):
            az.resolve_rules(["!nope.nope"])

    def test_whitelist_and_exclusion_combined(self):
        enabled = az.resolve_rules(["cookie.missing-secure",
                                    "cookie.missing-httponly",
                                    "!cookie.missing-httponly"])
        self.assertEqual(enabled, frozenset({"cookie.missing-secure"}))

    def test_partial_group_enable_still_judges(self):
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
# 6. https_hint 三态
# ---------------------------------------------------------------------------
class TestHttpsHint(unittest.TestCase):

    def test_none_puts_hsts_in_skipped(self):
        report = analyze_sample("headers_missing.txt", https_hint=None)
        self.assertTrue(any("传输方式未知" in reason
                            for reason in skipped_reasons(report, "header.missing-hsts")))
        self.assertNotIn("header.missing-hsts", ids_of(report))

    def test_true_reports_missing_hsts(self):
        self.assertIn("header.missing-hsts",
                      ids_of(analyze_sample("headers_missing.txt", https_hint=True)))

    def test_false_is_not_applicable_not_skipped(self):
        report = analyze_sample("headers_missing.txt", https_hint=False)
        self.assertNotIn("header.missing-hsts", ids_of(report))
        self.assertEqual(skipped_reasons(report, "header.missing-hsts"), [])
        self.assertEqual(report.coverage["header.missing-hsts"], "not-applicable")

    def test_hsts_present_is_clean_under_true(self):
        report = analyze_sample("clean.txt", https_hint=True)
        self.assertEqual(report.coverage["header.missing-hsts"], "clean")

    def test_invalid_https_hint_raises(self):
        with self.assertRaises(ValueError):
            az.analyze(exchange_of(make_doc()), https_hint="yes")

    def test_cookie_over_http_only_when_false(self):
        self.assertIn("request.cookie-over-http",
                      ids_of(analyze_sample("request_side.txt", https_hint=False)))

    def test_cookie_over_http_clean_when_true(self):
        report = analyze_sample("request_side.txt", https_hint=True)
        self.assertEqual(report.coverage["request.cookie-over-http"], "clean")

    def test_cookie_over_http_skipped_when_unknown(self):
        report = analyze_sample("request_side.txt", https_hint=None)
        # request.cookie-over-http 的 skip 原因没改（仍是「未知是否 HTTPS」）
        self.assertTrue(any("未知是否 HTTPS" in reason
                            for reason in skipped_reasons(report, "request.cookie-over-http")))

    def test_missing_secure_reported_on_plain_http(self):
        report = analyze_text(make_doc(resp_headers=[("Set-Cookie", " a=1")]),
                              https_hint=False)
        finding = only(report, "cookie.missing-secure")[0]
        self.assertIn("明文", finding.rationale)


# ---------------------------------------------------------------------------
# 7. F1 会话名两级
# ---------------------------------------------------------------------------
class TestSessionNameTiers(unittest.TestCase):

    def tier(self, name):
        return az.session_name_tier(name)

    def test_acceptance_cases_are_low(self):
        for name in ("sidebar", "author", "jwt_helper", "session_preference",
                     "machine_id"):
            with self.subTest(name=name):
                report = analyze_text(make_doc(resp_headers=[("Set-Cookie", f" {name}=1")]))
                finding = only(report, "cookie.missing-httponly")[0]
                self.assertEqual(finding.severity, "low")

    def test_acceptance_cases_are_medium(self):
        for name in ("sessionid", "PHPSESSID", "connect.sid"):
            with self.subTest(name=name):
                report = analyze_text(make_doc(resp_headers=[("Set-Cookie", f" {name}=1")]))
                finding = only(report, "cookie.missing-httponly")[0]
                self.assertEqual(finding.severity, "medium")

    def test_sidebar_is_not_a_session_name(self):
        self.assertEqual(self.tier("sidebar"), "plain")

    def test_author_is_not_a_session_name(self):
        self.assertEqual(self.tier("author"), "plain")

    def test_jwt_helper_is_segment_tier(self):
        self.assertEqual(self.tier("jwt_helper"), "segment")

    def test_session_preference_is_plain(self):
        self.assertEqual(self.tier("session_preference"), "plain")

    def test_explicit_names(self):
        for name in az.EXPLICIT_SESSION_NAMES:
            with self.subTest(name=name):
                self.assertEqual(self.tier(name), "explicit")

    def test_case_insensitive_explicit(self):
        self.assertEqual(self.tier("PhPsEsSiD"), "explicit")

    def test_segment_suffix_hit(self):
        self.assertEqual(self.tier("mysess"), "segment")
        self.assertEqual(self.tier("api_token"), "segment")
        self.assertEqual(self.tier("x-sid"), "segment")

    def test_camel_case_split(self):
        self.assertEqual(az.split_name_segments("userAuthToken"),
                         ("user", "auth", "token"))

    def test_dot_split(self):
        self.assertEqual(az.split_name_segments("connect.sid"),
                         ("connect", "sid"))

    def test_plain_names(self):
        for name in ("theme", "lang", "userid", "preference", "machine_id"):
            with self.subTest(name=name):
                self.assertEqual(self.tier(name), "plain")

    def test_is_explicit_helper(self):
        self.assertTrue(az.is_explicit_session_name("token"))
        self.assertFalse(az.is_explicit_session_name("mytoken"))

    def test_is_session_name_helper_covers_both_tiers(self):
        self.assertTrue(az.is_session_name("jwt_helper"))
        self.assertFalse(az.is_session_name("sidebar"))

    def test_sensitive_param_tiers(self):
        report = analyze_text(make_doc(req_line="GET /p?sid=a&jwt_helper=b HTTP/1.1"))
        found = {finding.evidence: finding.severity
                 for finding in only(report, "request.sensitive-param-in-url")}
        self.assertEqual(found["sid=a"], "medium")
        self.assertEqual(found["jwt_helper=b"], "low")

    def test_sensitive_param_plain_key_not_reported(self):
        report = analyze_text(make_doc(req_line="GET /p?sidebar=1 HTTP/1.1"))
        self.assertEqual(only(report, "request.sensitive-param-in-url"), [])


# ---------------------------------------------------------------------------
# 8a. Cookie 解析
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
        self.assertEqual(
            az.parse_set_cookie("Set-Cookie", " a=b=c; HttpOnly").value, "b=c"
        )

    def test_empty_segments_ignored(self):
        self.assertTrue(az.parse_set_cookie("Set-Cookie", " a=1;;  ;Secure").has("secure"))

    def test_missing_equals_is_malformed(self):
        self.assertTrue(az.parse_set_cookie("Set-Cookie", " noequals").malformed)

    def test_empty_name_is_malformed(self):
        self.assertTrue(az.parse_set_cookie("Set-Cookie", " =1; Secure").malformed)

    def test_raw_line_preserves_spacing(self):
        self.assertEqual(az.parse_set_cookie("Set-Cookie", " a=1; Secure").raw_line,
                         "Set-Cookie: a=1; Secure")


# ---------------------------------------------------------------------------
# 8b. Cookie 规则
# ---------------------------------------------------------------------------
class TestCookieRules(unittest.TestCase):

    def cookie_report(self, set_cookie_values, *, extra_response=(), **kwargs):
        headers = [("Set-Cookie", value) for value in set_cookie_values]
        headers += list(extra_response)
        return analyze_text(make_doc(resp_headers=headers), **kwargs)

    def test_missing_httponly_fires(self):
        report = self.cookie_report([" sid=1; Secure; SameSite=Lax"])
        self.assertIn("cookie.missing-httponly", ids_of(report))

    def test_missing_httponly_present_does_not_fire(self):
        report = self.cookie_report([" sid=1; HttpOnly; Secure; SameSite=Lax"])
        self.assertNotIn("cookie.missing-httponly", ids_of(report))

    def test_missing_httponly_explicit_name_is_medium(self):
        finding = only(self.cookie_report([" sid=1"]), "cookie.missing-httponly")[0]
        self.assertEqual(finding.severity, "medium")

    def test_missing_httponly_plain_cookie_is_low(self):
        finding = only(self.cookie_report([" theme=dark"]), "cookie.missing-httponly")[0]
        self.assertEqual(finding.severity, "low")

    def test_missing_secure_fires(self):
        self.assertIn("cookie.missing-secure",
                      ids_of(self.cookie_report([" sid=1; HttpOnly; SameSite=Lax"])))

    def test_missing_secure_present_does_not_fire(self):
        self.assertNotIn("cookie.missing-secure",
                         ids_of(self.cookie_report([" sid=1; HttpOnly; Secure; SameSite=Lax"])))

    def test_missing_samesite_fires(self):
        self.assertIn("cookie.missing-samesite",
                      ids_of(self.cookie_report([" sid=1; HttpOnly; Secure"])))

    def test_missing_samesite_present_does_not_fire(self):
        self.assertNotIn("cookie.missing-samesite",
                         ids_of(self.cookie_report([" sid=1; HttpOnly; Secure; SameSite=Lax"])))

    def test_samesite_none_without_secure_fires(self):
        self.assertIn("cookie.samesite-none-without-secure",
                      ids_of(self.cookie_report([" sid=1; HttpOnly; SameSite=None"])))

    def test_samesite_none_value_case_insensitive(self):
        self.assertIn("cookie.samesite-none-without-secure",
                      ids_of(self.cookie_report([" sid=1; SameSite=none"])))

    def test_samesite_none_with_secure_does_not_fire(self):
        self.assertNotIn("cookie.samesite-none-without-secure",
                         ids_of(self.cookie_report([" sid=1; SameSite=None; Secure"])))

    def test_domain_single_label_is_info(self):
        # X2（2.7.7）：公共后缀形态的 Cookie 会被浏览器直接丢弃 → 配置错误（功能失效），降 info
        report = self.cookie_report([" a=1; Domain=com; Secure; HttpOnly; SameSite=Lax"])
        finding = only(report, "cookie.domain-too-wide")[0]
        self.assertEqual(finding.severity, "info")
        self.assertIn("公共后缀表", finding.rationale)

    def test_domain_leading_dot_single_label_fires(self):
        report = self.cookie_report([" a=1; Domain=.com; Secure; HttpOnly; SameSite=Lax"])
        self.assertIn("cookie.domain-too-wide", ids_of(report))

    def test_domain_two_labels_does_not_fire(self):
        report = self.cookie_report(
            [" a=1; Domain=.example.com; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.domain-too-wide", ids_of(report))

    def test_domain_localhost_goes_to_skipped(self):
        report = self.cookie_report([" a=1; Domain=localhost"])
        self.assertNotIn("cookie.domain-too-wide", ids_of(report))
        self.assertIn("Domain=localhost 本地场景不判定",
                      skipped_reasons(report, "cookie.domain-too-wide"))
        self.assertEqual(report.coverage["cookie.domain-too-wide"], "skipped")

    def test_domain_empty_goes_to_skipped(self):
        report = self.cookie_report([" a=1; Domain="])
        self.assertIn("Domain 值为空，无法判定",
                      skipped_reasons(report, "cookie.domain-too-wide"))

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

    def test_expires_long_fires_against_fixed_as_of(self):
        report = self.cookie_report(
            [" a=1; Expires=Wed, 09 Jun 2100 10:18:14 GMT; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertIn("cookie.expires-too-long", ids_of(report))

    def test_expires_near_does_not_fire(self):
        report = self.cookie_report(
            [" a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.expires-too-long", ids_of(report))

    def test_expires_uses_fixed_base_not_wall_clock(self):
        """同一份输入换个 as_of 会变结论，但默认基准固定 → 跨天重跑不变。"""
        text = make_doc(resp_headers=[
            ("Set-Cookie", " a=1; Expires=Wed, 09 Jun 2027 10:18:14 GMT")
        ])
        first = ids_of(analyze_text(text))
        second = ids_of(analyze_text(text))
        self.assertEqual(first, second)
        self.assertIn("cookie.expires-too-long", first)

    def test_as_of_parameter_shifts_threshold(self):
        from datetime import datetime, timezone
        text = make_doc(resp_headers=[
            ("Set-Cookie", " a=1; Expires=Wed, 09 Jun 2027 10:18:14 GMT")
        ])
        report = analyze_text(text, as_of=datetime(2025, 1, 1, tzinfo=timezone.utc))
        self.assertIn("cookie.expires-too-long", ids_of(report))

    def test_max_age_unparsable_skipped(self):
        report = self.cookie_report([" a=1; Max-Age=forever"])
        self.assertIn("Max-Age 不是整数，不判定",
                      skipped_reasons(report, "cookie.expires-too-long"))

    def test_expires_unparsable_skipped(self):
        report = self.cookie_report([" a=1; Expires=not-a-date"])
        self.assertIn("Expires 无法解析，不判定",
                      skipped_reasons(report, "cookie.expires-too-long"))

    def test_secure_prefix_without_secure_fires(self):
        report = self.cookie_report([" __Secure-a=1; Path=/; HttpOnly; SameSite=Lax"])
        self.assertIn("cookie.prefix-violation", ids_of(report))

    def test_secure_prefix_with_secure_does_not_fire(self):
        report = self.cookie_report(
            [" __Secure-a=1; Secure; Path=/; HttpOnly; SameSite=Lax"]
        )
        self.assertNotIn("cookie.prefix-violation", ids_of(report))

    def test_host_prefix_with_domain_fires(self):
        report = self.cookie_report([" __Host-a=1; Secure; Path=/; Domain=example.com"])
        self.assertIn("cookie.prefix-violation", ids_of(report))

    def test_host_prefix_without_root_path_fires(self):
        report = self.cookie_report([" __Host-a=1; Secure; Path=/sub"])
        self.assertIn("cookie.prefix-violation", ids_of(report))

    def test_host_prefix_fully_valid_does_not_fire(self):
        report = self.cookie_report([" __Host-a=1; Secure; Path=/; HttpOnly; SameSite=Lax"])
        self.assertNotIn("cookie.prefix-violation", ids_of(report))

    def test_prefix_violation_is_medium(self):
        finding = only(self.cookie_report([" __Secure-a=1"]), "cookie.prefix-violation")[0]
        self.assertEqual(finding.severity, "medium")

    def test_session_cookie_without_persistence_fires_info(self):
        report = self.cookie_report([" sid=1; Secure; HttpOnly; SameSite=Lax"])
        self.assertEqual(only(report, "cookie.session-cookie-on-auth")[0].severity, "info")

    def test_session_cookie_with_max_age_does_not_fire(self):
        report = self.cookie_report([" sid=1; Max-Age=3600; Secure; HttpOnly; SameSite=Lax"])
        self.assertNotIn("cookie.session-cookie-on-auth", ids_of(report))

    def test_plain_cookie_does_not_fire_session_rule(self):
        report = self.cookie_report([" theme=dark; Secure; HttpOnly; SameSite=Lax"])
        self.assertNotIn("cookie.session-cookie-on-auth", ids_of(report))

    def test_multiple_set_cookie_judged_independently(self):
        report = self.cookie_report([
            " sid=1; HttpOnly; Secure; SameSite=Lax",
            " theme=dark",
        ])
        evidence = [f.evidence for f in only(report, "cookie.missing-httponly")]
        self.assertEqual(len(evidence), 1)
        self.assertTrue(evidence[0].endswith("theme=dark"))

    def test_malformed_set_cookie_single_parse_error_entry(self):
        report = self.cookie_report([" noequals", " alsobad"])
        entries = [entry for entry in report.skipped if entry[0] == "cookie.parse-error"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][1], "Set-Cookie 缺少 name=value，不猜")

    def test_malformed_cookie_marks_cookie_rules_skipped(self):
        # 3BOT-03：畸形 Set-Cookie = 「有判断条件、但解析失败」→ skipped。
        # 旧断言写 not-applicable，读者会读成「这份报文没机会判」，
        # 等于把「没判断」伪装成「不适用」——正是本批要消灭的读法。
        report = self.cookie_report([" noequals"])
        for rule_id in az.RULE_IDS:
            if rule_id.startswith("cookie."):
                self.assertEqual(report.coverage[rule_id], "skipped")

    def test_valid_and_malformed_mixed(self):
        report = self.cookie_report([" noequals", " theme=dark"])
        self.assertIn("cookie.missing-httponly", ids_of(report))
        self.assertEqual([entry[0] for entry in report.skipped if "parse" in entry[0]],
                         ["cookie.parse-error"])

    def test_no_set_cookie_no_skipped(self):
        # https_hint=True 时 HSTS 会出 finding，skipped 应为空
        self.assertEqual(analyze_text(make_doc(), https_hint=True).skipped, [])


# ---------------------------------------------------------------------------
# 9. 响应头规则
# ---------------------------------------------------------------------------
class TestResponseHeaderRules(unittest.TestCase):

    GOOD = [
        ("Strict-Transport-Security", "max-age=63072000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        # 2.6 新增的头：good 样本必须满足新规则，否则「无信号」类用例会被新规则打破
        ("X-XSS-Protection", "0"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        # 2.7 新增的头：good 样本必须满足新规则
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Embedder-Policy", "require-corp"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("X-Permitted-Cross-Domain-Policies", "none"),
    ]

    def report_with(self, headers, **kwargs):
        return analyze_text(make_doc(resp_headers=list(headers)),
                            https_hint=True, **kwargs)

    def ids_with(self, headers, **kwargs):
        return set(ids_of(self.report_with(headers, **kwargs)))

    def test_baseline_good_headers_have_no_header_findings(self):
        found = {rule for rule in self.ids_with(self.GOOD) if rule.startswith("header.")}
        self.assertEqual(found, set())

    def test_missing_hsts(self):
        self.assertIn("header.missing-hsts",
                      self.ids_with([("X-Content-Type-Options", "nosniff")]))

    def test_hsts_short_max_age_fires(self):
        self.assertIn("header.hsts-short-max-age",
                      self.ids_with([("Strict-Transport-Security", "max-age=300")]))

    def test_hsts_long_max_age_does_not_fire(self):
        self.assertNotIn("header.hsts-short-max-age",
                         self.ids_with([("Strict-Transport-Security", "max-age=63072000")]))

    def test_hsts_max_age_boundary(self):
        self.assertNotIn("header.hsts-short-max-age",
                         self.ids_with([("Strict-Transport-Security",
                                        "max-age=15552000")]))

    def test_hsts_without_max_age_skipped(self):
        report = self.report_with([("Strict-Transport-Security", "includeSubDomains")])
        self.assertIn("HSTS 缺少可解析的 max-age",
                      skipped_reasons(report, "header.hsts-short-max-age"))

    def test_hsts_short_is_info(self):
        finding = only(self.report_with([("Strict-Transport-Security", "max-age=60")]),
                       "header.hsts-short-max-age")[0]
        self.assertEqual(finding.severity, "info")

    def test_duplicate_hsts_skip_credited_to_value_rule(self):
        headers = [("Strict-Transport-Security", "max-age=63072000"),
                   ("Strict-Transport-Security", "max-age=100")]
        report = self.report_with(headers)
        self.assertIn("重复头只判第一条",
                      skipped_reasons(report, "header.hsts-short-max-age"))
        self.assertEqual(skipped_reasons(report, "header.missing-hsts"), [])
        self.assertNotIn("header.hsts-short-max-age", ids_of(report))

    def test_missing_nosniff(self):
        self.assertIn("header.missing-nosniff", self.ids_with([("X-Frame-Options", "DENY")]))

    def test_nosniff_wrong_value_fires(self):
        self.assertIn("header.missing-nosniff",
                      self.ids_with([("X-Content-Type-Options", "sniff")]))

    def test_nosniff_case_insensitive(self):
        self.assertNotIn("header.missing-nosniff",
                         self.ids_with([("X-Content-Type-Options", "NoSniff")]))

    def test_nosniff_multiple_tokens(self):
        self.assertNotIn("header.missing-nosniff",
                         self.ids_with([("X-Content-Type-Options", "nosniff, nosniff")]))

    # F5 Content-Type 分流
    def test_frame_options_html_is_medium(self):
        report = self.report_with([("Content-Type", "text/html")])
        self.assertEqual(only(report, "header.missing-frame-options")[0].severity,
                         "medium")

    def test_frame_options_xhtml_is_medium(self):
        report = self.report_with([("Content-Type", "application/xhtml+xml")])
        self.assertEqual(only(report, "header.missing-frame-options")[0].severity,
                         "medium")

    def test_frame_options_no_content_type_is_medium(self):
        report = self.report_with([])
        self.assertEqual(only(report, "header.missing-frame-options")[0].severity,
                         "medium")

    def test_frame_options_html_with_charset_is_medium(self):
        report = self.report_with([("Content-Type", "text/html; charset=utf-8")])
        self.assertEqual(only(report, "header.missing-frame-options")[0].severity,
                         "medium")

    def test_frame_options_json_is_info(self):
        report = self.report_with([("Content-Type", "application/json")])
        finding = only(report, "header.missing-frame-options")[0]
        self.assertEqual(finding.severity, "info")
        self.assertIn("非 HTML", finding.rationale)

    def test_frame_options_image_is_info(self):
        report = self.report_with([("Content-Type", "image/png")])
        self.assertEqual(only(report, "header.missing-frame-options")[0].severity,
                         "info")

    def test_frame_options_csp_frame_ancestors_satisfies(self):
        headers = [("Content-Type", "text/html"),
                   ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")]
        self.assertNotIn("header.missing-frame-options", self.ids_with(headers))

    def test_empty_frame_options_with_csp_is_clean(self):
        """2.7.9-Z2：有强制生效的 frame-ancestors → 只看它，XFO 一律忽略。

        改判说明：以前这里记 skipped（"空 XFO 但 CSP 兜底"）。Z2 之后
        XFO 在 enforced frame-ancestors 面前**根本不参与判定**，
        "跳过"这个词也就不成立——它是 clean（检查过、有保护）。
        """
        headers = [("Content-Type", "text/html"),
                   ("X-Frame-Options", ""),
                   ("Content-Security-Policy", "frame-ancestors 'none'")]
        report = self.report_with(headers)
        self.assertNotIn("header.missing-frame-options", ids_of(report))
        self.assertEqual(report.coverage.get("header.missing-frame-options"), "clean")
        self.assertNotIn("header.missing-frame-options",
                         [s.get("rule_id") for s in getattr(report, "skipped", [])])

    def test_empty_frame_options_without_csp_fires(self):
        """空 XFO 与 ALLOWALL 的读者动作相同（都该写 DENY/SAMEORIGIN），所以合并成"无效值"一支。

        断言断语义不断措辞：空值必须按"无保护"处理（hit），理由是"不是合法值/fail open"这一类。
        """
        report = self.report_with([("X-Frame-Options", "")])
        findings = only(report, "header.missing-frame-options")
        self.assertEqual(len(findings), 1, "空 X-Frame-Options 必须报")
        self.assertEqual(report.coverage.get("header.missing-frame-options"), "hit")
        self.assertTrue(
            any(word in findings[0].rationale
                for word in ("不是合法值", "无保护", "fail open", "值为空", "丢弃")),
            f"空值必须说明「等于没有帧保护」，实际 {findings[0].rationale!r}")

    def test_frame_options_present_does_not_fire(self):
        self.assertNotIn("header.missing-frame-options",
                         self.ids_with([("X-Frame-Options", "SAMEORIGIN")]))

    # F6 CSP 分级
    def test_weak_csp_script_src_is_medium(self):
        report = self.report_with([("Content-Security-Policy",
                                    "script-src 'self' 'unsafe-inline'")])
        self.assertEqual(only(report, "header.weak-csp")[0].severity, "medium")

    def test_weak_csp_default_src_star_is_medium(self):
        report = self.report_with([("Content-Security-Policy", "default-src *")])
        self.assertEqual(only(report, "header.csp-wildcard-allowlist")[0].severity, "medium")
        self.assertEqual(only(report, "header.weak-csp"), [])

    def test_weak_csp_object_src_eval_is_medium(self):
        report = self.report_with([("Content-Security-Policy",
                                    "object-src 'unsafe-eval'")])
        self.assertEqual(only(report, "header.weak-csp")[0].severity, "medium")

    def test_weak_csp_base_uri_star_is_medium(self):
        # 2.6：裸 * 只由 csp-wildcard-allowlist 管，且只限 default-src/script-src/object-src；
        # base-uri 里的 * 两条规则都不报（规格 §2.6-R3 的指令范围）
        report = self.report_with([("Content-Security-Policy", "base-uri *")])
        # 2.6.1-G1：R3 覆盖全部指令，base-uri 属高风险 → medium
        self.assertEqual(only(report, "header.csp-wildcard-allowlist")[0].severity, "medium")
        self.assertEqual(only(report, "header.weak-csp"), [])

    def test_weak_csp_img_src_inline_is_info(self):
        report = self.report_with([("Content-Security-Policy",
                                    "img-src 'unsafe-inline'")])
        finding = only(report, "header.weak-csp")[0]
        self.assertEqual(finding.severity, "info")
        self.assertIn("img-src", finding.rationale)

    def test_weak_csp_img_src_star_is_info(self):
        # 2.6：img-src 不在 R3 的三条指令里，且 weak-csp 不再把 * 当弱来源 → 两条都不报
        report = self.report_with([("Content-Security-Policy", "img-src *")])
        # 2.6.1-G1：R3 覆盖全部指令，img-src 非高风险 → info
        self.assertEqual(only(report, "header.csp-wildcard-allowlist")[0].severity, "info")
        self.assertEqual(only(report, "header.weak-csp"), [])

    def test_weak_csp_unquoted_keyword_recognized(self):
        report = self.report_with([("Content-Security-Policy",
                                    "script-src unsafe-inline")])
        self.assertEqual(only(report, "header.weak-csp")[0].severity, "medium")

    def test_weak_csp_keyword_is_case_insensitive(self):
        """P1-6（1.6.0）：CSP 关键字按 ASCII 不区分大小写 —— 真 Chrome 实测
        `'UNSAFE-INLINE'` 照样允许内联脚本。旧断言（`assertNotIn`）是"假干净"，
        等于替一个真实风险背书。
        """
        report = self.report_with([("Content-Security-Policy",
                                    "script-src 'UNSAFE-INLINE'")])
        self.assertIn("header.weak-csp", ids_of(report))
        # 反向锁：大写与混合写法的档位必须与小写一致
        for token in ("'unsafe-inline'", "'Unsafe-Inline'"):
            same = self.report_with([("Content-Security-Policy", f"script-src {token}")])
            self.assertIn("header.weak-csp", ids_of(same))

    def test_weak_csp_subdomain_wildcard_not_counted(self):
        report = self.report_with([("Content-Security-Policy",
                                    "default-src *.example.com")])
        self.assertNotIn("header.weak-csp", ids_of(report))

    def test_weak_csp_mixed_directives_picks_medium(self):
        report = self.report_with([("Content-Security-Policy",
                                    "img-src *; script-src 'unsafe-inline'")])
        finding = only(report, "header.weak-csp")[0]
        self.assertEqual(finding.severity, "medium")
        self.assertIn("script-src", finding.rationale)

    def test_strong_csp_does_not_fire(self):
        self.assertNotIn("header.weak-csp",
                         self.ids_with([("Content-Security-Policy",
                                         "default-src 'self'; frame-ancestors 'none'")]))

    def test_csp_absent_is_not_applicable(self):
        report = analyze_text(make_doc(), https_hint=True)
        self.assertEqual(skipped_reasons(report, "header.weak-csp"), [])
        self.assertEqual(report.coverage["header.weak-csp"], "not-triggered")

    # CORS
    def test_cors_wildcard_with_credentials(self):
        headers = [("Access-Control-Allow-Origin", "*"),
                   ("Access-Control-Allow-Credentials", "true")]
        self.assertIn("header.cors-wildcard-with-credentials", self.ids_with(headers))

    def test_cors_wildcard_without_credentials_ok(self):
        self.assertNotIn("header.cors-wildcard-with-credentials",
                         self.ids_with([("Access-Control-Allow-Origin", "*")]))

    def test_cors_credentials_case_insensitive(self):
        headers = [("Access-Control-Allow-Origin", "*"),
                   ("Access-Control-Allow-Credentials", "TRUE")]
        self.assertIn("header.cors-wildcard-with-credentials", self.ids_with(headers))

    def test_cors_reflect_cross_site_is_high(self):
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://evil.example"), ("Host", "shop.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://evil.example"),
                          ("Access-Control-Allow-Credentials", "true")],
        ))
        finding = only(report, "header.cors-reflect-origin")[0]
        self.assertEqual(finding.severity, "high")
        self.assertIn("跨站", finding.rationale)

    def test_cors_reflect_same_site_is_info(self):
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://shop.example"), ("Host", "shop.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://shop.example"),
                          ("Access-Control-Allow-Credentials", "true")],
        ))
        finding = only(report, "header.cors-reflect-origin")[0]
        self.assertEqual(finding.severity, "info")
        self.assertIn("同源", finding.rationale)

    def test_cors_reflect_port_ignored(self):
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://shop.example:443"),
                         ("Host", "shop.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://shop.example:443"),
                          ("Access-Control-Allow-Credentials", "true")],
        ))
        self.assertEqual(only(report, "header.cors-reflect-origin")[0].severity, "info")

    def test_cors_fixed_origin_does_not_fire(self):
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://a.example"), ("Host", "b.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://c.example"),
                          ("Access-Control-Allow-Credentials", "true")],
        ))
        self.assertNotIn("header.cors-reflect-origin", ids_of(report))

    def test_cors_reflect_without_credentials_fires_low(self):
        """P1-4（1.6.0）：反射任意来源但**不放凭据**不再是静默 —— 跨站时出 low。

        旧断言写的是 `assertNotIn`，那是把 coverage=clean 当正确：读者会理解成
        "检查过、没问题"，而事实是任何站点都能跨源读这份响应（只是不带 Cookie）。
        """
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://a.example"), ("Host", "b.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://a.example")],
        ))
        hits = [f for f in report.findings if f.rule_id == "header.cors-reflect-origin"]
        self.assertEqual(len(hits), 1, "跨站反射必须出一条信号")
        self.assertEqual(hits[0].severity, "low")
        # 反向锁：不许退回"完全静默"
        self.assertNotEqual(getattr(hits[0], "verdict", None), "ignore")

    def test_cors_reflect_same_origin_without_credentials_is_info(self):
        """同源反射自身单独看无跨站读取 → info（与跨站的 low 区分开）。"""
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://a.example"), ("Host", "a.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://a.example")],
        ))
        hits = [f for f in report.findings if f.rule_id == "header.cors-reflect-origin"]
        self.assertEqual([h.severity for h in hits], ["info"])

    def test_cors_missing_origin_skipped(self):
        report = analyze_text(make_doc(
            resp_headers=[("Access-Control-Allow-Origin", "https://a.example")],
        ))
        self.assertIn("缺 Origin 或 Host 头，无法判定是否跨站",
                      skipped_reasons(report, "header.cors-reflect-origin"))

    def test_cors_missing_host_skipped(self):
        report = analyze_text(make_doc(
            req_headers=[("Origin", "https://a.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://a.example")],
        ))
        self.assertIn("缺 Origin 或 Host 头，无法判定是否跨站",
                      skipped_reasons(report, "header.cors-reflect-origin"))

    def test_cors_null_origin_value_skipped(self):
        report = analyze_text(make_doc(
            req_headers=[("Origin", "null"), ("Host", "a.example")],
            resp_headers=[("Access-Control-Allow-Origin", "https://a.example")],
        ))
        self.assertIn("Origin 或 Host 无法解析出主机名",
                      skipped_reasons(report, "header.cors-reflect-origin"))

    def test_cors_null_origin_finding(self):
        report = analyze_text(make_doc(
            resp_headers=[("Access-Control-Allow-Origin", "null")]))
        self.assertEqual(only(report, "header.cors-null-origin")[0].severity, "medium")

    def test_cors_absent_is_not_triggered(self):
        report = analyze_text(make_doc())
        self.assertEqual(report.coverage["header.cors-null-origin"], "not-triggered")
        self.assertEqual(skipped_reasons(report, "header.cors-null-origin"), [])

    def test_host_parsing_helpers(self):
        self.assertEqual(az._host_of_origin("https://a.example:8443"), "a.example")
        self.assertEqual(az._host_of_origin("http://A.Example/x"), "a.example")
        self.assertIsNone(az._host_of_origin("null"))
        self.assertEqual(az._host_of_header("a.example:8080"), "a.example")
        self.assertEqual(az._host_of_header("[::1]:80"), "[::1]")

    # 其它响应头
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

    # F8 cache-on-sensitive
    def test_cache_on_sensitive_explicit_session_cookie(self):
        report = self.report_with([("Set-Cookie", " sid=1; Secure; HttpOnly; SameSite=Lax")])
        self.assertIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_plain_cookie_not_reported(self):
        report = self.report_with([("Set-Cookie", " theme=dark; Secure; HttpOnly; SameSite=Lax")])
        self.assertNotIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_body_keyword(self):
        report = analyze_text(make_doc(resp_body='{"password":"hunter2"}'))
        self.assertIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_body_keyword_case_insensitive(self):
        report = analyze_text(make_doc(resp_body='{"AccessToken":"x"}'))
        self.assertIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_no_keyword_no_cookie(self):
        report = analyze_text(make_doc(resp_body='{"id":1}'))
        self.assertNotIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_get_with_request_cookie_only_not_reported(self):
        report = analyze_text(make_doc(req_headers=[("Cookie", "theme=dark")]))
        self.assertNotIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_no_store_suppresses(self):
        report = self.report_with([
            ("Set-Cookie", " sid=1; Secure"),
            ("Cache-Control", "private, no-store"),
        ])
        self.assertNotIn("header.cache-on-sensitive", ids_of(report))

    def test_cache_on_sensitive_evidence_is_cookie_line(self):
        report = self.report_with([("Set-Cookie", " sid=1; Secure")])
        finding = only(report, "header.cache-on-sensitive")[0]
        self.assertEqual(finding.evidence, "Set-Cookie:  sid=1; Secure")

    def test_header_findings_where_is_response(self):
        for finding in self.report_with([("Server", "nginx/1.2")]).findings:
            if finding.category == "response-header":
                self.assertEqual(finding.where, "response")


# ---------------------------------------------------------------------------
# 10. 请求侧规则
# ---------------------------------------------------------------------------
class TestRequestRules(unittest.TestCase):

    def test_sensitive_param_explicit_is_medium(self):
        report = analyze_text(make_doc(req_line="GET /p?token=abc HTTP/1.1"))
        self.assertEqual(only(report, "request.sensitive-param-in-url")[0].severity,
                         "medium")

    def test_sensitive_param_segment_is_low(self):
        report = analyze_text(make_doc(req_line="GET /p?jwt_helper=abc HTTP/1.1"))
        self.assertEqual(only(report, "request.sensitive-param-in-url")[0].severity,
                         "low")

    def test_sensitive_param_empty_value_does_not_fire(self):
        report = analyze_text(make_doc(req_line="GET /p?sid= HTTP/1.1"))
        self.assertNotIn("request.sensitive-param-in-url", ids_of(report))

    def test_sensitive_param_plain_key_does_not_fire(self):
        report = analyze_text(make_doc(req_line="GET /p?page=2 HTTP/1.1"))
        self.assertNotIn("request.sensitive-param-in-url", ids_of(report))

    def test_sensitive_param_evidence_is_pair(self):
        report = analyze_text(make_doc(req_line="GET /p?token=abc&x=1 HTTP/1.1"))
        self.assertEqual(only(report, "request.sensitive-param-in-url")[0].evidence,
                         "token=abc")

    def test_get_with_body(self):
        text = make_doc(req_headers=[("Content-Length", "3")], req_body="abc")
        self.assertIn("request.get-with-body", ids_of(analyze_text(text)))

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
        report = analyze_text(make_doc(req_line="GET /p?q=1&q=2 HTTP/1.1"))
        self.assertIn("request.duplicate-param", ids_of(report))

    def test_duplicate_param_same_value_does_not_fire(self):
        report = analyze_text(make_doc(req_line="GET /p?q=1&q=1 HTTP/1.1"))
        self.assertNotIn("request.duplicate-param", ids_of(report))

    def test_duplicate_param_evidence_is_query(self):
        report = analyze_text(make_doc(req_line="GET /p?q=1&q=2 HTTP/1.1"))
        self.assertEqual(only(report, "request.duplicate-param")[0].evidence, "q=1&q=2")

    def test_request_findings_where_is_request(self):
        for finding in analyze_text(make_doc(req_line="GET /p?token=abc HTTP/1.1")).findings:
            if finding.category == "request":
                self.assertEqual(finding.where, "request")


# ---------------------------------------------------------------------------
# 11. F2 逐事务
# ---------------------------------------------------------------------------
class TestMultiTransaction(unittest.TestCase):

    def two_transaction_text(self, second_cookie=" token=xyz; Secure"):
        return (
            make_doc(resp_headers=[("Set-Cookie", " sid=1; Secure")])
            + "\n" + RESPONSE_MARKER
            + "\nHTTP/1.1 200 OK\nSet-Cookie:" + second_cookie + "\n\n"
        )

    def test_second_transaction_is_analyzed(self):
        report = analyze_text(self.two_transaction_text())
        transactions = {finding.transaction for finding in report.findings}
        self.assertEqual(transactions, {0, 1})

    def test_second_transaction_finding_has_index_one(self):
        report = analyze_text(self.two_transaction_text())
        findings = [f for f in report.findings if f.transaction == 1]
        self.assertTrue(findings)
        self.assertTrue(any("token=xyz" in f.evidence for f in findings))

    def test_first_transaction_finding_has_index_zero(self):
        report = analyze_text(self.two_transaction_text())
        findings = [f for f in report.findings if f.transaction == 0]
        self.assertTrue(any("sid=1" in f.evidence for f in findings))

    def test_transaction_field_in_to_dict(self):
        payload = analyze_text(self.two_transaction_text()).to_dict()
        self.assertIn("transaction", payload["findings"][0])
        self.assertEqual({item["transaction"] for item in payload["findings"]}, {0, 1})

    def test_single_transaction_all_zero(self):
        report = analyze_sample("cookie_session.txt")
        self.assertEqual({f.transaction for f in report.findings}, {0})

    def test_three_transactions(self):
        text = (
            make_doc(resp_headers=[("Set-Cookie", " sid=1")])
            + "\n" + RESPONSE_MARKER + "\nHTTP/1.1 200 OK\nSet-Cookie: sid=2\n\n"
            + RESPONSE_MARKER + "\nHTTP/1.1 200 OK\nSet-Cookie: sid=3\n\n"
        )
        report = analyze_text(text)
        self.assertEqual({f.transaction for f in report.findings}, {0, 1, 2})

    def test_each_transaction_counters_sum(self):
        report = analyze_text(self.two_transaction_text())
        self.assertEqual(sum(report.counters.values()), len(report.findings))

    def test_multi_transaction_markdown_mentions_transaction(self):
        report = analyze_text(self.two_transaction_text())
        self.assertIn("transaction:", report.to_markdown())


# ---------------------------------------------------------------------------
# 12. 渲染
# ---------------------------------------------------------------------------
class TestRendering(unittest.TestCase):

    def test_markdown_has_title_and_counts(self):
        markdown = analyze_sample("cookie_session.txt").to_markdown()
        self.assertIn("# CyberMate 分析报告", markdown)
        self.assertIn("信号总数", markdown)

    def test_markdown_has_coverage_line(self):
        self.assertIn("规则覆盖", analyze_sample("clean.txt").to_markdown())

    def test_markdown_lists_rule_ids(self):
        report = analyze_sample("cookie_session.txt")
        markdown = report.to_markdown()
        for rule_id in ids_of(report):
            self.assertIn(rule_id, markdown)

    def test_markdown_no_findings_message(self):
        report = analyze_text(make_doc(resp_headers=TestResponseHeaderRules.GOOD),
                              https_hint=True)
        self.assertIn("（无信号）", report.to_markdown())

    def test_markdown_ends_with_newline(self):
        self.assertTrue(analyze_sample("clean.txt").to_markdown().endswith("\n"))

    def test_markdown_contains_evidence(self):
        report = analyze_sample("cookie_session.txt")
        self.assertIn(report.findings[0].evidence, report.to_markdown())

    def test_json_is_parseable(self):
        payload = json.loads(analyze_sample("clean.txt").to_json())
        self.assertEqual(set(payload),
                         {"findings", "skipped", "counters", "coverage",
                          "message_warnings"})

    def test_json_coverage_is_object(self):
        payload = json.loads(analyze_sample("clean.txt").to_json())
        self.assertIsInstance(payload["coverage"], dict)
        self.assertEqual(len(payload["coverage"]), 34)

    def test_json_line_count_is_compact(self):
        self.assertLessEqual(len(analyze_sample("clean.txt").to_json().splitlines()), 60)

    def test_json_matches_dict(self):
        report = analyze_sample("clean.txt")
        self.assertEqual(json.loads(report.to_json()), report.to_dict())


# ---------------------------------------------------------------------------
# 13. CLI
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
        code, _ = self.run_cli([str(SAMPLES_DIR / "cors_reflect.txt")])
        self.assertEqual(code, 0)

    def test_cli_json_is_valid(self):
        code, output = self.run_cli([str(SAMPLE_FILE), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(set(payload),
                         {"findings", "skipped", "counters", "coverage",
                          "message_warnings"})

    def test_cli_json_findings_and_counters_consistent(self):
        payload = json.loads(self.run_cli([str(SAMPLE_FILE), "--json"])[1])
        self.assertEqual(len(payload["findings"]), sum(payload["counters"].values()))

    def test_cli_json_evidence_substring(self):
        path = SAMPLES_DIR / "cookie_session.txt"
        payload = json.loads(self.run_cli([str(path), "--json"])[1])
        text = path.read_bytes().decode("latin-1")
        for finding in payload["findings"]:
            self.assertIn(finding["evidence"], text)

    def test_cli_min_severity_filters(self):
        payload = json.loads(self.run_cli([
            str(SAMPLES_DIR / "cookie_session.txt"), "--json",
            "--min-severity", "medium",
        ])[1])
        for finding in payload["findings"]:
            self.assertIn(finding["severity"], ("medium", "high"))
        self.assertEqual(payload["counters"]["low"], 0)

    def test_cli_min_severity_keeps_coverage(self):
        payload = json.loads(self.run_cli([
            str(SAMPLES_DIR / "cookie_session.txt"), "--json",
            "--min-severity", "high",
        ])[1])
        self.assertEqual(len(payload["coverage"]), 34)

    def test_cli_rules_whitelist(self):
        payload = json.loads(self.run_cli([
            str(SAMPLES_DIR / "cookie_session.txt"), "--json",
            "--rules", "cookie.missing-secure",
        ])[1])
        self.assertEqual({item["rule_id"] for item in payload["findings"]},
                         {"cookie.missing-secure"})
        self.assertEqual(set(payload["coverage"]), {"cookie.missing-secure"})

    def test_cli_rules_with_https(self):
        payload = json.loads(self.run_cli([
            str(SAMPLES_DIR / "headers_missing.txt"), "--json",
            "--rules", "cookie.missing-secure,header.missing-hsts", "--https", "yes",
        ])[1])
        self.assertIn("header.missing-hsts",
                      {item["rule_id"] for item in payload["findings"]})

    def test_cli_https_unknown_skips_hsts(self):
        payload = json.loads(self.run_cli([
            str(SAMPLES_DIR / "headers_missing.txt"), "--json",
        ])[1])
        self.assertIn(["header.missing-hsts", "传输方式未知（https_hint=None），无法判断 HSTS 是否生效"], payload["skipped"])

    def test_cli_unknown_rule_exit_two(self):
        self.assertEqual(self.run_cli([str(SAMPLE_FILE), "--rules", "nope.nope"])[0], 2)

    def test_cli_missing_file_exit_two(self):
        self.assertEqual(
            self.run_cli([str(PROJECT_ROOT / "data" / "nope_12345.txt")])[0], 2)

    def test_cli_unparsable_file_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.txt"
            path.write_bytes(b"no markers here\n")
            self.assertEqual(self.run_cli([str(path)])[0], 2)

    def test_cli_min_severity_invalid_choice(self):
        with self.assertRaises(SystemExit) as ctx:
            az.main([str(SAMPLE_FILE), "--min-severity", "critical"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_cli_clean_sample_skipped_at_most_five(self):
        payload = json.loads(self.run_cli(
            [str(SAMPLES_DIR / "clean.txt"), "--json"])[1])
        self.assertLessEqual(len(payload["skipped"]), 5)

    def test_cli_clean_sample_json_line_budget(self):
        output = self.run_cli([str(SAMPLES_DIR / "clean.txt"), "--json"])[1]
        self.assertLessEqual(len(output.splitlines()), 60)

    def test_cli_module_entry_point(self):
        result = subprocess.run(
            [sys.executable, "-m", "src.analyzer", "data/sample_http.txt"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CyberMate 分析报告", result.stdout)

    def test_cli_module_json_pipeline(self):
        result = subprocess.run(
            [sys.executable, "-m", "src.analyzer", "data/sample_http.txt", "--json"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIn("coverage", payload)


# ---------------------------------------------------------------------------
# 14. 与解析层的契约
# ---------------------------------------------------------------------------
class TestParserContract(unittest.TestCase):

    def test_analyzer_only_reads_public_parser_api(self):
        exchange = hp.parse_http_bytes(make_doc().encode("latin-1"))
        for name in ("request", "response", "data", "encoding", "transactions"):
            self.assertTrue(hasattr(exchange, name), name)
        for name in ("headers", "start_line", "body_kind", "target", "method"):
            self.assertTrue(hasattr(exchange.request, name), name)
        for name in ("get_all", "get_all_raw", "pairs", "trailing_lines"):
            self.assertTrue(hasattr(exchange.request.headers, name), name)

    def test_analyze_rejects_non_exchange(self):
        with self.assertRaises(TypeError):
            az.analyze({"method": "GET"})

    def test_analyze_accepts_file_parsed_exchange(self):
        self.assertIsInstance(az.analyze(hp.parse_http_file(SAMPLE_FILE)),
                              az.AnalysisReport)

    def test_all_rules_registered_have_specs(self):
        self.assertEqual(set(az.RULE_IDS), set(az.RULE_SPECS))

    def test_group_members_cover_all_rules(self):
        members = [member for group in az._GROUP_MEMBERS.values() for member in group]
        self.assertEqual(sorted(members), sorted(az.RULE_IDS))

    def test_default_as_of_is_fixed(self):
        self.assertEqual(az.DEFAULT_AS_OF.year, 2026)
        self.assertIsNotNone(az.DEFAULT_AS_OF.tzinfo)

    def test_now_alias_still_accepted(self):
        from datetime import datetime, timezone
        report = analyze_text(make_doc(), now=datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertIsInstance(report, az.AnalysisReport)


# ---------------------------------------------------------------------------
# 15. 第二轮整改 R1：as_of 三型
# ---------------------------------------------------------------------------
class TestAsOfTypes(unittest.TestCase):
    """裁决 §E-R1：date / 朴素 datetime / aware datetime 三型都收，同值同结果。"""

    DOC = make_doc(resp_headers=[
        ("Set-Cookie", " a=1; Expires=Wed, 09 Jun 2027 10:18:14 GMT")
    ])

    def expires_ids(self, **kwargs):
        return ids_of(analyze_text(self.DOC, **kwargs))

    def test_date_accepted(self):
        self.assertIsInstance(
            analyze_text(self.DOC, as_of=date(2031, 1, 1)), az.AnalysisReport
        )

    def test_naive_datetime_accepted(self):
        self.assertIsInstance(
            analyze_text(self.DOC, as_of=datetime(2031, 1, 1)), az.AnalysisReport
        )

    def test_aware_datetime_accepted(self):
        self.assertIsInstance(
            analyze_text(self.DOC, as_of=datetime(2031, 1, 1, tzinfo=timezone.utc)),
            az.AnalysisReport,
        )

    def test_three_types_same_result(self):
        results = [
            analyze_text(self.DOC, as_of=value).to_dict()
            for value in (
                date(2031, 1, 1),
                datetime(2031, 1, 1),
                datetime(2031, 1, 1, tzinfo=timezone.utc),
            )
        ]
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[1], results[2])

    def test_date_and_datetime_same_instant_equivalent(self):
        by_date = self.expires_ids(as_of=date(2031, 1, 1))
        by_datetime = self.expires_ids(as_of=datetime(2031, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(by_date, by_datetime)

    def test_timezone_offset_equivalent_instant(self):
        east8 = timezone(timedelta(hours=8))
        by_offset = self.expires_ids(as_of=datetime(2031, 1, 1, 8, tzinfo=east8))
        by_utc = self.expires_ids(as_of=datetime(2031, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(by_offset, by_utc)

    def test_normalize_date(self):
        self.assertEqual(az.normalize_as_of(date(2031, 5, 6)),
                         datetime(2031, 5, 6, tzinfo=timezone.utc))

    def test_normalize_naive_becomes_utc(self):
        normalized = az.normalize_as_of(datetime(2031, 5, 6, 12, 30))
        self.assertIsNotNone(normalized.tzinfo)
        self.assertEqual(normalized.utcoffset(), timedelta(0))
        self.assertEqual(normalized.hour, 12)

    def test_normalize_aware_passthrough(self):
        value = datetime(2031, 5, 6, tzinfo=timezone.utc)
        self.assertIs(az.normalize_as_of(value), value)

    def test_normalize_none_raises(self):
        # 裁决 §E-R1：None 属非法类型；「没传 as_of」由哨兵另外处理
        with self.assertRaises(TypeError):
            az.normalize_as_of(None)

    def test_omitting_as_of_uses_default(self):
        report = analyze_text(self.DOC)
        self.assertIn("cookie.expires-too-long", ids_of(report))

    def test_explicit_none_raises(self):
        with self.assertRaises(TypeError):
            analyze_text(self.DOC, as_of=None)

    def test_string_raises_type_error(self):
        with self.assertRaises(TypeError):
            analyze_text(self.DOC, as_of="2031-01-01")

    def test_int_raises_type_error(self):
        with self.assertRaises(TypeError):
            analyze_text(self.DOC, as_of=20310101)

    def test_list_raises_type_error(self):
        with self.assertRaises(TypeError):
            analyze_text(self.DOC, as_of=[2031, 1, 1])

    def test_error_message_lists_accepted_types(self):
        with self.assertRaises(TypeError) as ctx:
            az.normalize_as_of("2031-01-01")
        message = str(ctx.exception)
        self.assertIn("datetime.date", message)
        self.assertIn("datetime.datetime", message)

    def test_as_of_shifts_expiry_threshold(self):
        self.assertIn("cookie.expires-too-long", self.expires_ids())
        self.assertNotIn("cookie.expires-too-long", self.expires_ids(as_of=date(2031, 1, 1)))

    def test_now_alias_is_normalized_too(self):
        report = analyze_text(self.DOC, now=datetime(2031, 1, 1))
        self.assertNotIn("cookie.expires-too-long", ids_of(report))

    def test_as_of_wins_over_now(self):
        report = analyze_text(self.DOC, as_of=date(2031, 1, 1),
                              now=datetime(2031, 1, 1))
        self.assertNotIn("cookie.expires-too-long", ids_of(report))


# ---------------------------------------------------------------------------
# 16. 第二轮整改 R3：带 Cookie 的 GET 未禁缓存（info）
# ---------------------------------------------------------------------------
class TestCacheOnSensitiveGetTrigger(unittest.TestCase):
    """裁决 §E-R3：恢复 GET+Cookie 触发，压到 info，与显式 Cookie 的 low 并存。"""

    BODY = '{"id":1}'

    def doc(self, *, cookie="sid=1", body=None, headers=(), method="GET"):
        request_headers = [("Cookie", cookie)] if cookie else []
        needle = "Cookie: " + cookie if cookie else ""
        _ = needle
        return make_doc(
            req_line=f"{method} /profile HTTP/1.1",
            req_headers=request_headers,
            resp_headers=list(headers),
            resp_body=self.BODY if body is None else body,
        )

    def findings(self, text):
        return [f for f in analyze_text(text).findings
                if f.rule_id == "header.cache-on-sensitive"]

    def test_get_with_cookie_and_body_reports_info(self):
        found = self.findings(self.doc())
        self.assertEqual([f.severity for f in found], ["info"])

    def test_rationale_mentions_authenticated_get(self):
        self.assertIn("带会话类 Cookie", self.findings(self.doc())[0].rationale)

    def test_evidence_is_request_cookie_line(self):
        self.assertEqual(self.findings(self.doc())[0].evidence, "Cookie: sid=1")

    def test_where_matches_evidence_side(self):
        """裁决 §E-S1：where = evidence 的来源侧（这里是请求）。"""
        self.assertEqual(self.findings(self.doc())[0].where, "request")

    def test_rationale_keeps_judgment_target(self):
        rationale = self.findings(self.doc())[0].rationale
        self.assertIn("判定针对响应缺 Cache-Control: no-store", rationale)
        self.assertIn("证据取自请求的 Cookie 行", rationale)

    def test_no_body_does_not_report(self):
        self.assertEqual(self.findings(self.doc(body="")), [])

    def test_no_store_suppresses(self):
        self.assertEqual(self.findings(self.doc(headers=[("Cache-Control", "no-store")])), [])

    def test_post_does_not_trigger(self):
        self.assertEqual(self.findings(self.doc(method="POST")), [])

    def test_head_does_not_trigger(self):
        self.assertEqual(self.findings(self.doc(method="HEAD")), [])

    def test_no_cookie_does_not_trigger(self):
        self.assertEqual(self.findings(self.doc(cookie=None)), [])

    def test_coexists_with_explicit_cookie_low(self):
        text = self.doc(headers=[("Set-Cookie", "sid=2; Secure")])
        severities = sorted(f.severity for f in self.findings(text))
        self.assertEqual(severities, ["info", "low"])

    def test_coverage_marks_hit(self):
        self.assertEqual(analyze_text(self.doc()).coverage["header.cache-on-sensitive"],
                         "hit")

    def test_coverage_marks_clean_without_trigger(self):
        self.assertEqual(analyze_text(self.doc(body="")).coverage["header.cache-on-sensitive"],
                         "clean")

    def test_body_via_trailing_lines_counts(self):
        text = self.doc()
        self.assertTrue(hp.parse_http_bytes(text.encode("latin-1"))
                        .response.raw_body_bytes)
        self.assertTrue(self.findings(text))

    def test_body_via_content_length_counts(self):
        text = make_doc(
            req_headers=[("Cookie", "sid=1")],
            resp_headers=[("Content-Length", "7")],
            resp_body='{"id":1}',
        )
        self.assertEqual([f.severity for f in self.findings(text)], ["info"])

    def test_sample_with_no_store_is_clean(self):
        report = analyze_sample("clean.txt")
        self.assertNotIn("header.cache-on-sensitive", ids_of(report))


# ---------------------------------------------------------------------------
# 17. 第二轮整改 R4：会话名三档（多词命中 → medium）
# ---------------------------------------------------------------------------
class TestSessionNameMultiTier(unittest.TestCase):
    """裁决 §E-R4：显式名单 / 段名命中 ≥2 词 → medium；1 词 / 未命中 → low。"""

    def severity_for(self, name):
        report = analyze_text(make_doc(resp_headers=[("Set-Cookie", f" {name}=1")]))
        return only(report, "cookie.missing-httponly")[0].severity

    def test_auth_token_is_medium(self):
        self.assertEqual(self.severity_for("auth_token"), "medium")

    def test_session_token_is_medium(self):
        self.assertEqual(self.severity_for("session_token"), "medium")

    def test_id_token_is_medium(self):
        self.assertEqual(self.severity_for("id_token"), "medium")

    def test_bearer_token_is_medium(self):
        self.assertEqual(self.severity_for("bearer_token"), "medium")

    def test_xsrf_token_is_medium(self):
        self.assertEqual(self.severity_for("xsrf-token"), "medium")

    def test_sid_token_is_medium(self):
        self.assertEqual(self.severity_for("sid_token"), "medium")

    def test_multi_word_names_are_medium(self):
        for name in ("jwt_token", "auth_sid", "csrf_login", "sess_token"):
            with self.subTest(name=name):
                self.assertEqual(az.session_name_tier(name), "multi")
                self.assertEqual(self.severity_for(name), "medium")

    def test_single_word_hit_is_low(self):
        self.assertEqual(az.session_name_tier("jwt_helper"), "segment")
        self.assertEqual(self.severity_for("jwt_helper"), "low")

    def test_session_preference_is_low(self):
        self.assertEqual(self.severity_for("session_preference"), "low")

    def test_sidebar_author_machine_id_are_low(self):
        for name in ("sidebar", "author", "machine_id"):
            with self.subTest(name=name):
                self.assertEqual(self.severity_for(name), "low")

    def test_matched_words_capture(self):
        self.assertEqual(az.matched_session_words("auth_token"), ("auth", "token"))
        self.assertEqual(az.matched_session_words("jwt_helper"), ("jwt",))
        self.assertEqual(az.matched_session_words("session_preference"), ())
        self.assertEqual(az.matched_session_words("sidebar"), ())

    def test_session_name_severity_mapping(self):
        self.assertEqual(az.session_name_severity("explicit"), "medium")
        self.assertEqual(az.session_name_severity("multi"), "medium")
        self.assertEqual(az.session_name_severity("segment"), "low")
        self.assertEqual(az.session_name_severity("plain"), "low")

    def test_sensitive_param_multi_is_medium(self):
        report = analyze_text(make_doc(req_line="GET /p?jwt_token=abc HTTP/1.1"))
        self.assertEqual(only(report, "request.sensitive-param-in-url")[0].severity,
                         "medium")

    def test_session_cookie_rule_fires_for_multi_tier(self):
        report = analyze_text(make_doc(resp_headers=[("Set-Cookie", " jwt_token=1")]))
        self.assertIn("cookie.session-cookie-on-auth", ids_of(report))

    def test_cache_rule_low_path_requires_explicit(self):
        """多词档（jwt_token）不触发缓存规则的 low 路径，只有显式名单才触发。"""
        report = analyze_text(make_doc(resp_headers=[("Set-Cookie", " jwt_token=1")]))
        self.assertNotIn("header.cache-on-sensitive", ids_of(report))



# ---------------------------------------------------------------------------
# 18. 通用不变量：where = evidence 的来源侧（裁决 §E-S1）
# ---------------------------------------------------------------------------
class TestWhereMatchesEvidenceSide(unittest.TestCase):
    """每条 finding 的 where 必须等于 evidence 所在的那一侧（不是判定对象的侧）。"""

    @staticmethod
    def side_of(exchange, transaction_index, evidence):
        transaction = exchange.transactions[transaction_index]
        for side in ("request", "response"):
            message = getattr(transaction, side)
            if message is None:
                continue
            block = "".join(content + term for content, term in message.line_records)
            if evidence in block:
                return side
        return None

    def test_all_samples_where_matches_evidence(self):
        for name in ALL_SAMPLES:
            exchange = hp.parse_http_bytes(load_sample(name))
            for hint in (None, True, False):
                report = az.analyze(exchange, https_hint=hint)
                for finding in report.findings:
                    with self.subTest(sample=name, hint=hint,
                                      rule_id=finding.rule_id,
                                      transaction=finding.transaction):
                        side = self.side_of(exchange, finding.transaction,
                                            finding.evidence)
                        self.assertIsNotNone(side, "证据不在任何一侧")
                        self.assertEqual(finding.where, side)

    def test_main_sample_where_matches_evidence(self):
        exchange = hp.parse_http_file(SAMPLE_FILE)
        for finding in az.analyze(exchange, https_hint=True).findings:
            side = self.side_of(exchange, finding.transaction, finding.evidence)
            self.assertEqual(finding.where, side, finding.rule_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
