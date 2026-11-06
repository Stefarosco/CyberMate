"""Set-Cookie 折行（obs-fold）时不许猜「属性缺失」。

回归背景（2026-11-06 实测）：
老代理/老服务器会把长 ``Set-Cookie`` 折成多行，属性写在续行上：

    Set-Cookie: sid=abc;
      HttpOnly; Secure; SameSite=Lax        ← 续行

parser 有意**不并入**上一个头的值（避免篡改证据），续行因此进 ``invalid_lines``，
``Set-Cookie`` 的 raw_value 只剩 ``sid=abc;``。修复前，规则层据此产出三条：

    cookie.missing-httponly (medium) / missing-secure (medium) / missing-samesite (low)

即**客户明明写了，报告说他没写** —— 这是猜报，与项目铁律「宁可漏报不许猜报」冲突。
更糟的是 loader 当时已经在 notes 里写了「头属性判定可能不完整」：工具知道不确定，却照下结论。

修法：检测到「紧跟 Set-Cookie 的续行」时，整族 cookie 规则逐条记 skipped，
与「HAR 只给 response.cookies 数组」那条既有分支同构 —— 既不说没问题，也不猜有问题。
"""

import unittest

from src import analyzer as az
from src import http_parser as hp

REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="


def _doc(response_header_lines, request_lines=("Host: h",)):
    """拼一份能被 parse_http_bytes 吃下的双标记文档。"""
    request = "".join(line + "\n" for line in request_lines)
    response = "".join(line + "\n" for line in response_header_lines)
    return (
        f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\n{request}\n"
        f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n{response}\nbody\n"
    )


def _analyze(response_header_lines, **kwargs):
    text = _doc(response_header_lines)
    exchange = hp.parse_http_bytes(text.encode("latin-1"))
    return az.analyze(exchange, **kwargs)


def _cookie_findings(report):
    return sorted(f.rule_id for f in report.findings if f.rule_id.startswith("cookie."))


def _cookie_skips(report):
    return sorted(rule_id for rule_id, _reason in report.skipped
                  if rule_id.startswith("cookie."))


class TestFoldedSetCookieIsNotJudged(unittest.TestCase):
    def test_folded_set_cookie_produces_no_cookie_findings(self):
        """核心：折行时三条「缺属性」必须消失（修复前这里是 3 条）。"""
        report = _analyze(["Set-Cookie: sid=abc;", "  HttpOnly; Secure; SameSite=Lax"])
        self.assertEqual(_cookie_findings(report), [])

    def test_all_cookie_rules_recorded_as_skipped(self):
        """不许静默通过：整族规则要逐条留下 skipped 记录。"""
        report = _analyze(["Set-Cookie: sid=abc;", "  HttpOnly"])
        self.assertEqual(len(_cookie_skips(report)), len(az._COOKIE_RULES))

    def test_coverage_says_skipped_not_clean_or_not_applicable(self):
        """覆盖率必须如实写 skipped —— 写成 clean 等于把「没判」说成「没问题」。"""
        report = _analyze(["Set-Cookie: sid=abc;", "  HttpOnly"])
        for rule_id in az._COOKIE_RULES:
            self.assertEqual(report.coverage.get(rule_id), "skipped", rule_id)

    def test_skip_reason_names_obs_fold_so_the_reader_knows_why(self):
        """理由要能让人看懂「为什么没判」，不能只写 unknown。"""
        report = _analyze(["Set-Cookie: sid=abc;", "  HttpOnly"])
        reasons = [reason for rule_id, reason in report.skipped
                   if rule_id == "cookie.missing-httponly"]
        self.assertEqual(len(reasons), 1)
        for token in ("续行", "obs-fold", "不判"):
            self.assertIn(token, reasons[0])

    def test_tab_folded_continuation_also_detected(self):
        """续行不一定用空格，HTAB 也算（RFC 7230 obs-fold 允许 SP / HTAB）。"""
        report = _analyze(["Set-Cookie: sid=abc;", "\tHttpOnly; Secure"])
        self.assertEqual(_cookie_findings(report), [])


class TestOtherHeadersAreNotPoisoned(unittest.TestCase):
    def test_fold_after_non_cookie_header_keeps_cookie_verdicts(self):
        """反向锚（防误伤）：续行跟在别的头后面时，cookie 规则必须照常判。

        若判据写成「响应里有任何无效行就不判 cookie」，这条会红。
        """
        report = _analyze([
            "X-Long: a",
            " continued",
            "Set-Cookie: sid=abc;",
        ])
        self.assertIn("cookie.missing-httponly", _cookie_findings(report))
        self.assertEqual(_cookie_skips(report), [])

    def test_no_fold_behaves_exactly_as_before(self):
        """对照组：完全正常的 Set-Cookie 不受影响。"""
        report = _analyze(["Set-Cookie: sid=abc; HttpOnly; Secure; SameSite=Lax"])
        found = _cookie_findings(report)
        # 属性齐全 → 三条「缺属性」不许出现
        for rule_id in ("cookie.missing-httponly", "cookie.missing-secure",
                        "cookie.missing-samesite"):
            self.assertNotIn(rule_id, found)
        # 但「这是会话 Cookie」这条 info 提示是正常结论（没有 Max-Age），不该被误伤
        self.assertEqual(found, ["cookie.session-cookie-on-auth"])
        self.assertEqual(_cookie_skips(report), [])
        # 属性齐全 → 这条规则「判过且没问题」= clean（hit 才是"命中问题"）
        self.assertEqual(report.coverage.get("cookie.missing-httponly"), "clean")

    def test_well_formed_cookie_without_attributes_still_reports(self):
        """对照组：真的没写属性时，三条必须照报（别把真问题也吞了）。"""
        report = _analyze(["Set-Cookie: sid=abc"])
        found = _cookie_findings(report)
        for rule_id in ("cookie.missing-httponly", "cookie.missing-secure",
                        "cookie.missing-samesite"):
            self.assertIn(rule_id, found)


class TestFoldDetectorUnit(unittest.TestCase):
    """直接钉判据本身：只认「紧跟 Set-Cookie 的行首空白续行」。"""

    class _Resp:
        def __init__(self, lines):
            self.headers = type("H", (), {"raw_lines": tuple(lines)})()

    def _check(self, lines):
        return az._has_folded_set_cookie(self._Resp(lines))

    def test_immediate_continuation_after_set_cookie(self):
        self.assertTrue(self._check(["Set-Cookie: sid=abc;", "  HttpOnly"]))

    def test_continuation_after_other_header(self):
        self.assertFalse(self._check(["X-Long: a", " continued", "Set-Cookie: sid=abc"]))

    def test_set_cookie_after_continuation_is_not_affected(self):
        self.assertFalse(self._check(["X-Long: a", " continued", "Set-Cookie: sid=abc"]))

    def test_no_continuation(self):
        self.assertFalse(self._check(["Set-Cookie: sid=abc; HttpOnly"]))

    def test_blank_lines_are_skipped_not_treated_as_boundary(self):
        self.assertTrue(self._check(["Set-Cookie: sid=abc;", "", "  HttpOnly"]))

    def test_missing_headers_attribute_is_safe(self):
        """拿不到 headers 时返回假，不许抛异常（安静降级成旧行为）。"""

        class _Bare:
            pass

        self.assertFalse(az._has_folded_set_cookie(_Bare()))


if __name__ == "__main__":
    unittest.main()
