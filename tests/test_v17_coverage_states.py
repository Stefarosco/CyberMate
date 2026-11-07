"""Coverage 五态语义：不得把"未判断"伪装成"干净"，也不得把"未触发"伪装成"看过"。

第三批涉及四条缺陷
------------------
- ``3BOT-03``：畸形 `Set-Cookie: sid`（无 `=`）→ 三条 cookie 规则记 `not-applicable`。
  条件存在（有 Set-Cookie 头）但解析失败 → 应 ``skipped``。
- ``3BOT-04``：`SameSite="None"`（带引号，浏览器接受）不被识别 → `samesite-none-without-secure`
  记 ``clean``，读起来像"这条 cookie 没问题"。实际是"没解析出来" → 应 ``skipped``。
- ``3BOT-r2b``：CSP 头存在但**无任何有效指令**（`not-a-directive`）→ 记 ``clean``。
  浏览器拿不到策略，等于没有 CSP → 应 ``hit``。
- ``VIBEC-9``：`_coverage()` 把"从未触发判据的规则"一律标 ``not-applicable``，
  与图例「看过前提」矛盾。这种情形是 ``not-triggered``。

五态定义（本文件即判据）
------------------------
| 状态 | 含义 |
|---|---|
| ``hit`` | 已完成判断，发现问题 |
| ``clean`` | 已完成判断，未发现问题 |
| ``skipped`` | 存在判断条件，但因解析失败等原因**未能判断** |
| ``not-applicable`` | 已确认**不满足规则的适用条件**（如非 HTML 响应上的 CSP 规则） |
| ``not-triggered`` | 规则启用，但本次**没有触发判断条件**（如整份报文没有 Set-Cookie） |

关键区别：``not-applicable`` 是**主动判定过**，``not-triggered`` 是**条件没出现**。
两者都不等于 clean。
"""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

VALID_STATES = {"hit", "clean", "skipped", "not-applicable", "not-triggered"}

REQUEST = "GET / HTTP/1.1\nHost: a.test\n\n"


def _run(payload, fmt="json"):
    with tempfile.TemporaryDirectory() as td:
        src = pathlib.Path(td) / "u.raw"
        src.write_bytes((REQUEST + payload).encode("utf-8"))
        out = pathlib.Path(td) / f"r.{fmt}"
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(src), "--format", fmt,
             "--no-timestamp", "-o", str(out)],
            cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        assert proc.returncode == 0, proc.stderr[-800:]
        return out.read_text(encoding="utf-8")


def _doc(payload):
    return json.loads(_run(payload))


def _cov(doc):
    return doc["inputs"][0]["coverage"]


HTML_OK = "HTTP/1.1 200 OK\nContent-Type: text/html\n"


class TestParseFailureIsSkipped(unittest.TestCase):
    """3BOT-03：条件存在但解析失败 → skipped，不是 not-applicable，更不是 clean。"""

    def test_malformed_set_cookie_marks_cookie_rules_skipped(self):
        doc = _doc(HTML_OK + "Set-Cookie: sid\n\nx\n")
        cov = _cov(doc)
        for rule in ("cookie.missing-httponly", "cookie.missing-secure",
                     "cookie.missing-samesite"):
            self.assertEqual(
                cov.get(rule), "skipped",
                f"{rule} 应为 skipped（有 Set-Cookie 但解析失败），实际 {cov.get(rule)!r}")

    def test_malformed_set_cookie_keeps_parse_reason(self):
        doc = _doc(HTML_OK + "Set-Cookie: sid\n\nx\n")
        reasons = {s["rule_id"] for s in doc.get("skip_reasons", [])}
        self.assertIn("cookie.parse-error", reasons,
                      "解析失败的原因必须可追溯，否则 skipped 无法解释")

    def test_skipped_is_not_reported_as_clean(self):
        """skipped 的规则不得同时被判成"没问题"——报表里不能两种读法并存。"""
        doc = _doc(HTML_OK + "Set-Cookie: sid\n\nx\n")
        cov = _cov(doc)
        findings = {f["rule_id"] for f in doc["findings"]}
        for rule in ("cookie.missing-httponly", "cookie.missing-secure"):
            self.assertNotIn(rule, findings)
            self.assertNotEqual(cov.get(rule), "clean")


class TestQuotedSameSiteNone(unittest.TestCase):
    """3BOT-04：`SameSite="None"` 浏览器接受；解析不出就不能记 clean。"""

    def test_quoted_none_is_skipped_not_clean(self):
        doc = _doc(HTML_OK + 'Set-Cookie: a=1; SameSite="None"\n\nx\n')
        cov = _cov(doc)
        self.assertEqual(
            cov.get("cookie.samesite-none-without-secure"), "skipped",
            'SameSite="None" 无法判定是否有 Secure → 应 skipped；实际 '
            f"{cov.get('cookie.samesite-none-without-secure')!r}")


class TestCspWithoutValidDirective(unittest.TestCase):
    """3BOT-r2b：头存在但没有一条有效指令 → 浏览器拿不到策略，等于没有 CSP。"""

    def test_header_with_no_valid_directive_is_a_hit(self):
        doc = _doc(HTML_OK + "Content-Security-Policy: not-a-directive\n\nx\n")
        cov = _cov(doc)
        findings = {f["rule_id"] for f in doc["findings"]}
        self.assertEqual(cov.get("header.csp-missing"), "hit",
                         "CSP 无有效指令 = 没有可用策略，应 hit")
        self.assertIn("header.csp-missing", findings)

    def test_valid_csp_still_clean(self):
        """反向锚：真的有策略时不得误报。"""
        doc = _doc(HTML_OK + "Content-Security-Policy: default-src 'self'\n\nx\n")
        cov = _cov(doc)
        self.assertEqual(cov.get("header.csp-missing"), "clean")


class TestNotTriggeredIsDistinct(unittest.TestCase):
    """VIBEC-9：条件没出现 ≠ 不适用。两者都不等于 clean。"""

    def test_no_set_cookie_means_not_triggered(self):
        doc = _doc(HTML_OK + "\nx\n")
        cov = _cov(doc)
        for rule in ("cookie.missing-httponly", "cookie.missing-secure",
                     "cookie.missing-samesite", "cookie.domain-too-wide"):
            self.assertEqual(
                cov.get(rule), "not-triggered",
                f"{rule}：整份报文没有 Set-Cookie → 应 not-triggered，实际 {cov.get(rule)!r}")

    def test_non_html_still_not_applicable(self):
        """非 HTML 响应上的 CSP 规则是**主动判定的不适用**，不能被并进 not-triggered。"""
        doc = _doc("HTTP/1.1 200 OK\nContent-Type: image/png\n\nx\n")
        cov = _cov(doc)
        self.assertEqual(
            cov.get("header.csp-missing"), "not-applicable",
            "图片响应上 CSP 规则是「确认不适用」，不是「没触发」")

    def test_states_are_never_clean_by_default(self):
        """兜底状态绝不许是 clean——那正是"未判断伪装成干净"。"""
        doc = _doc(HTML_OK + "\nx\n")
        cov = _cov(doc)
        self.assertTrue(all(v in VALID_STATES for v in cov.values()),
                        f"出现了五态之外的值：{sorted(set(cov.values()) - VALID_STATES)}")


class TestCspReportingVsEnforcing(unittest.TestCase):
    """4-bot A1：上报指令不算策略。

    `report-uri` / `report-to` 只把违规上报，不限制任何来源；
    一整条 CSP 只写它们时，浏览器照样不拦脚本 → 应与"没有可用策略"同判。
    """

    def test_report_uri_alone_is_not_a_policy(self):
        doc = _doc(HTML_OK + "Content-Security-Policy: report-uri /csp-report\n\nx\n")
        self.assertEqual(_cov(doc).get("header.csp-missing"), "hit",
                         "只有 report-uri 的 CSP 不产生任何限制，必须仍是 hit")

    def test_report_to_alone_is_not_a_policy(self):
        doc = _doc(HTML_OK + "Content-Security-Policy: report-to group1\n\nx\n")
        self.assertEqual(_cov(doc).get("header.csp-missing"), "hit")

    def test_enforcing_directive_still_clean(self):
        """反向锚：真强制指令必须仍是 clean，别把上面的修法做成"一律 hit"。"""
        for value in ("upgrade-insecure-requests",
                      "block-all-mixed-content",
                      "frame-ancestors 'none'",
                      "default-src 'self'"):
            doc = _doc(HTML_OK + f"Content-Security-Policy: {value}\n\nx\n")
            self.assertEqual(_cov(doc).get("header.csp-missing"), "clean",
                             f"{value!r} 是真强制指令，不得判 hit")


class TestReportOnlyStateTracksReality(unittest.TestCase):
    """4-bot A2：事实相反的两份输入不得给出同一个状态。"""

    def test_with_report_only_header_is_clean(self):
        doc = _doc(HTML_OK
                   + "Content-Security-Policy: default-src 'self'\n"
                   + "Content-Security-Policy-Report-Only: default-src 'self'\n\nx\n")
        cov = _cov(doc)
        self.assertEqual(cov.get("header.csp-missing"), "clean")
        self.assertEqual(cov.get("header.csp-report-only-only"), "clean",
                         "有 RO 头且强制 CSP 可用 → 该规则判过了，不是「没触发」")

    def test_without_report_only_header_is_not_triggered(self):
        doc = _doc(HTML_OK + "Content-Security-Policy: default-src 'self'\n\nx\n")
        self.assertEqual(_cov(doc).get("header.csp-report-only-only"), "not-triggered",
                         "没有 RO 头 = 观测对象没出现")


class TestStateVocabularyIsOneSource(unittest.TestCase):
    """五态必须是同一份词表：两个模块 + 报告图例 + JSON 图例都一致。"""

    def test_analyzer_and_report_agree(self):
        from src import analyzer, report
        self.assertEqual(tuple(analyzer.COVERAGE_STATES), tuple(report.COVERAGE_STATES),
                         "analyzer 与 report 的状态词表不一致")

    def test_all_five_states_declared(self):
        from src import analyzer
        self.assertEqual(set(analyzer.COVERAGE_STATES), VALID_STATES,
                         f"状态词表应恰为五态，实际 {analyzer.COVERAGE_STATES}")

    def test_json_legend_covers_five_states(self):
        doc = _doc(HTML_OK + "\nx\n")
        legend = doc["coverage_legend"]
        self.assertEqual(set(legend), VALID_STATES,
                         f"JSON 图例缺状态：{VALID_STATES - set(legend)}")

    def test_markdown_legend_mentions_not_triggered(self):
        md = _run(HTML_OK + "\nx\n", fmt="markdown")
        self.assertIn("not-triggered", md, "md 图例必须解释 not-triggered")


if __name__ == "__main__":
    unittest.main()
