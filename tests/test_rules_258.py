"""2.5.8 J1/J2 + 2.5.4 F5 测试（1 BOT 自测）。

- J1：`message_warnings` 只收真警告（body-truncated / chunked-unparsable / cl-leftover /
  te-cl-conflict / cl-mismatch），解释性 note（HEAD 无正文等）不进。
- J2：传播对应——报文层有真 warning 就必须出现在报告层（where/transaction/文本一致）；
  报文层没有就必须是空列表（键仍在）。
- F5：BodyKind 常量全部从 `http_parser` 导出，值与字符串一致。
"""

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REAL_DIR = PROJECT_ROOT / "data" / "real"
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import analyzer as az         # noqa: E402
import http_parser as hp      # noqa: E402
import loader as ld           # noqa: E402

LT = "\r\n"


def document(request_head, response_head, request_body="", response_body=""):
    text = (
        f"{hp.REQUEST_MARKER}{LT}{request_head}{LT}{LT}{request_body}"
        f"{hp.RESPONSE_MARKER}{LT}{response_head}{LT}{LT}{response_body}"
    )
    return text.encode("latin-1")


def parse(doc):
    return hp.parse_http_bytes(doc, encoding="latin-1",
                               strict_markers=False, lenient_body=True)


class TempDirMixin(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write(self, name, content):
        path = self.tmp / name
        path.write_bytes(content.encode("latin-1"))
        return path


class TestBodyKindConstantsF5(unittest.TestCase):

    EXPECTED = {
        "BODY_NONE": "none",
        "BODY_CONTENT_LENGTH": "content-length",
        "BODY_CHUNKED": "chunked",
        "BODY_CONFLICT": "conflict",
        "BODY_INVALID_CL": "invalid-cl",
        "BODY_INVALID_TE": "invalid-te",
        "BODY_CLOSE_DELIMITED": "close-delimited",
        "BODY_TRUNCATED": "truncated",
        "BODY_OPAQUE": "opaque",
    }

    def test_constants_exported_with_expected_values(self):
        for name, value in self.EXPECTED.items():
            with self.subTest(constant=name):
                self.assertTrue(hasattr(hp, name), f"http_parser 未导出 {name}")
                self.assertEqual(getattr(hp, name), value)

    def test_parser_sets_constants_not_other_strings(self):
        doc = document("GET /x HTTP/1.1" + LT + "Host: a",
                       "HTTP/1.1 200 OK" + LT + "Content-Length: 99")
        exchange = parse(doc)
        self.assertEqual(exchange.response.body_kind, hp.BODY_TRUNCATED)


class TestHeadExplainedButNotWarnedJ1(TempDirMixin):

    def setUp(self):
        super().setUp()
        self.loaded = ld.load_exchange(self.write(
            "head.raw",
            "========== REQUEST ==========\nHEAD /x HTTP/1.1\nHost: a\n\n"
            "========== RESPONSE ==========\nHTTP/1.1 200 OK\nContent-Length: 122421\n\n",
        ))
        self.report = az.analyze(self.loaded.exchange)

    def test_message_layer_has_no_warning(self):
        self.assertEqual(self.loaded.exchange.response.warnings, [])

    def test_report_message_warnings_empty(self):
        self.assertEqual(self.report.message_warnings, [])

    def test_key_still_present_in_dict(self):
        payload = self.report.to_dict()
        self.assertIn("message_warnings", payload)
        self.assertIsInstance(payload["message_warnings"], list)
        self.assertEqual(payload["message_warnings"], [])

    def test_key_present_in_json_and_is_list(self):
        import json as _json
        payload = _json.loads(self.report.to_json())
        self.assertIn("message_warnings", payload)
        self.assertIsInstance(payload["message_warnings"], list)

    def test_notes_still_explain_rfc(self):
        self.assertTrue(any("HEAD" in note for note in self.loaded.notes))

    def test_markdown_keeps_empty_section(self):
        markdown = self.report.to_markdown()
        self.assertIn("## 证据完整性", markdown)
        self.assertIn("无证据完整性告警", markdown)
        self.assertNotIn("RFC 9110", markdown)


class TestRealWarningPropagationJ2(TempDirMixin):

    def test_truncated_warning_propagates(self):
        doc = document("GET /x HTTP/1.1" + LT + "Host: a",
                       "HTTP/1.1 200 OK" + LT + "Content-Length: 999")
        report = az.analyze(parse(doc))
        self.assertTrue(report.message_warnings)
        entry = report.message_warnings[0]
        self.assertEqual(entry["where"], "response")
        self.assertEqual(entry["transaction"], 0)
        self.assertTrue(entry["warning"].startswith("body-truncated"))

    def test_te_cl_conflict_propagates(self):
        doc = document(
            "GET /x HTTP/1.1" + LT + "Host: a",
            "HTTP/1.1 200 OK" + LT + "Content-Length: 5" + LT
            + "Transfer-Encoding: chunked",
            response_body="5\r\nhello\r\n0\r\n\r\n",
        )
        report = az.analyze(parse(doc))
        texts = [item["warning"] for item in report.message_warnings]
        self.assertTrue(any(t.startswith("te-cl-conflict") for t in texts), texts)

    def test_chunked_unparsable_propagates(self):
        doc = document("GET /x HTTP/1.1" + LT + "Host: a",
                       "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="<html>not chunked</html>")
        report = az.analyze(parse(doc))
        texts = [item["warning"] for item in report.message_warnings]
        self.assertTrue(any(t.startswith("chunked-unparsable") for t in texts), texts)

    def test_cl_leftover_propagates(self):
        doc = document("POST /x HTTP/1.1" + LT + "Host: a" + LT + "Content-Length: 2",
                       "HTTP/1.1 200 OK" + LT + "Content-Type: text/html",
                       request_body="hello")
        report = az.analyze(parse(doc))
        texts = [item["warning"] for item in report.message_warnings]
        self.assertTrue(any(t.startswith("cl-leftover") for t in texts), texts)

    def test_explanatory_notes_excluded(self):
        """解释性 note（missing-response、preamble-lines 等）不进 message_warnings。"""
        doc = document("GET /x HTTP/1.1" + LT + "Host: a", "HTTP/1.1 200 OK")
        exchange = parse(doc)
        texts = [item["warning"] for item in az.analyze(exchange).message_warnings]
        for text in texts:
            self.assertTrue(text.startswith(az.MESSAGE_WARNING_PREFIXES), text)


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestRealSamplesPropagation(unittest.TestCase):

    def test_every_message_warning_propagates_exactly(self):
        for path in sorted(p for p in REAL_DIR.iterdir()
                           if p.is_file() and not p.name.startswith(".")):
            loaded = ld.load_exchange(path)
            report = az.analyze(loaded.exchange)
            expected = set()
            for transaction in loaded.exchange.transactions:
                for where, message in (("request", transaction.request),
                                       ("response", transaction.response)):
                    if message is None:
                        continue
                    for warning in message.warnings:
                        if warning.startswith(az.MESSAGE_WARNING_PREFIXES):
                            expected.add((where, transaction.index, warning))
            actual = {(item["where"], item["transaction"], item["warning"])
                      for item in report.message_warnings}
            with self.subTest(sample=path.name):
                self.assertEqual(actual, expected)


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestHstsCoverageNotFinding(unittest.TestCase):
    """2.5.7：判断规则有没有跑看 coverage，不看 finding（三行对照表）。"""

    def analyze(self, name):
        loaded = ld.load_exchange(REAL_DIR / name)
        hint = True if loaded.scheme == "https" else (
            False if loaded.scheme == "http" else None)
        report = az.analyze(loaded.exchange, https_hint=hint)
        return loaded, report

    def test_https_without_hsts_is_hit_and_reports(self):
        loaded, report = self.analyze("curl_baidu.curl")
        self.assertEqual(loaded.scheme, "https")
        self.assertEqual(report.coverage["header.missing-hsts"], "hit")
        txns = [f.transaction for f in report.findings
                if f.rule_id == "header.missing-hsts"]
        self.assertEqual(txns, [0])

    def test_https_with_hsts_is_clean_and_silent(self):
        loaded, report = self.analyze("curl_github.curl")
        self.assertEqual(loaded.scheme, "https")
        self.assertTrue(loaded.exchange.response.headers.get_all(
            "Strict-Transport-Security"))
        self.assertEqual(report.coverage["header.missing-hsts"], "clean")
        self.assertNotIn("header.missing-hsts",
                         [f.rule_id for f in report.findings])

    def test_multi_transaction_second_one_missing(self):
        loaded, report = self.analyze("har_multi_2entries.har")
        self.assertEqual(loaded.scheme, "https")
        self.assertEqual(len(loaded.exchange.transactions), 2)
        self.assertEqual(report.coverage["header.missing-hsts"], "hit")
        txns = [f.transaction for f in report.findings
                if f.rule_id == "header.missing-hsts"]
        self.assertEqual(txns, [1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
