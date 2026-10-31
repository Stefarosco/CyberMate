"""2.5.6 H1/H2/H3/H4 测试（1 BOT 自测）。

- H1：curl `> ` 头块之后的正文按请求正文收集，元信息行剔除规则同样适用。
- H2：正文 truncated/opaque 时，依赖正文内容的判据进 `skipped`（coverage 也是 skipped）。
- H3：`to_markdown()` 无 warning 时保留「证据完整性」空节，正文写「无证据完整性告警」。
- H4：`message_warnings`（报文级）与 `skipped`（规则级）可以同时出现。
"""

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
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


class TempDirMixin(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write(self, name, content):
        path = self.tmp / name
        path.write_bytes(content.encode("latin-1"))
        return path


class TestCurlRequestBodyH1(TempDirMixin):

    def test_request_body_collected(self):
        text = (
            "* Connected to example.com\n"
            "> POST /x HTTP/1.1\n"
            "> Host: example.com\n"
            "> Content-Length: 8\n"
            ">\n"
            "secret=1\n"
            "< HTTP/1.1 200 OK\n"
            "< Content-Type: text/html\n"
            "<\n"
        )
        loaded = ld.load_exchange(self.write("reqbody.curl", text))
        self.assertEqual(loaded.exchange.request.raw_body_bytes.rstrip(b"\r\n"), b"secret=1")
        self.assertIn("secret=1", loaded.canonical_text)

    def test_request_body_metadata_lines_excluded(self):
        text = (
            "> POST /x HTTP/1.1\n"
            "> Host: example.com\n"
            ">\n"
            "{ [8 bytes data]\n"
            "< HTTP/1.1 200 OK\n"
            "<\n"
        )
        loaded = ld.load_exchange(self.write("reqmeta.curl", text))
        self.assertNotIn("[8 bytes data]", loaded.canonical_text)
        self.assertTrue(any("元信息" in note for note in loaded.notes), loaded.notes)


class TestIncompleteBodySkippedH2(unittest.TestCase):

    def report(self, response_head, response_body=""):
        doc = document(
            "GET /x HTTP/1.1" + LT + "Host: a.example",
            response_head, response_body=response_body,
        )
        return az.analyze(
            hp.parse_http_bytes(doc, encoding="latin-1",
                                strict_markers=False, lenient_body=True)
        )

    def test_truncated_body_goes_to_skipped(self):
        report = self.report("HTTP/1.1 200 OK" + LT + "Content-Length: 999")
        reasons = [reason for rule_id, reason in report.skipped
                   if rule_id == "header.cache-on-sensitive"]
        self.assertTrue(reasons, report.skipped)
        self.assertIn("正文不完整", reasons[0])

    def test_truncated_coverage_is_skipped_not_clean(self):
        report = self.report("HTTP/1.1 200 OK" + LT + "Content-Length: 999")
        self.assertEqual(report.coverage["header.cache-on-sensitive"], "skipped")

    def test_opaque_body_goes_to_skipped(self):
        report = self.report(
            "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
            response_body="<html>not chunked</html>",
        )
        reasons = [reason for rule_id, reason in report.skipped
                   if rule_id == "header.cache-on-sensitive"]
        self.assertTrue(reasons, report.skipped)

    def test_complete_body_still_judged(self):
        report = self.report(
            "HTTP/1.1 200 OK" + LT + "Content-Length: 21",
            response_body='{"password":"hunter2"}',
        )
        ids = [f.rule_id for f in report.findings]
        self.assertIn("header.cache-on-sensitive", ids)
        self.assertNotIn(
            "header.cache-on-sensitive",
            [rule_id for rule_id, _ in report.skipped],
        )

    def test_h4_message_warnings_and_skipped_coexist(self):
        report = self.report("HTTP/1.1 200 OK" + LT + "Content-Length: 999")
        self.assertTrue(report.message_warnings)
        self.assertTrue(any(rule == "header.cache-on-sensitive"
                            for rule, _ in report.skipped))


class TestIntegritySectionH3(unittest.TestCase):

    def build(self, response_head, response_body=""):
        doc = document(
            "GET /x HTTP/1.1" + LT + "Host: a.example",
            response_head, response_body=response_body,
        )
        return az.analyze(
            hp.parse_http_bytes(doc, encoding="latin-1",
                                strict_markers=False, lenient_body=True)
        )

    def test_section_kept_when_no_warnings(self):
        report = self.build("HTTP/1.1 200 OK" + LT + "Content-Type: text/html")
        markdown = report.to_markdown()
        self.assertIn("## 证据完整性", markdown)
        self.assertIn("无证据完整性告警", markdown)

    def test_section_lists_warnings(self):
        report = self.build("HTTP/1.1 200 OK" + LT + "Content-Length: 999")
        markdown = report.to_markdown()
        self.assertIn("## 证据完整性", markdown)
        self.assertIn("body-truncated", markdown)
        self.assertNotIn("无证据完整性告警", markdown)

    def test_json_always_has_message_warnings_key(self):
        report = self.build("HTTP/1.1 200 OK" + LT + "Content-Type: text/html")
        payload = report.to_dict()
        self.assertIn("message_warnings", payload)
        self.assertIsInstance(payload["message_warnings"], list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
