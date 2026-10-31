"""CyberMate 2.5.2 测试：D8 raw 分界 / D9 scheme 通道 / D10–D12 规则修正（1 BOT 自测）。

D8：请求正文末尾不带 CRLF 时，响应状态行会贴在同一行——必须按声明长度切开，不许把
响应侧当成请求正文静默吞掉。
D9：`LoadedExchange.scheme` 与 CLI `--https-hint auto|yes|no`。
D10–D12：CORS 通配严重度、Referrer-Policy 按 Content-Type 分流、cache-on-sensitive
证据禁止取正文行。
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"

sys.path.insert(0, str(SRC_DIR))

import analyzer as az         # noqa: E402
import http_parser as hp      # noqa: E402
import loader as ld           # noqa: E402

LT = "\r\n"


def document(request_head: str, response_head: str, request_body: str = "",
             response_body: str = "") -> bytes:
    text = (
        f"{hp.REQUEST_MARKER}{LT}{request_head}{LT}{LT}{request_body}"
        f"{hp.RESPONSE_MARKER}{LT}{response_head}{LT}{LT}{response_body}"
    )
    return text.encode("latin-1")


def parse(doc: bytes) -> hp.HttpExchange:
    return hp.parse_http_bytes(
        doc, encoding="latin-1", strict_markers=False, lenient_body=True
    )


class TempDirMixin(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write(self, name: str, content: str) -> Path:
        path = self.tmp / name
        path.write_bytes(content.encode("latin-1"))
        return path


# ---------------------------------------------------------------------------
# D8
# ---------------------------------------------------------------------------
class TestRawBoundaryD8(TempDirMixin):

    def test_body_without_trailing_crlf_still_splits(self):
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n"
               "helloHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        loaded = ld.load_exchange(self.write("glued.raw", doc))
        self.assertIsNotNone(loaded.exchange.response, "响应侧不能丢")
        self.assertEqual(loaded.exchange.response.status_code, 200)
        self.assertEqual(loaded.exchange.request.body, "hello")
        self.assertTrue(any("无 CRLF" in note for note in loaded.notes), loaded.notes)

    def test_glued_response_produces_findings(self):
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n"
               "helloHTTP/1.1 200 OK\r\n"
               "Access-Control-Allow-Origin: *\r\n"
               "Access-Control-Allow-Credentials: true\r\n\r\n")
        loaded = ld.load_exchange(self.write("glued2.raw", doc))
        ids = [f.rule_id for f in az.analyze(loaded.exchange).findings]
        self.assertIn("header.cors-wildcard-with-credentials", ids)

    def test_unexplained_leftover_raises(self):
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n"
               "hello-then-garbage-without-status-line")
        with self.assertRaises(ld.AdapterError) as ctx:
            ld.load_exchange(self.write("junk.raw", doc))
        self.assertIn("疑似响应未解析", str(ctx.exception))

    def test_request_only_with_declared_body_is_fine(self):
        doc = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"
        loaded = ld.load_exchange(self.write("reqonly.raw", doc))
        self.assertIsNone(loaded.exchange.response)
        self.assertEqual(loaded.exchange.request.body, "hello")

    def test_chunked_request_body_consumed_exactly(self):
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
               "5\r\nhello\r\n0\r\n\r\n"
               "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        loaded = ld.load_exchange(self.write("chunkreq.raw", doc))
        self.assertEqual(loaded.exchange.request.body, "hello")
        self.assertIsNotNone(loaded.exchange.response)

    def test_cl_precise_consumption_ignores_http_like_body_line(self):
        """正文里有一行以 HTTP/ 开头也不误判（按声明长度切开）。"""
        body = "HTTP/1.0 fake-body-line\r\n"
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n%s"
               "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
               % (len(body), body))
        loaded = ld.load_exchange(self.write("fake.raw", doc))
        self.assertEqual(loaded.exchange.response.status_code, 200)
        self.assertEqual(loaded.exchange.request.body, body)


# ---------------------------------------------------------------------------
# D9
# ---------------------------------------------------------------------------
class TestSchemeD9(TempDirMixin):

    def scheme_of(self, name: str, text: str):
        return ld.load_exchange(self.write(name, text)).scheme

    def test_raw_absolute_form_https(self):
        text = ("GET https://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n"
                "HTTP/1.1 200 OK\r\n\r\n")
        self.assertEqual(self.scheme_of("abs.raw", text), "https")

    def test_raw_absolute_form_http(self):
        text = ("GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n"
                "HTTP/1.1 200 OK\r\n\r\n")
        self.assertEqual(self.scheme_of("abs2.raw", text), "http")

    def test_raw_host_port_clue(self):
        text = ("GET /x HTTP/1.1\r\nHost: a.example:443\r\n\r\nHTTP/1.1 200 OK\r\n\r\n")
        self.assertEqual(self.scheme_of("port.raw", text), "https")

    def test_raw_unknown_is_none(self):
        text = ("GET /x HTTP/1.1\r\nHost: a.example\r\n\r\nHTTP/1.1 200 OK\r\n\r\n")
        self.assertIsNone(self.scheme_of("unknown.raw", text))

    def test_curl_port_clue(self):
        text = ("* Connected to a.example (1.2.3.4) port 443\n> GET /x HTTP/1.1\n"
                "> Host: a.example\n>\n< HTTP/1.1 200 OK\n<\n")
        self.assertEqual(self.scheme_of("port.curl", text), "https")

    def test_curl_tls_line(self):
        text = ("* SSL connection using TLSv1.3 / AEAD-AES256-GCM-SHA384\n"
                "> GET /x HTTP/1.1\n> Host: a.example\n>\n< HTTP/1.1 200 OK\n<\n")
        self.assertEqual(self.scheme_of("tls.curl", text), "https")

    def test_legacy_is_none(self):
        self.assertIsNone(ld.load_exchange(PROJECT_ROOT / "data" / "sample_http.txt").scheme)

    def test_har_url(self):
        payload = {"log": {"entries": [{
            "request": {"method": "GET", "url": "https://a.example/x",
                        "httpVersion": "HTTP/1.1", "headers": []},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [], "content": {"text": ""}},
        }]}}
        path = self.write("s.har", json.dumps(payload))
        self.assertEqual(ld.load_exchange(path).scheme, "https")

    def test_field_default_is_none(self):
        self.assertIsNone(ld.LoadedExchange.__dataclass_fields__["scheme"].default)

    def test_cli_auto_passes_scheme(self):
        text = ("GET https://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n"
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        path = self.write("cli.raw", text)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = az.main([str(path), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertIn("header.missing-hsts", [f["rule_id"] for f in payload["findings"]])

    def test_cli_https_hint_no_overrides_auto(self):
        text = ("GET https://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n"
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        path = self.write("cli2.raw", text)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = az.main([str(path), "--json", "--https-hint", "no"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertNotIn("header.missing-hsts", [f["rule_id"] for f in payload["findings"]])
        self.assertEqual(payload["coverage"]["header.missing-hsts"], "not-applicable")

    def test_cli_https_hint_yes_overrides_unknown(self):
        text = ("GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n"
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        path = self.write("cli3.raw", text)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = az.main([str(path), "--json", "--https-hint", "yes"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertIn("header.missing-hsts", [f["rule_id"] for f in payload["findings"]])


# ---------------------------------------------------------------------------
# D10–D12
# ---------------------------------------------------------------------------
class TestRulesD10D12(unittest.TestCase):

    def doc(self, resp_headers=(), resp_body="", req_headers=()):
        request = "GET /x HTTP/1.1" + LT + "Host: a.example"
        for name, value in req_headers:
            request += LT + f"{name}: {value}"
        response = "HTTP/1.1 200 OK"
        for name, value in resp_headers:
            response += LT + f"{name}: {value}"
        return document(request, response, response_body=resp_body)

    def report(self, **kwargs):
        return az.analyze(parse(self.doc(**kwargs)))

    def test_d10_cors_wildcard_is_medium(self):
        report = self.report(resp_headers=[("Access-Control-Allow-Origin", "*"),
                                           ("Access-Control-Allow-Credentials", "true")])
        found = {f.rule_id: f.severity for f in report.findings}
        self.assertEqual(found.get("header.cors-wildcard-with-credentials"), "medium")

    def test_d10_rationale_mentions_browser_refusal(self):
        report = self.report(resp_headers=[("Access-Control-Allow-Origin", "*"),
                                           ("Access-Control-Allow-Credentials", "true")])
        finding = [f for f in report.findings
                   if f.rule_id == "header.cors-wildcard-with-credentials"][0]
        self.assertIn("浏览器", finding.rationale)
        self.assertIn("medium", finding.rationale)

    def test_d10_reflect_origin_still_high(self):
        report = self.report(
            resp_headers=[("Access-Control-Allow-Origin", "https://evil.example"),
                          ("Access-Control-Allow-Credentials", "true")],
            req_headers=[("Origin", "https://evil.example")],
        )
        found = {f.rule_id: f.severity for f in report.findings}
        self.assertEqual(found.get("header.cors-reflect-origin"), "high")

    def test_d11_json_response_not_applicable(self):
        report = self.report(resp_headers=[("Content-Type", "application/json")])
        self.assertNotIn("header.missing-referrer-policy",
                         [f.rule_id for f in report.findings])
        self.assertEqual(report.coverage["header.missing-referrer-policy"],
                         "not-applicable")

    def test_d11_plain_text_not_applicable(self):
        report = self.report(resp_headers=[("Content-Type", "text/plain")])
        self.assertEqual(report.coverage["header.missing-referrer-policy"],
                         "not-applicable")

    def test_d11_html_response_still_reports(self):
        report = self.report(resp_headers=[("Content-Type", "text/html")])
        self.assertIn("header.missing-referrer-policy",
                      [f.rule_id for f in report.findings])

    def test_d11_missing_content_type_treated_as_html(self):
        report = self.report(resp_headers=[("X-Content-Type-Options", "nosniff")])
        self.assertIn("header.missing-referrer-policy",
                      [f.rule_id for f in report.findings])

    def test_d12_evidence_is_start_line_not_body(self):
        report = self.report(resp_body='{"password":"hunter2"}')
        findings = [f for f in report.findings if f.rule_id == "header.cache-on-sensitive"]
        self.assertTrue(findings)
        self.assertEqual(findings[0].evidence, "HTTP/1.1 200 OK")
        self.assertNotIn("password", findings[0].evidence)

    def test_d12_evidence_substring_of_document(self):
        doc = self.doc(resp_body='{"password":"hunter2"}')
        text = doc.decode("latin-1")
        for finding in az.analyze(parse(doc)).findings:
            self.assertIn(finding.evidence, text, finding.rule_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
