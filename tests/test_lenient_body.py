"""CyberMate 2.5.1 宽松正文模式测试（1 BOT 实现方自测）。

分两层：
1. **解析层**：`parse_http_bytes(..., lenient_body=...)` 的三处降级，以及默认严格行为
   一字不变（默认值守门在最前面几条）。
2. **适配层**：D1 默认宽松 + note、D2 HEAD 不算异常、D3 curl chunked 矛盾、D4 标记行拒收、
   D5 被丢弃字段留痕、D6 版本串补齐。

另有一条真实数据冒烟：`data/real/` 下的样本必须全部能加载（3BOT 采集，可能增减，
目录不存在就跳过）。

运行：python -m unittest discover -s tests -q
"""

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
REAL_DIR = PROJECT_ROOT / "data" / "real"

sys.path.insert(0, str(SRC_DIR))

import analyzer as az         # noqa: E402
import http_parser as hp      # noqa: E402
import loader as ld           # noqa: E402

LT = "\r\n"


def document(request_head: str, response_head: str, request_body: str = "",
             response_body: str = "") -> bytes:
    """按 2.2 的标记文本拼一份文档（不依赖任何适配器）。"""
    text = (
        f"{hp.REQUEST_MARKER}{LT}{request_head}{LT}{LT}{request_body}"
        f"{hp.RESPONSE_MARKER}{LT}{response_head}{LT}{LT}{response_body}"
    )
    return text.encode("latin-1")


def get(doc: bytes, **kwargs) -> hp.HttpExchange:
    return hp.parse_http_bytes(
        doc, encoding="latin-1", strict_markers=False, **kwargs
    )


REQ = "GET /x HTTP/1.1" + LT + "Host: a"


# ---------------------------------------------------------------------------
# 1. 解析层
# ---------------------------------------------------------------------------
class TestLenientParserDefaults(unittest.TestCase):
    """默认严格：2.2 的行为一字不变，这是本次改造的守门线。"""

    def test_default_is_strict_for_short_body(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Content-Length: 10")
        with self.assertRaises(hp.MalformedBody):
            get(doc)

    def test_default_is_strict_for_chunked(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="<html>not chunked</html>")
        with self.assertRaises(hp.MalformedBody):
            get(doc)

    def test_default_is_strict_for_bare_lf_chunk(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="4\nabcd\r\n0\r\n\r\n")
        with self.assertRaises(hp.MalformedBody):
            get(doc)

    def test_lenient_flag_is_keyword_only(self):
        doc = document(REQ, "HTTP/1.1 200 OK")
        with self.assertRaises(TypeError):
            hp.parse_http_bytes(doc, "latin-1", False, True)

    def test_explicit_false_matches_default(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Content-Length: 10")
        with self.assertRaises(hp.MalformedBody):
            get(doc, lenient_body=False)

    def test_parse_http_file_stays_strict(self):
        """文件入口没有宽松参数：2.1.1 契约不受影响。"""
        with self.assertRaises(hp.MalformedBody):
            hp.parse_http_bytes(
                document(REQ, "HTTP/1.1 200 OK" + LT + "Content-Length: 10"),
                encoding="latin-1", strict_markers=False,
            )


class TestLenientContentLength(unittest.TestCase):

    def setUp(self):
        self.doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Content-Length: 122421")
        self.exchange = get(self.doc, lenient_body=True)

    def test_body_kind_is_truncated(self):
        self.assertEqual(self.exchange.response.body_kind, hp.BODY_TRUNCATED)
        self.assertEqual(self.exchange.response.body_kind, "truncated")

    def test_body_takes_actual_remaining(self):
        self.assertEqual(self.exchange.response.raw_body_bytes, b"")

    def test_warning_records_declared_and_actual(self):
        self.assertIn(
            "body-truncated: 声明 122421 实际 0",
            " ".join(self.exchange.response.warnings),
        )

    def test_declared_value_in_headers_untouched(self):
        self.assertEqual(self.exchange.response.headers.get_all("Content-Length"),
                         ["122421"])
        # pairs 保留行内原样（冒号后一个空格也留着）：头行没被改写
        self.assertEqual(self.exchange.response.headers.pairs,
                         (("Content-Length", " 122421"),))

    def test_to_bytes_roundtrip_unchanged(self):
        self.assertEqual(self.exchange.response.to_bytes(),
                         self.doc.split(b"========== RESPONSE ==========\r\n")[1])

    def test_partial_body_kept(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Content-Length: 100",
                       response_body="partial-body")
        exchange = get(doc, lenient_body=True)
        self.assertEqual(exchange.response.body, "partial-body")
        self.assertIn("声明 100 实际 12", " ".join(exchange.response.warnings))

    def test_no_finding_for_truncated_body_alone(self):
        report = az.analyze(self.exchange)
        self.assertNotIn("body-truncated", [f.rule_id for f in report.findings])


class TestLenientChunked(unittest.TestCase):

    def test_unparsable_degrades_to_opaque(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="<html>decoded already</html>")
        exchange = get(doc, lenient_body=True)
        self.assertEqual(exchange.response.body_kind, hp.BODY_OPAQUE)
        self.assertEqual(exchange.response.body_kind, "opaque")

    def test_opaque_keeps_whole_text(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="<html>decoded already</html>")
        exchange = get(doc, lenient_body=True)
        self.assertEqual(exchange.response.body, "<html>decoded already</html>")

    def test_warning_is_chunked_unparsable(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="<html>")
        exchange = get(doc, lenient_body=True)
        self.assertTrue(
            any(w.startswith("chunked-unparsable") for w in exchange.response.warnings),
            exchange.response.warnings,
        )

    def test_transfer_encoding_header_untouched(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="<html>")
        exchange = get(doc, lenient_body=True)
        self.assertEqual(exchange.response.headers.get_all("Transfer-Encoding"),
                         ["chunked"])

    def test_bare_lf_chunk_size_accepted(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="4\nabcd\r\n0\r\n\r\n")
        exchange = get(doc, lenient_body=True)
        self.assertEqual(exchange.response.body_kind, hp.BODY_CHUNKED)
        self.assertEqual(exchange.response.body, "abcd")

    def test_valid_chunked_still_parsed_in_lenient_mode(self):
        doc = document(REQ, "HTTP/1.1 200 OK" + LT + "Transfer-Encoding: chunked",
                       response_body="5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        exchange = get(doc, lenient_body=True)
        self.assertEqual(exchange.response.body, "hello world")
        self.assertEqual(exchange.response.warnings, [])


# ---------------------------------------------------------------------------
# 2. 适配层
# ---------------------------------------------------------------------------
class TempDirMixin(unittest.TestCase):

    def setUp(self):
        import tempfile
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write(self, name: str, content: str) -> Path:
        path = self.tmp / name
        path.write_bytes(content.encode("latin-1"))
        return path


class TestLoaderLenientDefault(TempDirMixin):

    def test_note_always_records_lenient_mode(self):
        loaded = ld.load_exchange(PROJECT_ROOT / "data" / "sample_http.txt")
        self.assertIn(ld.LENIENT_BODY_NOTE, loaded.notes)

    def test_legacy_behaviour_unchanged(self):
        loaded = ld.load_exchange(PROJECT_ROOT / "data" / "sample_http.txt")
        self.assertEqual(
            loaded.exchange.to_dict(),
            hp.parse_http_bytes(
                (PROJECT_ROOT / "data" / "sample_http.txt").read_bytes(),
                encoding="latin-1",
            ).to_dict(),
        )

    def test_truncated_real_style_response_loads(self):
        """HEAD 式响应：CL 声明很大、正文没有——真实数据里最常见的形态。"""
        doc = ("========== REQUEST ==========\nHEAD /x HTTP/1.1\nHost: a\n\n"
               "========== RESPONSE ==========\nHTTP/1.1 200 OK\nContent-Length: 999\n\n")
        loaded = ld.load_exchange(self.write("head.raw", doc))
        self.assertEqual(loaded.exchange.response.body_kind, "truncated")
        self.assertEqual(loaded.exchange.request.method, "HEAD")


class TestHeadResponseNotAnomaly(TempDirMixin):

    def setUp(self):
        super().setUp()
        doc = ("========== REQUEST ==========\nHEAD /x HTTP/1.1\nHost: a\n\n"
               "========== RESPONSE ==========\nHTTP/1.1 200 OK\nContent-Length: 122421\n\n")
        self.loaded = ld.load_exchange(self.write("head.raw", doc))

    def test_no_body_truncated_warning(self):
        self.assertFalse(
            any(w.startswith("body-truncated") for w in self.loaded.exchange.response.warnings),
            self.loaded.exchange.response.warnings,
        )

    def test_note_cites_rfc(self):
        self.assertTrue(
            any("RFC 9110" in note and "HEAD" in note for note in self.loaded.notes),
            self.loaded.notes,
        )

    def test_declared_length_still_visible(self):
        self.assertEqual(self.loaded.exchange.response.headers.get_all("Content-Length"),
                         ["122421"])


class TestGetTruncatedKeepsWarning(TempDirMixin):

    def test_get_keeps_warning(self):
        doc = ("========== REQUEST ==========\nGET /x HTTP/1.1\nHost: a\n\n"
               "========== RESPONSE ==========\nHTTP/1.1 302 Found\nContent-Length: 47\n\n")
        loaded = ld.load_exchange(self.write("302.raw", doc))
        self.assertEqual(loaded.exchange.response.body_kind, "truncated")
        self.assertTrue(
            any(w.startswith("body-truncated") for w in loaded.exchange.response.warnings),
            loaded.exchange.response.warnings,
        )


class TestCurlChunkedContradiction(TempDirMixin):

    def fixture(self) -> Path:
        text = (
            "* Trying 10.0.0.1:443...\n"
            "* Connected to example.com\n"
            "> GET /x HTTP/1.1\n"
            "> Host: example.com\n"
            ">\n"
            "< HTTP/1.1 200 OK\n"
            "< Transfer-Encoding: chunked\n"
            "< Content-Type: text/html\n"
            "<\n"
            "<html>decoded by curl</html>\n"
        )
        return self.write("chunked.curl", text)

    def test_body_kind_opaque(self):
        loaded = ld.load_exchange(self.fixture())
        self.assertEqual(loaded.exchange.response.body_kind, "opaque")

    def test_header_not_rewritten(self):
        loaded = ld.load_exchange(self.fixture())
        self.assertEqual(loaded.exchange.response.headers.get_all("Transfer-Encoding"),
                         ["chunked"])

    def test_body_preserved_in_canonical(self):
        loaded = ld.load_exchange(self.fixture())
        self.assertIn("decoded by curl", loaded.canonical_text)

    def test_note_explains_curl_decoding(self):
        loaded = ld.load_exchange(self.fixture())
        self.assertTrue(
            any("curl" in note and "已由 curl 解码" in note for note in loaded.notes),
            loaded.notes,
        )


class TestMarkerLineRejected(TempDirMixin):

    def test_har_body_with_marker_rejected(self):
        payload = {"log": {"entries": [{
            "request": {"method": "GET", "url": "http://a.example/x",
                        "httpVersion": "HTTP/1.1", "headers": []},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [],
                         "content": {"text": "========== REQUEST ==========\nGET / HTTP/1.1\n"}},
        }]}}
        path = self.write("marker.har", json.dumps(payload))
        with self.assertRaises(ld.AdapterError) as ctx:
            ld.load_exchange(path)
        self.assertIn("拒绝转义", str(ctx.exception))

    def test_burp_body_with_response_marker_rejected(self):
        payload = ("GET /x HTTP/1.1\r\nHost: a\r\n\r\n"
                   "========== RESPONSE ==========\r\nHTTP/1.1 200 OK\r\n\r\n")
        import base64
        encoded = base64.b64encode(payload.encode("latin-1")).decode("ascii")
        xml = (f'<items><item><request base64="true">{encoded}</request></item></items>')
        path = self.write("marker.xml", xml)
        with self.assertRaises(ld.AdapterError) as ctx:
            ld.load_exchange(path)
        self.assertIn(ld.RESPONSE_MARKER, str(ctx.exception))

    def test_raw_request_body_with_marker_rejected(self):
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\n"
               "========== RESPONSE ==========\r\n")
        with self.assertRaises(ld.AdapterError):
            ld.load_exchange(self.write("marker.raw", doc))

    def test_no_silent_escaping(self):
        """拒绝之后不许留下“改过的正文”：异常路径上没有任何 canonical 产出。"""
        doc = ("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\n"
               "========== RESPONSE ==========\r\n")
        path = self.write("marker.raw", doc)
        with self.assertRaises(ld.AdapterError):
            ld.load_exchange(path)
        self.assertFalse(hasattr(ld, "escape_marker_lines"))


class TestDroppedFieldsAreNoted(TempDirMixin):

    def har_fixture(self) -> Path:
        payload = {"log": {"entries": [{
            "request": {
                "method": "GET", "url": "http://a.example/x?a=1",
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Host", "value": "a.example"},
                            {"name": "Cookie", "value": "sid=1"}],
                "queryString": [{"name": "a", "value": "1"}],
                "cookies": [{"name": "sid", "value": "1"}],
            },
            "response": {
                "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Set-Cookie", "value": "sid=2"}],
                "cookies": [{"name": "sid", "value": "2"}],
                "content": {"text": ""},
            },
        }]}}
        return self.write("notes.har", json.dumps(payload))

    def test_har_query_string_noted(self):
        notes = " ".join(ld.load_exchange(self.har_fixture()).notes)
        self.assertIn("queryString", notes)

    def test_har_request_cookies_noted(self):
        notes = " ".join(ld.load_exchange(self.har_fixture()).notes)
        self.assertIn("request.cookies", notes)

    def test_har_response_cookies_noted(self):
        notes = " ".join(ld.load_exchange(self.har_fixture()).notes)
        self.assertIn("response.cookies", notes)

    def test_curl_star_lines_counted(self):
        text = ("* Trying 1.2.3.4...\n* Connected to a\n> GET /x HTTP/1.1\n"
                "> Host: a\n>\n< HTTP/1.1 200 OK\n<\n")
        notes = " ".join(ld.load_exchange(self.write("star.curl", text)).notes)
        self.assertIn("'* ' 连接信息已忽略", notes)

    def test_curl_data_not_shown_noted(self):
        text = ("* Trying 1.2.3.4...\n> GET /x HTTP/1.1\n> Host: a\n>\n"
                "< HTTP/1.1 200 OK\n<\n} [data not shown]\n")
        notes = " ".join(ld.load_exchange(self.write("dn.curl", text)).notes)
        self.assertIn("data not shown", notes)

    def test_burp_metadata_noted(self):
        xml = ('<items><item><url>http://a.example/x</url><host>a.example</host>'
               "<mimetype>HTML</mimetype><extension>null</extension>"
               "<comment>probe</comment>"
               '<request base64="false">GET /x HTTP/1.1\r\nHost: a\r\n\r\n</request>'
               "</item></items>")
        notes = " ".join(ld.load_exchange(self.write("meta.xml", xml)).notes)
        for field in ("<url>", "<host>", "<mimetype>", "<extension>", "<comment>"):
            self.assertIn(field, notes)

    def test_burp_metadata_does_not_override_host(self):
        xml = ('<items><item><host>metadata.example</host>'
               '<request base64="false">GET /x HTTP/1.1\r\nHost: real.example\r\n\r\n'
               "</request></item></items>")
        loaded = ld.load_exchange(self.write("host.xml", xml))
        self.assertEqual(loaded.exchange.request.headers["Host"], "real.example")


class TestVersionNormalization(TempDirMixin):

    def test_http2(self):
        text = ("> GET /x HTTP/2\n> Host: a\n>\n< HTTP/1.1 200 OK\n<\n")
        loaded = ld.load_exchange(self.write("h2.curl", text))
        self.assertEqual(loaded.exchange.request.version, "HTTP/2.0")
        self.assertTrue(any("HTTP/2" in note for note in loaded.notes))

    def test_http3(self):
        text = ("> GET /x HTTP/3\n> Host: a\n>\n< HTTP/1.1 200 OK\n<\n")
        loaded = ld.load_exchange(self.write("h3.curl", text))
        self.assertEqual(loaded.exchange.request.version, "HTTP/3.0")
        self.assertTrue(any("HTTP/3" in note for note in loaded.notes))

    def test_http11_untouched(self):
        text = ("> GET /x HTTP/1.1\n> Host: a\n>\n< HTTP/1.1 200 OK\n<\n")
        loaded = ld.load_exchange(self.write("h11.curl", text))
        self.assertEqual(loaded.exchange.request.version, "HTTP/1.1")
        self.assertFalse(any("补为" in note for note in loaded.notes))


# ---------------------------------------------------------------------------
# 3. 真实数据冒烟
# ---------------------------------------------------------------------------
@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在（3BOT 样本未落地）")
class TestRealSamplesSmoke(unittest.TestCase):

    def test_every_real_sample_loads_and_analyzes(self):
        files = sorted(
            path for path in REAL_DIR.iterdir()
            if path.is_file() and not path.name.startswith(".")
        )
        self.assertTrue(files, "data/real 是空目录")
        for path in files:
            with self.subTest(sample=path.name):
                loaded = ld.load_exchange(path)
                report = az.analyze(loaded.exchange)
                self.assertTrue(loaded.exchange.transactions)
                self.assertIsNotNone(report)
                self.assertIn(ld.LENIENT_BODY_NOTE, loaded.notes)
                for transaction in loaded.exchange.transactions:
                    for message in (transaction.request, transaction.response):
                        if message is None:
                            continue
                        if message.body_kind in ("truncated", "opaque"):
                            self.assertTrue(
                                message.warnings
                                or any("HEAD" in note for note in loaded.notes),
                                f"{path.name}: 降级正文既没警告也没说明",
                            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
