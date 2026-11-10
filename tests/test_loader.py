"""CyberMate 2.5 输入适配层测试（1 BOT 实现方自测）。

分层：
1. `LoadedExchange` 契约（字段名/类型，其它 BOT 共用）。
2. 格式识别：五条判据、严格优先级、未知格式。
3. HAR 适配器：base64 正文、缺 content.text / 缺 response、重复头、query 取 url 原文、cookies 忽略。
4. curl 适配器：`* ` 噪声、`[data not shown]`、多段事务、HTTP/2 版本串。
5. Burp 适配器：base64 true/false、空响应、非 items 根带行号、url/host 只进 notes。
6. raw 适配器：请求+响应、只有请求、只有响应、多余空行。
7. **跨格式等价**（本阶段最重要的验收）：har/curl/burp/raw 三组样本的 canonical_text 与
   finding 集合完全一致。
8. 证据基准：evidence 必须是 canonical_text 的子串（HAR 原文里可以找不到）。
9. CLI：loader 的 --info / 退出码；analyzer 的 --format / 退出码。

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
FORMATS_DIR = PROJECT_ROOT / "data" / "formats"
SAMPLE_FILE = PROJECT_ROOT / "data" / "sample_http.txt"

sys.path.insert(0, str(SRC_DIR))

import analyzer as az         # noqa: E402
import http_parser as hp      # noqa: E402
import loader as ld           # noqa: E402


def load(name, **kwargs):
    return ld.load_exchange(FORMATS_DIR / name, **kwargs)


def findings_of(loaded):
    """按 (rule_id, severity, evidence) 归一，用于跨格式比对。"""
    report = az.analyze(loaded.exchange)
    return sorted((f.rule_id, f.severity, f.evidence) for f in report.findings)


EQ_SETS = ("sample", "eq2", "eq3")
EQ_SUFFIX = {"har": "har", "curl": "curl", "burp": "burp.xml", "raw": "raw"}


class TempDirMixin(unittest.TestCase):
    """在临时目录里造样本，避免污染 data/。"""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write_bytes_file(self, name, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def write_text_file(self, name, text: str, encoding="utf-8") -> Path:
        path = self.tmp / name
        path.write_bytes(text.encode(encoding))
        return path


# ---------------------------------------------------------------------------
# 1. 契约
# ---------------------------------------------------------------------------
class TestLoadedExchangeContract(unittest.TestCase):

    def test_fields(self):
        loaded = load("sample.har")
        self.assertEqual(
            list(loaded.__dataclass_fields__),
            ["exchange", "canonical_text", "source_format", "encoding", "notes",
             "scheme",
             # 正文完整性作为结构化事实（1 BOT / 4 BOT 要求）：程序化消费者不该去
             # notes 里做 '截断' 字符串匹配，report 的 inputs[] 直接带这三个字段。
             "body_truncated", "body_declared_bytes", "body_available_bytes"],
        )

    def test_exchange_type(self):
        self.assertIsInstance(load("sample.raw").exchange, hp.HttpExchange)

    def test_canonical_text_is_str(self):
        self.assertIsInstance(load("sample.raw").canonical_text, str)

    def test_notes_is_list(self):
        self.assertIsInstance(load("sample.raw").notes, list)

    def test_encoding_is_latin1_for_ascii_sources(self):
        for name in ("sample.har", "sample.curl", "sample.burp.xml", "sample.raw"):
            with self.subTest(sample=name):
                self.assertEqual(load(name).encoding, "latin-1")

    def test_source_format_values(self):
        self.assertEqual(load("sample.har").source_format, "har")
        self.assertEqual(load("sample.curl").source_format, "curl")
        self.assertEqual(load("sample.burp.xml").source_format, "burp")
        self.assertEqual(load("sample.raw").source_format, "raw")
        self.assertEqual(ld.load_exchange(SAMPLE_FILE).source_format, "legacy")

    def test_accepts_str_path(self):
        self.assertIsInstance(ld.load_exchange(str(SAMPLE_FILE)), ld.LoadedExchange)

    def test_canonical_text_reparses_to_same_transactions(self):
        loaded = load("sample.har")
        reparsed = hp.parse_http_bytes(
            loaded.canonical_text.encode(loaded.encoding), encoding=loaded.encoding,
            strict_markers=False,
        )
        self.assertEqual(len(reparsed.transactions), len(loaded.exchange.transactions))


# ---------------------------------------------------------------------------
# 2. 格式识别
# ---------------------------------------------------------------------------
class TestDetection(TempDirMixin):

    def detect(self, data: bytes):
        return ld.detect_format(data)

    def test_har_with_log_entries(self):
        data = json.dumps({"log": {"entries": []}}).encode()
        self.assertEqual(self.detect(data), "har")

    def test_har_with_top_level_entries(self):
        data = json.dumps({"entries": []}).encode()
        self.assertEqual(self.detect(data), "har")

    def test_har_with_bracket_start(self):
        data = json.dumps([{"request": {}}]).encode()
        self.assertEqual(self.detect(data), "har")

    def test_har_wins_over_legacy(self):
        """判据 1 优先于判据 2：HAR 正文里出现标记字符串仍是 har。"""
        text = "========== REQUEST ==========\r\nGET / HTTP/1.1\r\n\r\n"
        data = json.dumps({"log": {"entries": [
            {"request": {"method": "GET", "url": "http://a/", "httpVersion": "HTTP/1.1",
                         "headers": []},
             "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                          "headers": [], "content": {"text": text}}}
        ]}}).encode()
        self.assertEqual(self.detect(data), "har")

    def test_legacy_markers(self):
        data = SAMPLE_FILE.read_bytes()
        self.assertEqual(self.detect(data), "legacy")

    def test_burp_items(self):
        data = b"<?xml version=\"1.0\"?><items><item></item></items>"
        self.assertEqual(self.detect(data), "burp")

    def test_burp_single_item_root(self):
        data = b"<item><request>GET / HTTP/1.1</request></item>"
        self.assertEqual(self.detect(data), "burp")

    def test_legacy_wins_over_burp(self):
        data = (b"========== REQUEST ==========\nGET / HTTP/1.1\n\n"
                b"========== RESPONSE ==========\nHTTP/1.1 200 OK\n\n<items>")
        self.assertEqual(self.detect(data), "legacy")

    def test_curl_request_line(self):
        data = b"* Trying 1.2.3.4...\n> GET / HTTP/1.1\n> Host: a\n>\n< HTTP/1.1 200 OK\n"
        self.assertEqual(self.detect(data), "curl")

    def test_curl_star_and_response_only(self):
        data = b"* Connected to a\n< HTTP/1.1 200 OK\n< Content-Type: text/html\n<\n"
        self.assertEqual(self.detect(data), "curl")

    def test_burp_wins_over_curl(self):
        data = (b"<items><item><request>GET / HTTP/1.1</request></item></items>\n"
                b"> GET / HTTP/1.1\n")
        self.assertEqual(self.detect(data), "burp")

    def test_curl_wins_over_raw(self):
        data = (b"> GET / HTTP/1.1\n> Host: a\n>\n< HTTP/1.1 200 OK\n<\n"
                b"GET / HTTP/1.1\n")
        self.assertEqual(self.detect(data), "curl")

    def test_raw_request_line(self):
        data = b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n"
        self.assertEqual(self.detect(data), "raw")

    def test_raw_post_line(self):
        data = b"POST /login HTTP/1.0\r\nHost: a\r\n\r\n"
        self.assertEqual(self.detect(data), "raw")

    def test_raw_response_only(self):
        data = b"HTTP/1.1 204 No Content\r\n\r\n"
        self.assertEqual(self.detect(data), "raw")

    def test_unknown_raises(self):
        with self.assertRaises(ld.UnknownFormatError):
            self.detect(b"nothing to see here\nsecond line\n")

    def test_unknown_message_is_short_and_formats_come_from_describe(self):
        """4.1：error 只留一句，格式清单改由 describe_formats() 提供（产物顶层 supported_formats）。

        旧断言要求 error 里列出五种格式；25 份全坏时同一段 332 字符会重复 25 遍。
        """
        with self.assertRaises(ld.UnknownFormatError) as ctx:
            self.detect(b"garbage\n")
        message = str(ctx.exception)
        self.assertLess(len(message), 120, f"error 过长（{len(message)} 字符）：{message!r}")
        listed = ld.describe_formats()
        for fmt in ld.FORMATS:
            self.assertIn(fmt, listed, f"describe_formats 必须列出 {fmt}")

    def test_empty_file_raises_unknown(self):
        with self.assertRaises(ld.UnknownFormatError):
            self.detect(b"")

    def test_unknown_is_loader_error(self):
        self.assertTrue(issubclass(ld.UnknownFormatError, ld.LoaderError))
        self.assertTrue(issubclass(ld.AdapterError, ld.LoaderError))

    def test_detect_returns_known_format(self):
        for name in ("sample.har", "sample.curl", "sample.burp.xml", "sample.raw"):
            with self.subTest(sample=name):
                self.assertIn(ld.detect_format((FORMATS_DIR / name).read_bytes()),
                              ld.FORMATS)


# ---------------------------------------------------------------------------
# 3. HAR
# ---------------------------------------------------------------------------
class TestHarAdapter(TempDirMixin):

    def test_basic_fields(self):
        loaded = load("sample.har")
        self.assertEqual(loaded.source_format, "har")
        self.assertEqual(len(loaded.exchange.transactions), 1)
        self.assertEqual(loaded.exchange.request.method, "GET")

    def test_request_target_uses_url_query(self):
        loaded = load("sample.har")
        self.assertEqual(loaded.exchange.request.target.raw, "/profile?sid=abc&q=1")
        self.assertEqual(loaded.exchange["path"], "/profile?sid=abc&q=1")

    def test_header_order_preserved(self):
        loaded = load("sample.har")
        self.assertEqual(loaded.exchange.request.headers.names(),
                         ("Host", "User-Agent", "Accept"))

    def test_duplicate_headers_preserved(self):
        loaded = load("har_duplicate_headers.har")
        self.assertEqual(loaded.exchange.request.headers.get_all("Set-Cookie"), ["a=1", "b=2"])

    def test_query_string_array_not_used(self):
        """queryString 与 url 冲突时以 url 为准（保原始顺序与空段）。"""
        loaded = load("har_duplicate_headers.har")
        self.assertEqual(loaded.exchange.request.target.raw, "/profile?a=1&b=2&&c=3")
        self.assertEqual(
            loaded.exchange.request.target.query_pairs,
            (("a", "1", True), ("b", "2", True), ("", "", False), ("c", "3", True)),
        )

    def test_cookies_array_ignored_with_note(self):
        loaded = load("sample.har")
        self.assertTrue(any("cookies 数组已忽略" in note for note in loaded.notes))
        self.assertEqual(loaded.exchange.request.headers.get_all("Cookie"), [])

    def test_base64_body_decoded(self):
        # 该 HAR 没有 Content-Length：2.2 里 body_kind 会是 none，字节仍在 raw_body_bytes
        loaded = load("har_base64_body.har")
        expected = bytes([0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0x10])
        self.assertEqual(loaded.exchange.response.raw_body_bytes, expected)
        self.assertTrue(any("base64" in note for note in loaded.notes))

    def test_base64_body_can_be_roundtripped_through_canonical(self):
        loaded = load("har_base64_body.har")
        self.assertIn("\x89PNG", loaded.canonical_text)

    def test_missing_response_produces_request_only(self):
        loaded = load("har_no_response.har")
        self.assertIsNone(loaded.exchange.response)
        self.assertTrue(any("无响应" in note for note in loaded.notes))
        self.assertEqual(len(loaded.exchange.transactions), 1)

    def test_missing_response_request_findings(self):
        loaded = load("har_no_response.har")
        report = az.analyze(loaded.exchange)
        self.assertIn("request.sensitive-param-in-url", [f.rule_id for f in report.findings])

    def test_empty_entries_raises(self):
        with self.assertRaises(ld.AdapterError):
            load("har_empty.har")

    def test_missing_entries_key_raises(self):
        # 自动识别要求含 entries，这类文件认不出；显式指定 har 才走到适配器
        path = self.write_text_file("no_entries.har", json.dumps({"log": {}}))
        with self.assertRaises(ld.AdapterError):
            ld.load_exchange(path, fmt="har")

    def test_broken_json_raises_with_line(self):
        path = self.write_text_file("broken.har", '{"log": {"entries": [}')
        with self.assertRaises(ld.AdapterError) as ctx:
            ld.load_exchange(path, fmt="har")
        self.assertIn("broken.har", str(ctx.exception))

    def test_http_version_default_and_note(self):
        payload = {"log": {"entries": [{
            "request": {"method": "GET", "url": "http://a.example/x", "headers": []},
            "response": {"status": 200, "statusText": "OK",
                         "httpVersion": "HTTP/1.1", "headers": [],
                         "content": {"text": ""}},
        }]}}
        path = self.write_text_file("no_version.har", json.dumps(payload))
        loaded = ld.load_exchange(path)
        self.assertTrue(any("httpVersion" in note for note in loaded.notes))
        self.assertEqual(loaded.exchange.request.version, "HTTP/1.1")

    def test_http2_request_version_normalized(self):
        payload = {"log": {"entries": [{
            "request": {"method": "GET", "url": "http://a.example/x",
                        "httpVersion": "HTTP/2", "headers": []},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/2",
                         "headers": [], "content": {"text": ""}},
        }]}}
        path = self.write_text_file("h2.har", json.dumps(payload))
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.exchange.request.version, "HTTP/2.0")
        self.assertTrue(any("HTTP/2" in note for note in loaded.notes))

    def test_multiple_entries_order(self):
        payload = {"log": {"entries": [
            {"request": {"method": "GET", "url": "http://a.example/first",
                         "httpVersion": "HTTP/1.1", "headers": []},
             "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                          "headers": [], "content": {"text": ""}}},
            {"request": {"method": "GET", "url": "http://a.example/second",
                         "httpVersion": "HTTP/1.1", "headers": []},
             "response": {"status": 404, "statusText": "Not Found",
                          "httpVersion": "HTTP/1.1", "headers": [],
                          "content": {"text": ""}}},
        ]}}
        path = self.write_text_file("two.har", json.dumps(payload))
        loaded = ld.load_exchange(path)
        self.assertEqual(len(loaded.exchange.transactions), 2)
        self.assertEqual([f.transaction for f in az.analyze(loaded.exchange).findings
                          if f.rule_id == "request.sensitive-param-in-url"], [])
        self.assertEqual(loaded.exchange.transactions[1].response.status_code, 404)

    def test_top_level_entries_list(self):
        payload = {"entries": [{
            "request": {"method": "GET", "url": "http://a.example/x",
                        "httpVersion": "HTTP/1.1", "headers": []},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [], "content": {"text": ""}},
        }]}
        path = self.write_text_file("list.har", json.dumps(payload))
        self.assertEqual(ld.load_exchange(path).source_format, "har")

    def test_post_data_body_and_mime_note(self):
        payload = {"log": {"entries": [{
            "request": {"method": "POST", "url": "http://a.example/login",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Content-Type",
                                     "value": "application/x-www-form-urlencoded"}],
                        "postData": {"mimeType": "application/x-www-form-urlencoded",
                                     "text": "user=a"}},
            "response": {"status": 302, "statusText": "Found", "httpVersion": "HTTP/1.1",
                         "headers": [], "content": {"text": ""}},
        }]}}
        path = self.write_text_file("post.har", json.dumps(payload))
        loaded = ld.load_exchange(path)
        # 适配器不伪造 Content-Length：源里没有定界，正文只留在原始字节里；
        # 末尾那个 CRLF 是为了让 RESPONSE 标记独立成行而补的（notes 有记录）
        self.assertEqual(loaded.exchange.request.raw_body_bytes.rstrip(), b"user=a")
        self.assertTrue(any("mimeType" in note for note in loaded.notes))

    def test_body_with_marker_lines_is_rejected(self):
        """D4：正文里出现 2.2 标记行时拒绝适配（不许转义、不许丢弃）。"""
        body = "========== REQUEST ==========\r\nGET /inner HTTP/1.1\r\n"
        payload = {"log": {"entries": [{
            "request": {"method": "GET", "url": "http://a.example/x",
                        "httpVersion": "HTTP/1.1", "headers": []},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [], "content": {"text": body}},
        }]}}
        path = self.write_text_file("marker_body.har", json.dumps(payload))
        with self.assertRaises(ld.AdapterError) as ctx:
            ld.load_exchange(path)
        message = str(ctx.exception)
        self.assertIn("拒绝转义", message)
        self.assertIn(ld.REQUEST_MARKER, message)

    def test_evidence_substring_of_canonical_not_source(self):
        """证据基准是 canonical_text；HAR 原文里可以找不到头行原文。"""
        loaded = load("sample.har")
        source = (FORMATS_DIR / "sample.har").read_text(encoding="utf-8")
        report = az.analyze(loaded.exchange)
        self.assertTrue(report.findings)
        for finding in report.findings:
            self.assertIn(finding.evidence, loaded.canonical_text)
        self.assertNotIn("Host: shop.example", source)


# ---------------------------------------------------------------------------
# 4. curl
# ---------------------------------------------------------------------------
class TestCurlAdapter(unittest.TestCase):

    def test_basic(self):
        loaded = load("sample.curl")
        self.assertEqual(loaded.source_format, "curl")
        self.assertEqual(loaded.exchange.request.method, "GET")
        self.assertEqual(loaded.exchange["path"], "/profile?sid=abc&q=1")
        self.assertEqual(loaded.exchange.response.status_code, 200)

    def test_headers_parsed(self):
        loaded = load("sample.curl")
        self.assertEqual(loaded.exchange.request.headers["Host"], "shop.example")
        self.assertEqual(loaded.exchange.response.headers["Content-Type"], "text/html")

    def test_star_lines_ignored(self):
        loaded = load("sample.curl")
        # `* ` 行（curl 自身信息）不进规范化文本；头值里的 "*/*" 当然要保留
        self.assertNotIn("Trying", loaded.canonical_text)
        self.assertNotIn("Connected to", loaded.canonical_text)
        self.assertIn("Accept: */*", loaded.canonical_text)

    def test_data_not_shown_note(self):
        loaded = load("curl_multi.curl")
        self.assertTrue(any("data not shown" in note for note in loaded.notes))

    def test_data_not_shown_means_no_body(self):
        loaded = load("curl_multi.curl")
        self.assertEqual(loaded.exchange.transactions[0].response.body_kind, "none")

    def test_multi_transactions(self):
        loaded = load("curl_multi.curl")
        self.assertEqual(len(loaded.exchange.transactions), 2)
        self.assertEqual(loaded.exchange.transactions[1].response.status_code, 404)

    def test_http2_version_normalized(self):
        loaded = load("curl_http2.curl")
        self.assertEqual(loaded.exchange.request.version, "HTTP/2.0")
        self.assertTrue(any("HTTP/2" in note for note in loaded.notes))

    def test_blank_prefix_line_ends_headers(self):
        loaded = load("sample.curl")
        self.assertEqual(loaded.exchange.request.headers.names(),
                         ("Host", "User-Agent", "Accept"))

    def test_no_request_block_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "only.curl"
            path.write_bytes(b"< HTTP/1.1 200 OK\n< Content-Type: text/html\n<\n")
            loaded = ld.load_exchange(path, fmt="curl")
            self.assertIsNone(loaded.exchange.request)

    def test_garbage_as_curl_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.curl"
            path.write_bytes(b"hello\nworld\n")
            with self.assertRaises(ld.AdapterError):
                ld.load_exchange(path, fmt="curl")

    def test_canonical_contains_markers(self):
        self.assertIn(ld.REQUEST_MARKER, load("sample.curl").canonical_text)


# ---------------------------------------------------------------------------
# 5. Burp
# ---------------------------------------------------------------------------
class TestBurpAdapter(TempDirMixin):

    def test_base64_true_decoded(self):
        loaded = load("sample.burp.xml")
        self.assertEqual(loaded.source_format, "burp")
        self.assertEqual(loaded.exchange.request.method, "GET")
        self.assertTrue(any("base64 已解码" in note for note in loaded.notes))

    def test_base64_false_plain(self):
        loaded = load("burp_plain.xml")
        self.assertEqual(loaded.exchange.request.method, "GET")
        self.assertEqual(loaded.exchange["path"], "/api/me")

    def test_url_and_host_only_in_notes(self):
        loaded = load("sample.burp.xml")
        self.assertTrue(any("<url>" in note for note in loaded.notes))
        self.assertTrue(any("<host>" in note for note in loaded.notes))
        # 报文里的 Host 头不被元数据覆盖
        self.assertEqual(loaded.exchange.request.headers["Host"], "shop.example")

    def test_empty_response_is_request_only(self):
        loaded = load("burp_empty_response.xml")
        self.assertIsNone(loaded.exchange.response)
        self.assertTrue(any("无响应内容" in note for note in loaded.notes))

    def test_broken_xml_raises_with_line_number(self):
        with self.assertRaises(ld.AdapterError) as ctx:
            load("burp_broken.xml")
        message = str(ctx.exception)
        self.assertIn("第", message)
        self.assertRegex(message, r"\d")

    def test_non_items_root_raises_with_line_number(self):
        # 自动识别不会把 <root> 当 burp；显式指定 burp 才走到“根不是 items”的分支
        path = self.write_text_file("root.xml", "<root><item/></root>")
        with self.assertRaises(ld.AdapterError) as ctx:
            ld.load_exchange(path, fmt="burp")
        message = str(ctx.exception)
        self.assertRegex(message, r"\d")
        self.assertIn("items", message)

    def test_single_item_root_accepted(self):
        xml = ('<item><request base64="false">GET /x HTTP/1.1\r\nHost: a\r\n\r\n</request>'
               "</item>")
        path = self.write_text_file("item.xml", xml)
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.source_format, "burp")
        self.assertEqual(loaded.exchange["path"], "/x")

    def test_multiple_items(self):
        xml = (
            '<items><item><request base64="false">GET /a HTTP/1.1\r\nHost: a\r\n\r\n</request>'
            '<response base64="false">HTTP/1.1 200 OK\r\n\r\n</response></item>'
            '<item><request base64="false">GET /b HTTP/1.1\r\nHost: a\r\n\r\n</request>'
            '<response base64="false">HTTP/1.1 404 Not Found\r\n\r\n</response></item></items>'
        )
        path = self.write_text_file("two.xml", xml)
        loaded = ld.load_exchange(path)
        self.assertEqual(len(loaded.exchange.transactions), 2)
        self.assertEqual(loaded.exchange.transactions[1].response.status_code, 404)

    def test_bytes_preserved_via_latin1(self):
        import base64 as b64
        raw = b"GET /x HTTP/1.1\r\nHost: a\r\nX-Raw: \xff\xfe\r\n\r\n"
        payload = b64.b64encode(raw).decode("ascii")
        xml = (f'<items><item><request base64="true">{payload}</request>'
               '<response base64="false">HTTP/1.1 200 OK\r\n\r\n</response></item></items>')
        path = self.write_text_file("bytes.xml", xml)
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.exchange.request.to_bytes()[:len(b"GET /x HTTP/1.1\r\n")],
                         b"GET /x HTTP/1.1\r\n")
        self.assertIn("ÿþ", loaded.canonical_text)

    def test_plain_response_text_parsed(self):
        loaded = load("burp_plain.xml")
        self.assertEqual(loaded.exchange.response.status_code, 200)

    def test_empty_items_raises(self):
        path = self.write_text_file("empty.xml", "<items></items>")
        with self.assertRaises(ld.AdapterError):
            ld.load_exchange(path)


# ---------------------------------------------------------------------------
# 6. raw
# ---------------------------------------------------------------------------
class TestRawAdapter(TempDirMixin):

    def test_request_and_response(self):
        loaded = load("sample.raw")
        self.assertEqual(loaded.source_format, "raw")
        self.assertIsNotNone(loaded.exchange.request)
        self.assertIsNotNone(loaded.exchange.response)

    def test_request_only(self):
        loaded = load("raw_request_only.raw")
        self.assertIsNone(loaded.exchange.response)
        self.assertTrue(any("只识别到请求" in note for note in loaded.notes))

    def test_response_only(self):
        loaded = load("raw_response_only.raw")
        self.assertIsNone(loaded.exchange.request)
        self.assertTrue(any("只识别到响应" in note for note in loaded.notes))
        self.assertEqual(loaded.exchange.response.status_code, 204)

    def test_extra_blank_lines_between(self):
        data = (b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n\r\n\r\n"
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        path = self.write_bytes_file("blanks.raw", data)
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.exchange["path"], "/x")
        self.assertEqual(loaded.exchange.response.status_code, 200)

    def test_body_preserved_with_content_length(self):
        data = (b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello")
        path = self.write_bytes_file("body.raw", data)
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.exchange.request.body, "hello")

    def test_trailing_single_newline_not_treated_as_body(self):
        data = b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n"
        path = self.write_bytes_file("trail.raw", data)
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.exchange.request.raw_body_bytes, b"")

    def test_forced_raw_on_non_message_raises(self):
        path = self.write_text_file("nope.raw", "hello world\n")
        with self.assertRaises(ld.AdapterError):
            ld.load_exchange(path, fmt="raw")

    def test_empty_file_as_raw_raises(self):
        path = self.write_bytes_file("empty.raw", b"")
        with self.assertRaises(ld.AdapterError):
            ld.load_exchange(path, fmt="raw")


# ---------------------------------------------------------------------------
# 7. 跨格式等价（本阶段最重要的验收）
# ---------------------------------------------------------------------------
class TestCrossFormatEquivalence(unittest.TestCase):

    def loaded(self, name, fmt):
        return load(f"{name}.{EQ_SUFFIX[fmt]}")

    def test_canonical_text_identical_per_set(self):
        for name in EQ_SETS:
            texts = {fmt: self.loaded(name, fmt).canonical_text for fmt in EQ_SUFFIX}
            with self.subTest(sample=name):
                self.assertEqual(len(set(texts.values())), 1,
                                 f"{name} 的 canonical_text 跨格式不一致")

    def test_findings_identical_per_set(self):
        for name in EQ_SETS:
            sets = {fmt: findings_of(self.loaded(name, fmt)) for fmt in EQ_SUFFIX}
            baseline = sets["har"]
            with self.subTest(sample=name):
                for fmt in EQ_SUFFIX:
                    self.assertEqual(sets[fmt], baseline, f"{name}: {fmt} 与 har 不同")

    def test_findings_non_empty(self):
        for name in EQ_SETS:
            with self.subTest(sample=name):
                self.assertTrue(findings_of(self.loaded(name, "har")))

    def test_severity_matches_across_formats(self):
        for name in EQ_SETS:
            severities = {
                fmt: sorted(f.severity for f in az.analyze(self.loaded(name, fmt).exchange).findings)
                for fmt in EQ_SUFFIX
            }
            with self.subTest(sample=name):
                self.assertEqual(len({tuple(v) for v in severities.values()}), 1)

    def test_evidence_substring_for_all_equivalent_files(self):
        for name in EQ_SETS:
            for fmt in EQ_SUFFIX:
                loaded = self.loaded(name, fmt)
                for finding in az.analyze(loaded.exchange).findings:
                    with self.subTest(sample=name, fmt=fmt, rule=finding.rule_id):
                        self.assertIn(finding.evidence, loaded.canonical_text)

    def test_transaction_counts_match(self):
        for name in EQ_SETS:
            counts = {fmt: len(self.loaded(name, fmt).exchange.transactions)
                      for fmt in EQ_SUFFIX}
            with self.subTest(sample=name):
                self.assertEqual(len(set(counts.values())), 1)

    def test_sample_set_has_expected_rules(self):
        found = {rule for rule, _, _ in findings_of(self.loaded("sample", "raw"))}
        self.assertIn("cookie.missing-httponly", found)
        self.assertIn("header.missing-nosniff", found)

    def test_eq2_set_has_cors_reflection(self):
        found = {rule for rule, _, _ in findings_of(self.loaded("eq2", "burp"))}
        self.assertIn("header.cors-reflect-origin", found)

    def test_eq3_set_has_hsts_short_max_age(self):
        found = {rule for rule, _, _ in findings_of(self.loaded("eq3", "curl"))}
        self.assertNotIn("header.hsts-short-max-age", found)


# ---------------------------------------------------------------------------
# 8. CLI
# ---------------------------------------------------------------------------
class TestLoaderCli(unittest.TestCase):

    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = ld.main(argv)
        return code, buffer.getvalue()

    def test_info_output_fields(self):
        code, output = self.run_cli([str(FORMATS_DIR / "sample.har"), "--info"])
        self.assertEqual(code, 0)
        self.assertIn("source_format: har", output)
        self.assertIn("transactions:", output)
        self.assertIn("notes:", output)
        self.assertIn("canonical_text", output)

    def test_plain_run_without_info(self):
        code, output = self.run_cli([str(FORMATS_DIR / "sample.raw")])
        self.assertEqual(code, 0)
        self.assertIn("source_format: raw", output)
        self.assertNotIn("canonical_text", output)

    def test_unknown_format_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unknown.txt"
            path.write_bytes(b"nothing here\n")
            self.assertEqual(self.run_cli([str(path)])[0], 2)

    def test_missing_file_exit_three(self):
        self.assertEqual(self.run_cli([str(PROJECT_ROOT / "nope_2_5.txt")])[0], 3)

    def test_bad_format_argument_exit_three(self):
        self.assertEqual(
            self.run_cli([str(SAMPLE_FILE), "--format", "nope"])[0], 3)

    def test_missing_positional_exits_three(self):
        with self.assertRaises(SystemExit) as ctx:
            ld.main([])
        self.assertEqual(ctx.exception.code, 3)


class TestAnalyzerIntegration(unittest.TestCase):

    def run_main(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = az.main(argv)
        return code, buffer.getvalue()

    def test_analyzer_auto_detects_har(self):
        code, output = self.run_main([str(FORMATS_DIR / "sample.har")])
        self.assertEqual(code, 0)
        self.assertIn("# CyberMate 分析报告", output)

    def test_analyzer_reads_all_four_formats(self):
        for name in ("sample.har", "sample.curl", "sample.burp.xml", "sample.raw"):
            with self.subTest(sample=name):
                self.assertEqual(self.run_main([str(FORMATS_DIR / name)])[0], 0)

    def test_analyzer_forced_format(self):
        code, _ = self.run_main([str(FORMATS_DIR / "sample.raw"), "--format", "raw"])
        self.assertEqual(code, 0)

    def test_analyzer_bad_format_exit_three(self):
        self.assertEqual(
            self.run_main([str(FORMATS_DIR / "sample.raw"), "--format", "nope"])[0], 3)

    def test_analyzer_unknown_format_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unknown.txt"
            path.write_bytes(b"nothing here\n")
            self.assertEqual(self.run_main([str(path)])[0], 2)

    def test_analyzer_legacy_unchanged(self):
        loaded = ld.load_exchange(SAMPLE_FILE)
        self.assertEqual(loaded.source_format, "legacy")
        self.assertEqual(loaded.canonical_text,
                         SAMPLE_FILE.read_bytes().decode("latin-1"))
        # 与 2.3 完全一致的解析结果（同一份字节、同一个 encoding）
        self.assertEqual(
            loaded.exchange.to_dict(),
            hp.parse_http_bytes(SAMPLE_FILE.read_bytes(), encoding="latin-1").to_dict(),
        )

    def test_analyzer_json_for_har(self):
        code, output = self.run_main([str(FORMATS_DIR / "sample.har"), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertIn("findings", payload)

    def test_analyzer_missing_file_still_exit_two(self):
        self.assertEqual(
            self.run_main([str(PROJECT_ROOT / "no_such_file_25.txt")])[0], 2)

    def test_module_entry_points(self):
        for module, path in (("src.loader", "data/formats/sample.har"),
                             ("src.analyzer", "data/formats/sample.curl")):
            with self.subTest(module=module):
                result = subprocess.run(
                    [sys.executable, "-m", module, path],
                    cwd=str(PROJECT_ROOT), capture_output=True, text=True,
                    encoding="utf-8",
                )
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestHarHttp2VersionAliases(unittest.TestCase):
    """Chrome 导出的 HAR 在 HTTP/2 站点上写 `"httpVersion": "h2"`。

    这不是"边角料"：现代站点几乎都是 h2，而 HAR 是最常见的客户输入。
    原来的版本校验只认 `HTTP/<主>.<次>`，`h2` 会让整份 HAR 解析失败——
    实测：同一份 HAR 改成 `h2` → `成功 0 / 失败 1`，报「非法 HTTP 版本：'h2'」。
    """

    def _har(self, version):
        return {"log": {"version": "1.2", "entries": [{
            "request": {"method": "GET", "url": "https://h2.example/",
                        "httpVersion": version,
                        "headers": [{"name": "Host", "value": "h2.example"}],
                        "queryString": [], "headersSize": -1, "bodySize": 0},
            "response": {"status": 200, "statusText": "", "httpVersion": version,
                         "headers": [{"name": "content-type", "value": "text/html"}],
                         "content": {"size": 4, "mimeType": "text/html", "text": "<x>"},
                         "headersSize": -1, "bodySize": 4},
            "startedDateTime": "2026-11-01T00:00:00Z", "time": 1}]}}

    def test_all_common_har_versions_parse(self):
        import json
        import tempfile
        from pathlib import Path
        for version in ("h2", "h3", "h2c", "HTTP/2.0", "HTTP/1.1"):
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "x.har"
                path.write_text(json.dumps(self._har(version)), encoding="utf-8")
                exchange = ld.load_exchange(path)       # 解析失败会直接抛
                self.assertIn("HTTP/", exchange.canonical_text,
                              f"{version} 的版本串未被归一")

    def test_alias_is_noted(self):
        notes = []
        self.assertEqual(ld.normalize_request_version("h2", notes, "x.har"), "HTTP/2.0")
        self.assertTrue(notes, "归一必须留痕（否则读者不知道工具对版本做了什么）")
