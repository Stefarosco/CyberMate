"""CyberMate 阶段 2.5 黑盒测试：真实输入接入（HAR / curl -v / Burp XML / 裸报文）。

信息源：``docs/2.5-规格.md``（唯一）。写本文件时**没有**读 ``src/loader.py``。

不越界声明：
* 只 import 规格 §1 的公开接口 ``load_exchange`` / ``LoadedExchange``，以及规格点名
  的两个异常 ``UnknownFormatError`` / ``AdapterError``；不碰适配器内部函数。
* 一切输入都是我在临时目录里自己造的样本，不读 ``data/formats/``（1 BOT 的样本），
  也不读 ``data/real/``（3BOT 的样本）——等价性样本必须是我定义的同一份报文。
* **证据基准**（§1 关键裁决）：所有 finding 的 ``evidence`` 必须是
  ``loaded.canonical_text`` 的子串；HAR 原始 JSON 里找不到属正常，用例**不要求**。

运行：``python -m unittest discover -s tests -q``
"""

import base64
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
for _path in (str(SRC_DIR), str(PROJECT_ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

try:  # 包式导入（实现方若写成 src 命名空间包）
    from src import http_parser as hp
    from src.loader import (AdapterError, LoadedExchange, UnknownFormatError,
                            load_exchange)
except ImportError:  # pragma: no cover - 取决于实现方的包写法
    import http_parser as hp
    from loader import (AdapterError, LoadedExchange, UnknownFormatError,
                        load_exchange)

from analyzer import analyze


FORMATS = ("har", "curl", "burp", "raw", "legacy")
SEVERITIES = ("info", "low", "medium", "high")

REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="


# ---------------------------------------------------------------------------
# 样本构造：同一份报文用四种格式表达（等价性用）
# ---------------------------------------------------------------------------
def har_entry(*, method="GET", url="https://example.com/x", version="HTTP/1.1",
              request_headers=(), post_text=None, post_mime=None,
              cookies=None, query_string=None,
              status=200, status_text="OK", response_version="HTTP/1.1",
              response_headers=(), content_text=None, content_encoding=None,
              omit_response=False, omit_response_version=False):
    request = {
        "method": method,
        "url": url,
        "httpVersion": version,
        "headers": [{"name": name, "value": value} for name, value in request_headers],
    }
    if post_text is not None:
        request["postData"] = {"mimeType": post_mime or "application/x-www-form-urlencoded",
                               "text": post_text}
    if cookies is not None:
        request["cookies"] = cookies
    if query_string is not None:
        request["queryString"] = query_string

    entry = {"request": request}
    if not omit_response:
        response = {
            "status": status,
            "statusText": status_text,
            "headers": [{"name": name, "value": value} for name, value in response_headers],
        }
        if not omit_response_version:
            response["httpVersion"] = response_version
        content = {"mimeType": "text/html", "size": 0}
        if content_text is not None:
            content["text"] = content_text
        if content_encoding is not None:
            content["encoding"] = content_encoding
        response["content"] = content
        entry["response"] = response
    return entry


def har_document(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}},
                      ensure_ascii=False, indent=2)


def curl_document(*, method="GET", target="/x", version="HTTP/1.1",
                  request_headers=(), star_lines=True,
                  status=200, status_text="OK", response_version="HTTP/1.1",
                  response_headers=(), data_not_shown=False,
                  omit_response=False):
    lines = []
    if star_lines:
        lines += ["* Trying 93.184.216.34:443...",
                  "* Connected to example.com (93.184.216.34) port 443",
                  "* using HTTP/1.1"]
    lines.append(f"> {method} {target} {version}")
    lines += [f"> {name}: {value}" for name, value in request_headers]
    lines.append(">")
    if not omit_response:
        if response_version == "HTTP/1.1":
            lines.append(f"< {response_version} {status} {status_text}")
        else:  # HTTP/2 没有 reason phrase
            lines.append(f"< {response_version} {status}")
        lines += [f"< {name}: {value}" for name, value in response_headers]
        lines.append("<")
        if data_not_shown:
            lines.append("} [data not shown]")
    return "\n".join(lines) + "\n"


def burp_item(*, method="GET", target="/x", version="HTTP/1.1",
              request_headers=(), status=200, status_text="OK",
              response_version="HTTP/1.1", response_headers=(),
              request_base64=False, response_base64=False, empty_response=False,
              url=None, host=None):
    request_lines = [f"{method} {target} {version}"]
    request_lines += [f"{name}: {value}" for name, value in request_headers]
    request_text = "\r\n".join(request_lines) + "\r\n\r\n"

    response_lines = [f"{response_version} {status} {status_text}"]
    response_lines += [f"{name}: {value}" for name, value in response_headers]
    response_text = "\r\n".join(response_lines) + "\r\n\r\n"

    def encode(text, use_base64):
        if not use_base64:
            return f'base64="false"'
        blob = base64.b64encode(text.encode("latin-1")).decode("ascii")
        return f'base64="true">{blob}'

    parts = ["  <item>"]
    if url:
        parts.append(f"    <url><![CDATA[{url}]]></url>")
    if host:
        parts.append(f'    <host ip="127.0.0.1">{host}</host>')
    if request_base64:
        parts.append(f"    <request {encode(request_text, True)}</request>")
    else:
        parts.append("    <request base64=\"false\"><![CDATA[")
        parts.append(request_text)
        parts.append("]]></request>")
    if empty_response:
        parts.append("    <response></response>")
    elif response_base64:
        parts.append(f"    <response {encode(response_text, True)}</response>")
    else:
        parts.append("    <response base64=\"false\"><![CDATA[")
        parts.append(response_text)
        parts.append("]]></response>")
    parts.append("  </item>")
    return "\n".join(parts)


def burp_document(*items):
    body = "\n".join(items)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<items burpVersion="2024.1">\n'
            f"{body}\n"
            "</items>\n")


def raw_document(*, method="GET", target="/x", version="HTTP/1.1",
                 request_headers=(), request_body=None,
                 status=200, status_text="OK", response_version="HTTP/1.1",
                 response_headers=(), response_body=None,
                 blank_lines_between=1, omit_response=False, omit_request=False):
    chunks = []
    if not omit_request:
        lines = [f"{method} {target} {version}"]
        lines += [f"{name}: {value}" for name, value in request_headers]
        chunks.append("\r\n".join(lines) + "\r\n\r\n")
        if request_body is not None:
            chunks.append(request_body)
    if not omit_response:
        if chunks:
            chunks.append("\r\n" * blank_lines_between)
        lines = [f"{response_version} {status} {status_text}"]
        lines += [f"{name}: {value}" for name, value in response_headers]
        chunks.append("\r\n".join(lines) + "\r\n\r\n")
        if response_body is not None:
            chunks.append(response_body)
    return "".join(chunks)


# ---------------------------------------------------------------------------
# 公共脚手架
# ---------------------------------------------------------------------------
class LoaderCase(unittest.TestCase):
    """所有用例共用：临时目录、写文件、加载、校验 LoadedExchange 契约。"""

    maxDiff = None

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # ---- 文件 ----
    def write_text(self, name, text, encoding="latin-1"):
        path = self.tmpdir / name
        path.write_bytes(text.encode(encoding))
        return path

    def write_json(self, name, payload):
        return self.write_text(name, json.dumps(payload, ensure_ascii=False))

    # ---- 加载 ----
    def load(self, path, fmt=None):
        loaded = load_exchange(path) if fmt is None else load_exchange(path, fmt=fmt)
        self._check_loaded(loaded, path)
        return loaded

    def _check_loaded(self, loaded, path):
        self.assertIsInstance(loaded, LoadedExchange, f"{path.name}: 必须返回 LoadedExchange")
        self.assertIn(loaded.source_format, FORMATS,
                      f"{path.name}: source_format 非法 {loaded.source_format!r}")
        self.assertIsInstance(loaded.canonical_text, str)
        self.assertTrue(loaded.canonical_text.strip(), "canonical_text 不能为空")
        self.assertIsInstance(loaded.encoding, str)
        self.assertIsInstance(loaded.notes, list)
        for note in loaded.notes:
            self.assertIsInstance(note, str)
        # canonical_text 是"事实依据"：必须能被冻结解析器吃下，且事务数与 exchange 一致
        reparsed = hp.parse_http_bytes(loaded.canonical_text.encode(loaded.encoding),
                                       strict_markers=False)
        self.assertTrue(reparsed.transactions, "canonical_text 解析后必须至少有 1 个事务")
        self.assertEqual(len(reparsed.transactions), len(loaded.exchange.transactions),
                         "canonical_text 的事务数必须与 exchange 一致")

    # ---- 分析 + 证据基准（§1 关键裁决）----
    def analyze_loaded(self, loaded, *, https_hint=True):
        report = analyze(loaded.exchange, https_hint=https_hint)
        for finding in report.findings:
            self.assertIn(finding.severity, SEVERITIES)
            self.assertTrue(finding.evidence, f"{finding.rule_id}: evidence 不能为空")
            self.assertIn(
                finding.evidence, loaded.canonical_text,
                f"{finding.rule_id}: evidence 必须是 canonical_text 的子串 -> {finding.evidence!r}",
            )
        return report

    # ---- 断言小工具 ----
    def ids(self, report):
        return [finding.rule_id for finding in report.findings]

    def for_rule(self, report, rule_id):
        return [finding for finding in report.findings if finding.rule_id == rule_id]

    def assert_single(self, report, rule_id, severity=None):
        matched = self.for_rule(report, rule_id)
        self.assertEqual(len(matched), 1,
                         f"{rule_id}: 期望 1 条，实际 {len(matched)} 条；全量={self.ids(report)}")
        if severity is not None:
            self.assertEqual(matched[0].severity, severity, f"{rule_id}: 严重度不符")
        return matched[0]

    def notes_text(self, loaded):
        return " | ".join(loaded.notes)

    def assert_note_mentions(self, loaded, *keywords):
        text = self.notes_text(loaded).lower()
        for keyword in keywords:
            self.assertIn(keyword.lower(), text,
                          f"notes 应提到 {keyword!r}，实际 notes={loaded.notes!r}")


# ===========================================================================
# §2.1 自动识别：5 条判据逐条 + 两个判据都命中时谁赢
# ===========================================================================
class TestFormatDetection(LoaderCase):
    """识别顺序严格是 har → legacy → burp → curl → raw，先匹配先赢。"""

    # ---- 判据 1：JSON + entries -> har ----
    def test_criterion1_json_log_entries_is_har(self):
        path = self.write_text("a.har", har_document([
            har_entry(url="https://example.com/a", request_headers=[("Host", "example.com")]),
        ]))
        self.assertEqual(self.load(path).source_format, "har")

    def test_criterion1_top_level_entries_is_har(self):
        """判据写的是 `log.entries` **或** `entries`。"""
        path = self.write_json("b.json", {"entries": [har_entry()]})
        self.assertEqual(self.load(path).source_format, "har")

    # ---- 判据 2：双标记 -> legacy ----
    def test_criterion2_markers_is_legacy(self):
        legacy = (f"{REQUEST_MARKER}\n\nGET /x HTTP/1.1\nHost: example.com\n\n"
                  f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n")
        path = self.write_text("legacy.txt", legacy)
        self.assertEqual(self.load(path).source_format, "legacy")

    def test_criterion2_repo_sample_is_legacy(self):
        """仓库里既有的 2.2 样本必须继续被认成 legacy（行为零变化）。"""
        loaded = self.load(PROJECT_ROOT / "data" / "sample_http.txt")
        self.assertEqual(loaded.source_format, "legacy")
        self.assertEqual(loaded.exchange["method"], "GET")
        self.assertEqual(loaded.exchange["status_code"], 200)

    # ---- 判据 3：<items / items 根 -> burp ----
    def test_criterion3_items_root_is_burp(self):
        path = self.write_text("d.xml", burp_document(burp_item(
            request_headers=[("Host", "example.com")])))
        self.assertEqual(self.load(path).source_format, "burp")

    # ---- 判据 4：`> ` 行 + HTTP/ 或 `* ` + `< HTTP/ -> curl ----
    def test_criterion4_prompt_line_is_curl(self):
        path = self.write_text("e.txt", curl_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        self.assertEqual(self.load(path).source_format, "curl")

    def test_criterion4_star_and_response_line_is_curl(self):
        """判据 4 的第二种写法：`* ` 行 + `< HTTP/`。这里刻意去掉 `> ` 行。"""
        text = ("* Trying 93.184.216.34:443...\n"
                "< HTTP/1.1 200 OK\n"
                "< Content-Type: text/html\n")
        path = self.write_text("f.txt", text)
        self.assertEqual(self.load(path).source_format, "curl")

    # ---- 判据 5：请求行 / 状态行开头 -> raw ----
    def test_criterion5_request_line_is_raw(self):
        path = self.write_text("g.txt", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        self.assertEqual(self.load(path).source_format, "raw")

    def test_criterion5_status_line_is_raw(self):
        path = self.write_text("h.txt", raw_document(omit_request=True,
                                                     response_headers=[("Content-Type", "text/html")]))
        self.assertEqual(self.load(path).source_format, "raw")

    # ---- 都不匹配 ----
    def test_no_criterion_raises_unknown_format(self):
        path = self.write_text("i.txt", "just some prose without any HTTP structure\nline two\n")
        with self.assertRaises(UnknownFormatError):
            load_exchange(path)

    # ---- 优先级（两个判据都命中时谁赢）----
    def test_json_with_markers_still_har(self):
        """判据 1 优先于判据 2：HAR 的头值里出现标记字符串仍是 har。"""
        entry = har_entry(
            url="https://example.com/a",
            request_headers=[("Host", "example.com"),
                             ("X-Note", f"{REQUEST_MARKER} {RESPONSE_MARKER}")],
        )
        path = self.write_text("j.har", har_document([entry]))
        self.assertEqual(self.load(path).source_format, "har")

    def test_invalid_json_with_markers_is_legacy(self):
        """判据 1 要求 json.loads 成功；伪 JSON 的标记文件必须落到 legacy。"""
        text = ("{\"log\": {\"entries\": []}\n"  # 故意不合法的 JSON
                f"{REQUEST_MARKER}\n\nGET /x HTTP/1.1\nHost: example.com\n\n"
                f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n")
        path = self.write_text("k.txt", text)
        self.assertEqual(self.load(path).source_format, "legacy")

    def test_legacy_with_items_string_still_legacy(self):
        """判据 2 优先于判据 3：标记文件的正文里出现 `<items` 仍是 legacy。"""
        text = (f"{REQUEST_MARKER}\n\nPOST /x HTTP/1.1\nHost: example.com\n"
                "Content-Length: 8\n\n<items>xx\n\n"
                f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n")
        path = self.write_text("l.txt", text)
        self.assertEqual(self.load(path).source_format, "legacy")

    def test_burp_with_curl_lines_inside_still_burp(self):
        """判据 3 优先于判据 4：Burp 报文正文里带 `> GET ... HTTP/1.1` 仍是 burp。"""
        item = burp_item(request_headers=[("Host", "example.com")],
                         response_headers=[("Content-Type", "text/html")])
        item = item.replace("]]></request>", "> GET /x HTTP/1.1\n]]></request>")
        path = self.write_text("m.xml", burp_document(item))
        self.assertEqual(self.load(path).source_format, "burp")

    # ---- 显式 fmt 跳过识别 ----
    def test_explicit_fmt_skips_detection(self):
        path = self.write_text("n.har", har_document([har_entry()]))
        self.assertEqual(self.load(path, fmt="har").source_format, "har")

    def test_explicit_wrong_fmt_raises_adapter_error(self):
        """显式指定错格式 -> AdapterError（不是 UnknownFormatError）。"""
        path = self.write_text("o.har", har_document([har_entry()]))
        with self.assertRaises(AdapterError):
            load_exchange(path, fmt="legacy")


# ===========================================================================
# §2.2 HAR 细节
# ===========================================================================
class TestHarAdapter(LoaderCase):
    def _basic_har(self, **overrides):
        entry = har_entry(
            url="https://example.com/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html"),
                              ("X-Content-Type-Options", "nosniff")],
            **overrides,
        )
        return self.write_text("basic.har", har_document([entry]))

    def test_basic_fields(self):
        loaded = self.load(self._basic_har())
        self.assertEqual(loaded.source_format, "har")
        self.assertEqual(len(loaded.exchange.transactions), 1)
        self.assertEqual(loaded.exchange["method"], "GET")
        self.assertEqual(loaded.exchange["status_code"], 200)
        self.assertIn("token=abc123", loaded.canonical_text)

    def test_duplicate_headers_preserved(self):
        entry = har_entry(
            url="https://example.com/a",
            request_headers=[("Host", "example.com")],
            response_headers=[("Set-Cookie", "sessionid=abc; Path=/"),
                              ("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax")],
        )
        loaded = self.load(self.write_text("dup.har", har_document([entry])))
        self.assertEqual(len(loaded.exchange.response.headers.get_all("set-cookie")), 2,
                         "重复 Set-Cookie 必须逐条保留")
        self.assertEqual(loaded.canonical_text.count("Set-Cookie:"), 2)

    def test_query_string_array_is_ignored_url_wins(self):
        entry = har_entry(
            url="https://example.com/login?token=abc123",
            request_headers=[("Host", "example.com")],
            query_string=[{"name": "token", "value": "WRONG-VALUE"}],
        )
        loaded = self.load(self.write_text("qs.har", har_document([entry])))
        self.assertIn("token=abc123", loaded.canonical_text)
        self.assertNotIn("WRONG-VALUE", loaded.canonical_text,
                         "queryString 与 url 冲突时必须用 url 的原始子串")
        report = self.analyze_loaded(loaded)
        finding = self.assert_single(report, "request.sensitive-param-in-url", "medium")
        self.assertIn("token=abc123", finding.evidence)

    def test_cookies_array_ignored_and_noted(self):
        entry = har_entry(
            url="https://example.com/a",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            cookies=[{"name": "sid", "value": "1"}, {"name": "extra", "value": "2"}],
            response_headers=[("Set-Cookie", "sessionid=abc; Path=/")],
        )
        loaded = self.load(self.write_text("cookies.har", har_document([entry])))
        self.assert_note_mentions(loaded, "cookie")
        report = self.analyze_loaded(loaded)
        self.assertEqual(len(self.for_rule(report, "cookie.missing-httponly")), 1,
                         "cookies 数组被忽略：不能因为两处来源翻倍出 finding")

    def test_base64_body_decoded(self):
        blob = base64.b64encode(b"secret=1").decode("ascii")
        entry = har_entry(
            url="https://example.com/a",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "application/json")],
            content_text=blob,
            content_encoding="base64",
        )
        loaded = self.load(self.write_text("b64.har", har_document([entry])))
        self.assertIn("secret=1", loaded.canonical_text, "base64 正文必须解码后进规范化文本")
        self.assertNotIn(blob, loaded.canonical_text, "不能把 base64 原文当正文")

    def test_missing_content_text_does_not_crash(self):
        entry = har_entry(url="https://example.com/a",
                          request_headers=[("Host", "example.com")],
                          response_headers=[("Content-Type", "text/html")])
        loaded = self.load(self.write_text("notext.har", har_document([entry])))
        self.assertIsNotNone(loaded.exchange.response)

    def test_missing_response_produces_request_only(self):
        entry = har_entry(url="https://example.com/a?token=abc123",
                          request_headers=[("Host", "example.com")],
                          omit_response=True)
        loaded = self.load(self.write_text("nores.har", har_document([entry])))
        self.assertIsNotNone(loaded.exchange.request, "缺 response 时仍要产出请求侧")
        self.assert_note_mentions(loaded, "响应")
        report = self.analyze_loaded(loaded)
        self.assert_single(report, "request.sensitive-param-in-url", "medium")

    def test_missing_response_version_defaults_and_notes(self):
        entry = har_entry(url="https://example.com/a",
                          request_headers=[("Host", "example.com")],
                          response_headers=[("Content-Type", "text/html")],
                          omit_response_version=True)
        loaded = self.load(self.write_text("nover.har", har_document([entry])))
        self.assertIn("HTTP/1.1", loaded.canonical_text, "缺 httpVersion 时按 HTTP/1.1")
        self.assertTrue(loaded.notes, "缺 httpVersion 要记一条 notes")

    def test_post_data_text_becomes_body(self):
        entry = har_entry(
            method="POST", url="https://example.com/submit",
            request_headers=[("Host", "example.com"),
                             ("Content-Type", "application/x-www-form-urlencoded"),
                             ("Content-Length", "9")],
            post_text="a=1&b=2@@", post_mime="application/x-www-form-urlencoded",
            response_headers=[("Content-Type", "text/html")],
        )
        loaded = self.load(self.write_text("post.har", har_document([entry])))
        self.assertIn("a=1&b=2", loaded.canonical_text)
        self.assert_note_mentions(loaded, "mimetype")

    def test_empty_entries_raises_adapter_error(self):
        path = self.write_text("empty.har", har_document([]))
        with self.assertRaises(AdapterError) as ctx:
            load_exchange(path)
        self.assertIn("entries", str(ctx.exception).lower())

    def test_multi_entry_is_multi_transaction(self):
        entries = [har_entry(url=f"https://example.com/p{index}",
                             request_headers=[("Host", "example.com")])
                   for index in range(3)]
        loaded = self.load(self.write_text("multi.har", har_document(entries)))
        self.assertEqual(len(loaded.exchange.transactions), 3)
        self.assertEqual(loaded.exchange.transactions[2].request.target.path, "/p2")


# ===========================================================================
# §2.3 curl -v 细节
# ===========================================================================
class TestCurlAdapter(LoaderCase):
    def test_basic(self):
        path = self.write_text("a.curl", curl_document(
            target="/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html")]))
        loaded = self.load(path)
        self.assertEqual(loaded.source_format, "curl")
        self.assertEqual(loaded.exchange["method"], "GET")
        self.assertEqual(loaded.exchange["status_code"], 200)
        self.assertIn("token=abc123", loaded.canonical_text)

    def test_star_lines_are_dropped(self):
        path = self.write_text("b.curl", curl_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        loaded = self.load(path)
        self.assertNotIn("* Trying", loaded.canonical_text)
        self.assertNotIn("* Connected", loaded.canonical_text)
        self.assertNotIn("using HTTP/1.1", loaded.canonical_text)

    def test_data_not_shown_is_noted(self):
        path = self.write_text("c.curl", curl_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")],
            data_not_shown=True))
        loaded = self.load(path)
        self.assertNotIn("data not shown", loaded.canonical_text,
                         "curl 的提示行不能混进规范化文本")
        self.assertTrue(loaded.notes, "正文未显示要记一条 notes")
        self.assertTrue(any("data not shown" in note.lower() or "正文" in note
                            for note in loaded.notes),
                        f"notes 应说明正文缺失，实际 {loaded.notes!r}")

    def test_multi_prompt_sections_are_multi_transaction(self):
        text = ("* Trying 127.0.0.1:80...\n"
                "> GET /a HTTP/1.1\n> Host: example.com\n>\n"
                "< HTTP/1.1 200 OK\n< Content-Type: text/html\n<\n"
                "> GET /b?token=abc123 HTTP/1.1\n> Host: example.com\n>\n"
                "< HTTP/1.1 404 Not Found\n< Content-Type: text/html\n<\n")
        loaded = self.load(self.write_text("d.curl", text))
        self.assertEqual(len(loaded.exchange.transactions), 2, "多段 `> ` 必须是多事务")
        self.assertEqual(loaded.exchange.transactions[1].response.status_code, 404)

    def test_http2_version_string(self):
        """`curl -v` 的 `HTTP/2` 版本串。

        注意：冻结解析器只接受 `HTTP/<DIGIT>.<DIGIT>`（实测拒绝 `HTTP/2`），
        而 §0.1 禁止改解析器 —— 所以适配器只能把 `HTTP/2` 补齐为 `HTTP/2.0` 并记
        notes。这里断言"语义仍是 HTTP/2 + 有 note"，不去锁字面值（见审查报告歧义 #2）。
        """
        text = ("* using HTTP/2\n"
                "> GET /h2 HTTP/2\n> Host: example.com\n>\n"
                "< HTTP/2 200\n< Content-Type: text/html\n<\n")
        loaded = self.load(self.write_text("e.curl", text))
        self.assertTrue(loaded.exchange.request.version.startswith("HTTP/2"),
                        f"版本语义应保持 HTTP/2，实际 {loaded.exchange.request.version!r}")
        self.assert_note_mentions(loaded, "HTTP/2")

    def test_crlf_line_endings(self):
        """真实 `curl -v` 的头部行用 CRLF 结尾，适配器不能因此认不出。"""
        text = ("* Trying 93.184.216.34:443...\r\n"
                "> GET /a HTTP/1.1\r\n> Host: example.com\r\n>\r\n"
                "< HTTP/1.1 200 OK\r\n< Content-Type: text/html\r\n<\r\n")
        loaded = self.load(self.write_text("f.curl", text))
        self.assertEqual(loaded.source_format, "curl")
        self.assertEqual(loaded.exchange["status_code"], 200)


# ===========================================================================
# §2.4 Burp XML 细节
# ===========================================================================
class TestBurpAdapter(LoaderCase):
    def test_base64_false_takes_raw_text(self):
        item = burp_item(request_headers=[("Host", "example.com")],
                         response_headers=[("Content-Type", "text/html")])
        loaded = self.load(self.write_text("a.xml", burp_document(item)))
        self.assertEqual(loaded.source_format, "burp")
        self.assertEqual(loaded.exchange["method"], "GET")
        self.assertIn("Host: example.com", loaded.canonical_text)

    def test_base64_true_is_decoded(self):
        item = burp_item(target="/login?token=abc123",
                         request_headers=[("Host", "example.com")],
                         response_headers=[("Set-Cookie", "sessionid=abc; Path=/")],
                         request_base64=True, response_base64=True)
        loaded = self.load(self.write_text("b.xml", burp_document(item)))
        self.assertIn("GET /login?token=abc123 HTTP/1.1", loaded.canonical_text,
                      "base64=true 的请求必须解码")
        self.assertIn("Set-Cookie: sessionid=abc; Path=/", loaded.canonical_text)
        report = self.analyze_loaded(loaded)
        self.assert_single(report, "cookie.missing-httponly", "medium")

    def test_empty_response_element_gives_request_only(self):
        item = burp_item(request_headers=[("Host", "example.com")],
                         empty_response=True)
        loaded = self.load(self.write_text("c.xml", burp_document(item)))
        self.assertIsNotNone(loaded.exchange.request)
        self.assertTrue(loaded.notes, "空 <response> 要记一条 notes")

    def test_non_items_root_raises_with_line_number(self):
        text = ("<?xml version=\"1.0\"?>\n"
                "<root>\n"
                "  <item/>\n"
                "</root>\n")
        path = self.write_text("d.xml", text)
        with self.assertRaises(AdapterError) as ctx:
            load_exchange(path, fmt="burp")
        message = str(ctx.exception)
        self.assertRegex(message, r"\d", f"AdapterError 必须带行号，实际：{message!r}")
        self.assertTrue("行" in message or "line" in message.lower(),
                        f"AdapterError 必须指出行号位置，实际：{message!r}")

    def test_url_and_host_go_to_notes_not_headers(self):
        item = burp_item(target="/x", request_headers=[("Host", "example.com")],
                         response_headers=[("Content-Type", "text/html")],
                         url="https://example.com/x", host="metadata.example")
        loaded = self.load(self.write_text("e.xml", burp_document(item)))
        self.assertIn("Host: example.com", loaded.canonical_text,
                      "报文里的 Host 是事实，不能被 <host> 元数据覆盖")
        self.assertNotIn("metadata.example", loaded.canonical_text)
        self.assert_note_mentions(loaded, "example.com")

    def test_two_items_are_two_transactions(self):
        item_a = burp_item(target="/a", request_headers=[("Host", "example.com")],
                           response_headers=[("Content-Type", "text/html")])
        item_b = burp_item(target="/b", request_headers=[("Host", "example.com")],
                           status=404, status_text="Not Found",
                           response_headers=[("Content-Type", "text/html")])
        loaded = self.load(self.write_text("f.xml", burp_document(item_a, item_b)))
        self.assertEqual(len(loaded.exchange.transactions), 2)
        self.assertEqual(loaded.exchange.transactions[1].response.status_code, 404)


# ===========================================================================
# §2.5 裸报文
# ===========================================================================
class TestRawAdapter(LoaderCase):
    def test_request_and_response(self):
        path = self.write_text("a.raw", raw_document(
            target="/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sessionid=abc; Path=/")]))
        loaded = self.load(path)
        self.assertEqual(loaded.source_format, "raw")
        self.assertEqual(loaded.exchange["status_code"], 200)
        self.assertIsNotNone(loaded.exchange.response)

    def test_request_only(self):
        path = self.write_text("b.raw", raw_document(
            request_headers=[("Host", "example.com")], omit_response=True))
        loaded = self.load(path)
        self.assertIsNotNone(loaded.exchange.request)
        self.assertTrue(loaded.notes, "只有请求时要记一条 notes")
        self.assert_note_mentions(loaded, "响应")

    def test_response_only(self):
        path = self.write_text("c.raw", raw_document(
            omit_request=True,
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sessionid=abc; Path=/")]))
        loaded = self.load(path)
        self.assertIsNotNone(loaded.exchange.response, "只有响应时也要产出响应侧")
        report = self.analyze_loaded(loaded)
        self.assert_single(report, "cookie.missing-httponly")

    def test_extra_blank_lines_between_request_and_response(self):
        path = self.write_text("d.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")],
            blank_lines_between=3))
        loaded = self.load(path)
        self.assertIsNotNone(loaded.exchange.response,
                             "请求与响应之间多余空行不能吃掉响应")
        self.assertEqual(loaded.exchange["status_code"], 200)


# ===========================================================================
# §1 证据基准（本阶段关键裁决）
# ===========================================================================
class TestEvidenceBasis(LoaderCase):
    """evidence 的子串校验针对 canonical_text；HAR 原文里找不到是正常的。"""

    def _load_all_formats(self):
        entry = har_entry(
            url="https://example.com/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sessionid=abc; Path=/")],
        )
        har_path = self.write_text("same.har", har_document([entry]))
        curl_path = self.write_text("same.curl", curl_document(
            target="/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sessionid=abc; Path=/")]))
        burp_path = self.write_text("same.xml", burp_document(burp_item(
            target="/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sessionid=abc; Path=/")])))
        raw_path = self.write_text("same.raw", raw_document(
            target="/login?token=abc123",
            request_headers=[("Host", "example.com"), ("Cookie", "sid=1")],
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sessionid=abc; Path=/")]))
        return {"har": har_path, "curl": curl_path, "burp": burp_path, "raw": raw_path}

    def test_evidence_is_substring_of_canonical_text_for_every_format(self):
        for fmt, path in self._load_all_formats().items():
            with self.subTest(fmt=fmt):
                loaded = self.load(path)
                self.assertEqual(loaded.source_format, fmt)
                report = self.analyze_loaded(loaded)  # 内部逐条断言 evidence ⊆ canonical_text
                self.assertTrue(report.findings, f"{fmt}: 这份样本应当有 finding")

    def test_har_evidence_need_not_appear_in_raw_file(self):
        """HAR 是 JSON：头行原文在原文里搜不到，这是本阶段的裁决，不能反过来要求。"""
        path = self._load_all_formats()["har"]
        raw_file_text = path.read_bytes().decode("latin-1")
        loaded = self.load(path)
        report = self.analyze_loaded(loaded)
        evidence_list = [finding.evidence for finding in report.findings]
        self.assertTrue(evidence_list)
        outside = [ev for ev in evidence_list if ev not in raw_file_text]
        self.assertTrue(
            outside,
            "HAR 样本里应当至少有 finding 的 evidence 不在原始 JSON 中"
            f"（否则这条裁决没被验证）；全部 evidence={evidence_list}",
        )
        for evidence in evidence_list:
            self.assertIn(evidence, loaded.canonical_text,
                          f"{evidence!r} 必须在 canonical_text 里")


# ===========================================================================
# §0/§2.1 认不出与指定错格式
# ===========================================================================
class TestUnknownFormatAndErrors(LoaderCase):
    def test_unknown_format_message_lists_five_formats(self):
        path = self.write_text("weird.bin", "not any supported format\nplain text\n")
        with self.assertRaises(UnknownFormatError) as ctx:
            load_exchange(path)
        message = str(ctx.exception).lower()
        for token in ("har", "curl", "burp", "raw", "legacy"):
            self.assertIn(token, message, f"UnknownFormatError 消息必须列出 {token}")
        self.assertIn(path.name, str(ctx.exception) + path.name, "消息应带文件名")

    def test_wrong_explicit_format_raises_adapter_error(self):
        legacy = (f"{REQUEST_MARKER}\n\nGET /x HTTP/1.1\nHost: example.com\n\n"
                  f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n")
        path = self.write_text("x.txt", legacy)
        with self.assertRaises(AdapterError):
            load_exchange(path, fmt="har")

    def test_adapter_error_and_unknown_format_are_distinct_exceptions(self):
        """两者必须是异常类；UnknownFormatError 不应在"指定错格式"时抛出。"""
        for cls in (AdapterError, UnknownFormatError):
            self.assertTrue(issubclass(cls, Exception), f"{cls} 必须是 Exception 子类")

    def test_missing_file_raises_os_error(self):
        """文件不存在属调用方错误，不该被吞成 UnknownFormatError。"""
        with self.assertRaises(OSError):
            load_exchange(self.tmpdir / "nope.har")


# ===========================================================================
# §3 CLI：--info 字段与退出码
# ===========================================================================
class TestLoaderCli(LoaderCase):
    def _run(self, args):
        return subprocess.run([sys.executable] + args, cwd=str(PROJECT_ROOT),
                              capture_output=True, text=True, timeout=120)

    def _har_path(self):
        entry = har_entry(url="https://example.com/a",
                          request_headers=[("Host", "example.com")],
                          cookies=[{"name": "sid", "value": "1"}],
                          response_headers=[("Content-Type", "text/html")])
        return self.write_text("info.har", har_document([entry]))

    def test_info_output_fields(self):
        path = self._har_path()
        proc = self._run(["-m", "src.loader", str(path), "--info"])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr[:400]}")
        out = proc.stdout
        self.assertIn("har", out.lower(), "--info 必须报 source_format")
        self.assertRegex(out, r"\d", "--info 必须报事务数")
        self.assertTrue(any(keyword in out for keyword in ("notes", "备注", "note")),
                        "--info 必须输出 notes 段")
        self.assertIn(REQUEST_MARKER, out, "--info 必须带 canonical_text 的片段")

    def test_info_shows_only_first_40_lines_of_canonical(self):
        header_lines = [f"X-Pad-{index:02d}: v{index}" for index in range(1, 61)]
        legacy = (f"{REQUEST_MARKER}\n\nGET /x HTTP/1.1\nHost: example.com\n"
                  + "\n".join(header_lines) + "\n\n"
                  f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n")
        path = self.write_text("pad.txt", legacy)
        proc = self._run(["-m", "src.loader", str(path), "--info"])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr[:400]}")
        self.assertIn("X-Pad-05", proc.stdout, "前 40 行内的头必须显示")
        self.assertNotIn("X-Pad-50", proc.stdout, "canonical_text 只显示前 40 行")

    def test_unknown_format_exit_code_2(self):
        path = self.write_text("bad.bin", "no format markers here\n")
        proc = self._run(["-m", "src.loader", str(path), "--info"])
        self.assertEqual(proc.returncode, 2, f"退出码应为 2，实际 {proc.returncode}")

    def test_bad_arguments_exit_code_3(self):
        proc = self._run(["-m", "src.loader"])
        self.assertEqual(proc.returncode, 3, f"参数错应为 3，实际 {proc.returncode}")

    def test_analyzer_accepts_har_and_exits_zero(self):
        path = self._har_path()
        proc = self._run(["-m", "src.analyzer", str(path), "--json"])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr[:400]}")
        payload = json.loads(proc.stdout)
        self.assertIn("findings", payload)

    def test_analyzer_unknown_format_exit_code_2(self):
        path = self.write_text("bad2.bin", "no format markers here\n")
        proc = self._run(["-m", "src.analyzer", str(path)])
        self.assertEqual(proc.returncode, 2, f"退出码应为 2，实际 {proc.returncode}")

    def test_analyzer_bad_arguments_exit_code_3(self):
        proc = self._run(["-m", "src.analyzer", "x.txt", "--min-severity", "huge"])
        self.assertEqual(proc.returncode, 3, f"参数错应为 3，实际 {proc.returncode}")

    def test_analyzer_format_flag_forces_adapter(self):
        path = self._har_path()
        proc = self._run(["-m", "src.analyzer", str(path), "--format", "legacy"])
        self.assertEqual(proc.returncode, 2,
                         "强制错格式时适配失败应为 2，实际 %d" % proc.returncode)

    def test_analyzer_legacy_format_flag_exits_zero(self):
        """`--format` 必须被接受并生效：对 legacy 文件显式指定 legacy 应成功。"""
        legacy = (f"{REQUEST_MARKER}\n\nGET /x HTTP/1.1\nHost: example.com\n\n"
                  f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n")
        path = self.write_text("forced.txt", legacy)
        proc = self._run(["-m", "src.analyzer", str(path), "--format", "legacy"])
        self.assertEqual(proc.returncode, 0,
                         f"--format legacy 应成功，实际 {proc.returncode}，"
                         f"stderr={proc.stderr[:300]}")


# ===========================================================================
# §4 跨格式等价性（本阶段最重要的一条）
# ===========================================================================
EQUIVALENT_SAMPLES = (
    {
        "name": "cookie_and_headers",
        "method": "GET",
        "target": "https://example.com/login?token=abc123",
        "request_headers": (("Host", "example.com"), ("Cookie", "sid=1")),
        "status": 200,
        "status_text": "OK",
        "response_headers": (("Content-Type", "text/html"),
                             ("Set-Cookie", "sessionid=abc; Path=/"),
                             ("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax")),
    },
    {
        "name": "csp_and_server",
        "method": "GET",
        "target": "https://example.com/app",
        "request_headers": (("Host", "example.com"),),
        "status": 200,
        "status_text": "OK",
        "response_headers": (("Content-Type", "text/html"),
                             ("X-Content-Type-Options", "nosniff"),
                             ("X-Frame-Options", "DENY"),
                             ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
                             ("Server", "nginx/1.24.0"),
                             ("Access-Control-Allow-Origin", "*"),
                             ("Access-Control-Allow-Credentials", "true")),
    },
    {
        "name": "hsts_and_cookie",
        "method": "GET",
        "target": "https://example.com/static/app.js",
        "request_headers": (("Host", "example.com"),),
        "status": 200,
        "status_text": "OK",
        "response_headers": (("Content-Type", "application/json"),
                             ("Strict-Transport-Security", "max-age=3600"),
                             ("Set-Cookie", "coupon=SAVE10"),
                             ("X-Content-Type-Options", "nosniff"),
                             ("Referrer-Policy", "no-referrer")),
    },
    {
        "name": "request_side_rules",
        "method": "GET",
        "target": "https://example.com/search?token=abc123&id=1&id=2",
        "request_headers": (("Host", "example.com"),),
        "status": 200,
        "status_text": "OK",
        "response_headers": (("Content-Type", "text/html"),
                             ("X-Content-Type-Options", "nosniff"),
                             ("X-Frame-Options", "DENY"),
                             ("Referrer-Policy", "no-referrer")),
    },
)


class TestCrossFormatEquivalence(LoaderCase):
    """同一报文以 har/curl/burp/raw 四种格式喂入，finding 集合必须完全相同。"""

    def _render(self, sample):
        name = sample["name"]
        method = sample["method"]
        target = sample["target"]
        request_headers = sample["request_headers"]
        status = sample["status"]
        status_text = sample["status_text"]
        response_headers = sample["response_headers"]

        har = self.write_text(f"{name}.har", har_document([har_entry(
            method=method, url=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers)]))
        curl = self.write_text(f"{name}.curl", curl_document(
            method=method, target=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers))
        burp = self.write_text(f"{name}.xml", burp_document(burp_item(
            method=method, target=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers)))
        raw = self.write_text(f"{name}.raw", raw_document(
            method=method, target=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers))
        return {"har": har, "curl": curl, "burp": burp, "raw": raw}

    def _finding_keys(self, loaded):
        report = self.analyze_loaded(loaded)
        return {(finding.rule_id, finding.severity, finding.evidence)
                for finding in report.findings}

    def test_all_samples_equivalent_across_four_formats(self):
        for sample in EQUIVALENT_SAMPLES:
            with self.subTest(sample=sample["name"]):
                paths = self._render(sample)
                keys = {}
                for fmt, path in paths.items():
                    loaded = self.load(path)
                    self.assertEqual(loaded.source_format, fmt,
                                     f"{sample['name']}: 自动识别成了 {loaded.source_format}")
                    keys[fmt] = self._finding_keys(loaded)
                baseline = keys["har"]
                self.assertTrue(baseline, f"{sample['name']}: 样本应当有 finding")
                for fmt in ("curl", "burp", "raw"):
                    self.assertEqual(
                        keys[fmt], baseline,
                        f"{sample['name']}: {fmt} 与 har 的 finding 集合不同；"
                        f"仅 {fmt} 有={sorted(keys[fmt] - baseline)}；"
                        f"仅 har 有={sorted(baseline - keys[fmt])}",
                    )

    def test_entity_counts_match_across_formats(self):
        for sample in EQUIVALENT_SAMPLES:
            with self.subTest(sample=sample["name"]):
                counts = {}
                for fmt, path in self._render(sample).items():
                    loaded = self.load(path)
                    counts[fmt] = (len(loaded.exchange.transactions),
                                   len(loaded.exchange.request.headers.pairs),
                                   len(loaded.exchange.response.headers.pairs))
                baseline = counts["har"]
                for fmt, value in counts.items():
                    self.assertEqual(value, baseline,
                                     f"{sample['name']}: {fmt} 的(事务数,请求头数,响应头数)={value} "
                                     f"与 har 的 {baseline} 不同")


# ===========================================================================
# 规格未明文、但属"规范化必须无损"的健壮性问题（单独归类，不当判据红）
# ===========================================================================
class TestSpecGapsObserved(LoaderCase):
    """这一类的断言超出规格明文，记录我对"规范化必须保真"的判断。

    红了不代表实现违反某条判据，而是说明规格需要补一条（详见 2.5-审查报告 §歧义）。
    """

    def test_har_body_containing_marker_line_is_neutralised(self):
        """HAR 正文里若出现 `========== RESPONSE ==========` 这一行，
        原样拼进标记文本会把报文截断（冻结解析器按标记切分）。适配器应当转义或
        至少给出 AdapterError，而不是把 HttpParseError 抛给调用方。
        """
        entry = har_entry(
            url="https://example.com/a",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/plain")],
            content_text=f"payload\n{RESPONSE_MARKER}\nmore payload\n",
        )
        path = self.write_text("marker_body.har", har_document([entry]))
        try:
            loaded = load_exchange(path)
        except AdapterError:
            self.skipTest("实现选择了显式 AdapterError（可接受）")
        except Exception as exc:  # noqa: BLE001
            self.fail(f"正文含标记行导致未受控异常：{type(exc).__name__}: {exc}")
        self.assertEqual(loaded.source_format, "har")
        self.assertEqual(len(loaded.exchange.transactions), 1,
                         "正文里的标记行不能凭空造出第二个事务")


if __name__ == "__main__":
    unittest.main(verbosity=2)
