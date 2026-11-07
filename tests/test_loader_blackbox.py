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
import inspect
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# 行终止符常量（避免源码里写裸转义序列被工具层吃掉）
CR = chr(13)
CRLF = chr(13) + chr(10)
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
                  request_headers=(), star_lines=True, port=443,
                  status=200, status_text="OK", response_version="HTTP/1.1",
                  response_headers=(), data_not_shown=False,
                  omit_response=False, response_body=None):
    lines = []
    if star_lines:
        lines += [f"* Trying 93.184.216.34:{port}...",
                  f"* Connected to example.com (93.184.216.34) port {port}",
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
        text = "\n".join(lines) + "\n"
        if response_body is not None:
            text += response_body
        if data_not_shown:
            text += "} [data not shown]\n"
        return text
    return "\n".join(lines) + "\n"


def burp_item(*, method="GET", target="/x", version="HTTP/1.1",
              request_headers=(), status=200, status_text="OK",
              response_version="HTTP/1.1", response_headers=(),
              request_body=None, response_body=None,
              request_base64=False, response_base64=False, empty_response=False,
              url=None, host=None, mimetype=None, extension=None, comment=None):
    request_lines = [f"{method} {target} {version}"]
    request_lines += [f"{name}: {value}" for name, value in request_headers]
    request_text = "\r\n".join(request_lines) + "\r\n\r\n"
    if request_body is not None:
        request_text += request_body

    response_lines = [f"{response_version} {status} {status_text}"]
    response_lines += [f"{name}: {value}" for name, value in response_headers]
    response_text = "\r\n".join(response_lines) + "\r\n\r\n"
    if response_body is not None:
        response_text += response_body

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
    if mimetype:
        parts.append(f"    <mimetype>{mimetype}</mimetype>")
    if extension:
        parts.append(f"    <extension>{extension}</extension>")
    if comment:
        parts.append(f"    <comment>{comment}</comment>")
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


def marker_document(*, request_line="GET /x HTTP/1.1",
                    request_headers=(("Host", "example.com"),),
                    response_headers=("Content-Length: 10",), body="abcd",
                    sep="\r\n", status_line="HTTP/1.1 200 OK"):
    """直接拼 2.2/2.3 的标记文本，用于测解析器层的 `lenient_body`（2.5.1 §1）。"""
    lines = [REQUEST_MARKER, "", request_line]
    lines += [f"{name}: {value}" for name, value in request_headers]
    lines.append("")
    lines += [RESPONSE_MARKER, "", status_line]
    lines += list(response_headers)
    lines.append("")
    return sep.join(lines) + sep + (body or "")


def reparse_canonical(canonical_text, encoding):
    """把 canonical_text 重新喂回冻结解析器做一次一致性体检。

    2.5.1 之后 canonical 里可能带"声明 > 实际"的正文（HEAD 响应、curl 未落盘的正文），
    严格模式会抛；这里优先用宽松模式，老实现没有该参数时退回严格模式。
    """
    data = canonical_text.encode(encoding)
    try:
        return hp.parse_http_bytes(data, strict_markers=False, lenient_body=True)
    except TypeError:  # 实现还没有 lenient_body 参数
        return hp.parse_http_bytes(data, strict_markers=False)


def body_kind(name):
    """F5：`body_kind` 的断言一律用 `http_parser` 导出的常量，不得用裸字符串。

    常量缺失时直接失败（而不是悄悄退回字符串）——这样 F5 未落地会显式报错。
    """
    sentinel = object()
    value = getattr(hp, name, sentinel)
    if value is sentinel:
        raise AssertionError(f"F5：http_parser 必须导出常量 {name}")
    return value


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
        reparsed = reparse_canonical(loaded.canonical_text, loaded.encoding)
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
    def test_unknown_format_message_is_short_and_formats_are_elsewhere(self):
        """4.1：error 只留一句；格式清单走 describe_formats()（产物顶层 supported_formats）。

        原断言要求 error 里列出五种格式 —— 25 份全坏时同一段 332 字符要重复 25 遍，
        所以清单改由 describe_formats() 提供一次，error 只保留可追溯的一句。
        """
        import src.loader as _ld
        path = self.write_text("weird.bin", "not any supported format\nplain text\n")
        with self.assertRaises(UnknownFormatError) as ctx:
            load_exchange(path)
        message = str(ctx.exception)
        self.assertIn("无法识别输入格式", message)
        self.assertLess(len(message), 120, f"error 过长（{len(message)} 字符）：{message!r}")
        formats = _ld.describe_formats().lower()
        for token in ("har", "curl", "burp", "raw", "legacy"):
            self.assertIn(token, formats, f"describe_formats 必须列出 {token}")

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
        """`--info` 是人类可读输出（规格 §3），这里只能做文本断言——但断言到真实 note 原文，
        而不是猜关键词（F2 的精神：别让断言被"字符串总在"糊过去）。"""
        path = self._har_path()
        loaded = self.load(path)
        proc = self._run(["-m", "src.loader", str(path), "--info"])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr[:400]}")
        out = proc.stdout
        self.assertIn(loaded.source_format, out,
                      "--info 必须报 source_format")
        self.assertIn(str(len(loaded.exchange.transactions)), out,
                      "--info 必须报事务数")
        self.assertTrue(loaded.notes, "这份样本应当有 notes（cookies 数组被忽略）")
        for note in loaded.notes:
            self.assertIn(note, out,
                          f"--info 必须逐条打印 notes 原文，缺：{note!r}")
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
    {
        # 2.5.1 #8：带正文的样本——宽松模式不能只在某一种格式上触发降级
        "name": "body_with_content_length",
        "method": "GET",
        "target": "https://example.com/data",
        "request_headers": (("Host", "example.com"),),
        "status": 200,
        "status_text": "OK",
        "response_headers": (("Content-Type", "application/json"),
                             ("Content-Length", "8")),
        "response_body": "secret=1",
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
        response_body = sample.get("response_body")

        har = self.write_text(f"{name}.har", har_document([har_entry(
            method=method, url=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers, content_text=response_body)]))
        curl = self.write_text(f"{name}.curl", curl_document(
            method=method, target=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers, response_body=response_body))
        burp = self.write_text(f"{name}.xml", burp_document(burp_item(
            method=method, target=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers, response_body=response_body)))
        raw = self.write_text(f"{name}.raw", raw_document(
            method=method, target=target, request_headers=request_headers,
            status=status, status_text=status_text,
            response_headers=response_headers, response_body=response_body))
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
# 2.5.1 §1：宽松三态边界（解析器层，直接打 parse_http_bytes 的新参数）
# ===========================================================================
class TestLenientBodyParser(unittest.TestCase):
    """§1 授权的 `lenient_body`：默认严格一字不变，宽松时三处降级。"""

    maxDiff = None

    def _parse(self, document, **kwargs):
        return hp.parse_http_bytes(document.encode("latin-1"), **kwargs)

    # ---- 默认必须严格（防止宽松泄漏到默认路径）----
    def test_signature_adds_lenient_body_with_strict_default(self):
        params = inspect.signature(hp.parse_http_bytes).parameters
        self.assertIn("lenient_body", params,
                      "2.5.1 §1：parse_http_bytes 必须新增 lenient_body 参数")
        self.assertIs(params["lenient_body"].default, False,
                      "lenient_body 默认必须是 False（既有行为一字不变）")
        self.assertEqual(params["encoding"].default, "latin-1")
        self.assertIs(params["strict_markers"].default, True)

    def test_default_path_still_raises_on_truncated_body(self):
        """不传 lenient_body 时，CL 超出必须仍然抛 MalformedBody。"""
        document = marker_document(response_headers=("Content-Length: 10",), body="abcd")
        with self.assertRaises(hp.MalformedBody):
            self._parse(document)

    # ---- CL > 实际 ----
    def test_lenient_truncated_by_one_byte(self):
        document = marker_document(response_headers=("Content-Length: 5",), body="abcd")
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"))
        self.assertEqual(response.body, "abcd", "正文取实际剩余")
        self.assertTrue(any("body-truncated" in warning for warning in response.warnings),
                        f"必须记 body-truncated warning，实际 {response.warnings!r}")

    def test_lenient_truncated_to_zero_remaining(self):
        document = marker_document(response_headers=("Content-Length: 100",), body="")
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"))
        self.assertEqual(response.body_bytes, b"")
        self.assertTrue(any("body-truncated" in warning for warning in response.warnings))

    def test_lenient_exact_length_is_not_degraded(self):
        """声明恰好等于实际：不得降级。"""
        document = marker_document(response_headers=("Content-Length: 4",), body="abcd")
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"))
        self.assertEqual(response.body, "abcd")
        self.assertFalse(any("body-truncated" in warning for warning in response.warnings),
                         f"恰好相等不该有降级 warning，实际 {response.warnings!r}")

    # ---- chunked ----
    def test_lenient_chunked_broken_structure_is_opaque(self):
        document = marker_document(response_headers=("Transfer-Encoding: chunked",),
                                   body="<html>hi</html>")
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_OPAQUE"))
        self.assertEqual(response.body, "<html>hi</html>", "正文取剩余全部文本")
        self.assertTrue(any("chunked-unparsable" in warning for warning in response.warnings),
                        f"必须记 chunked-unparsable warning，实际 {response.warnings!r}")

    def test_strict_still_raises_on_broken_chunked(self):
        document = marker_document(response_headers=("Transfer-Encoding: chunked",),
                                   body="<html>hi</html>")
        with self.assertRaises(hp.MalformedBody):
            self._parse(document)

    def test_lenient_accepts_bare_lf_in_chunk_size_line(self):
        """§1 第三条：**块大小行**以裸 `\\n` 结尾时，宽松模式接受 `\\n` 与 `\\r\\n`。

        刻意只把块大小行的终止符改成裸 `\\n`，块数据之后的终止符保持 RFC 要求的 CRLF ——
        这样测的正是裁决写的那一条，不夹带"整段裸 LF"这种规格没承诺的放宽。
        """
        document = marker_document(response_headers=("Transfer-Encoding: chunked",),
                                   body="4\nabcd\r\n0\r\n\r\n")
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_CHUNKED"),
                         f"块大小行的裸 \\n 应被接受，实际 {response.body_kind!r}，"
                         f"warnings={response.warnings!r}")
        self.assertEqual(response.body, "abcd")

    def test_strict_rejects_bare_lf_chunk_framing(self):
        document = marker_document(response_headers=("Transfer-Encoding: chunked",),
                                   body="4\nabcd\r\n0\r\n\r\n")
        with self.assertRaises(hp.MalformedBody):
            self._parse(document)

    # ---- 头不许被改写 ----
    def test_lenient_never_rewrites_headers(self):
        document = marker_document(
            response_headers=("Content-Length: 10", "Transfer-Encoding: chunked"),
            body="abcd")
        exchange = self._parse(document, lenient_body=True)
        headers = exchange.response.headers
        self.assertEqual(headers.get_all("content-length"), ["10"],
                         "CL 头必须原样保留（它是证据）")
        self.assertEqual(headers.get_all("transfer-encoding"), ["chunked"],
                         "TE 头必须原样保留（它是证据）")


# ===========================================================================
# 2.5.1 §2：适配器侧 D1–D7
# ===========================================================================
class TestLenientLoaderIntegration(LoaderCase):
    """D1 默认宽松 / D2 HEAD 例外 / D3 curl chunked 矛盾 / D4 标记行 / D5 留痕 / D7 退出码。"""

    # ---- D1 ----
    def test_loader_declares_lenient_mode_in_notes(self):
        path = self.write_text("a.txt", marker_document(
            response_headers=("Content-Length: 4",), body="abcd"))
        loaded = self.load(path)
        self.assertTrue(any("宽松" in note for note in loaded.notes),
                        f"D1：notes 必须交代用了宽松正文模式，实际 {loaded.notes!r}")

    # ---- D2 HEAD 例外 ----
    def test_head_response_without_body_is_not_warned(self):
        path = self.write_text("head.raw", raw_document(
            method="HEAD",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Length", "100")]))
        loaded = self.load(path)
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"),
                         "D2：HEAD 响应的正文归类仍是 truncated")
        self.assertFalse(any("body-truncated" in warning for warning in response.warnings),
                         f"D2：HEAD 响应不得有 body-truncated warning，实际 {response.warnings!r}")
        self.assertTrue(any("RFC 9110" in note and "9.3.2" in note for note in loaded.notes),
                        f"D2：notes 必须引用 RFC 9110 §9.3.2，实际 {loaded.notes!r}")

    def test_get_response_without_body_is_warned(self):
        """对照组：同样 CL>0 但无正文，GET 必须报 body-truncated（证明例外只给 HEAD）。"""
        path = self.write_text("get.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Length", "100")]))
        loaded = self.load(path)
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"))
        self.assertTrue(any("body-truncated" in warning for warning in response.warnings),
                        f"GET 的正文截断必须留 warning，实际 {response.warnings!r}")

    # ---- D3 的前提：curl 正文必须进 canonical ----
    def test_curl_body_is_carried_into_canonical(self):
        """D3 的前提：curl 打印的正文必须进 canonical_text（har/burp/raw 都进了）。"""
        path = self.write_text("body.curl", curl_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "application/json"),
                              ("Content-Length", "8")],
            response_body="secret=1"))
        loaded = self.load(path)
        self.assertIn("secret=1", loaded.canonical_text,
                      "curl 的正文必须进规范化文本，否则 D3 无法降级、正文类规则永不生效")
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"))
        self.assertEqual(response.body, "secret=1")

    # ---- D3 curl 的 chunked 矛盾 ----
    def test_curl_chunked_contradiction_degrades_to_opaque(self):
        path = self.write_text("c.curl", curl_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Transfer-Encoding", "chunked"),
                              ("Content-Type", "text/html")],
            response_body="<html><body>decoded by curl</body></html>"))
        loaded = self.load(path)
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_OPAQUE"),
                         f"D3：curl 已解码正文 + chunked 头必须降级 opaque，实际 {response.body_kind!r}")
        self.assertTrue(any("chunked-unparsable" in warning for warning in response.warnings),
                        f"D3：必须记 chunked-unparsable，实际 {response.warnings!r}")
        self.assertEqual(response.headers.get("transfer-encoding"), "chunked",
                         "D3：适配器不许改 Transfer-Encoding 头")
        self.assertTrue(any("curl" in note for note in loaded.notes),
                        f"D3：notes 要说明 curl 的正文已解码，实际 {loaded.notes!r}")
        self.assertIn("decoded by curl", loaded.canonical_text,
                      "D3：正文必须保留（降级不等于丢正文）")

    # ---- D4 正文含标记行 -> AdapterError ----
    def test_har_body_with_marker_line_raises_adapter_error(self):
        entry = har_entry(
            url="https://example.com/a",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/plain")],
            content_text=f"payload\n{REQUEST_MARKER}\nmore\n",
        )
        path = self.write_text("marker.har", har_document([entry]))
        with self.assertRaises(AdapterError) as ctx:
            load_exchange(path)
        message = str(ctx.exception)
        self.assertIn("标记", message,
                      f"D4：消息要说明正文含标记行，实际 {message!r}")
        self.assertIn("转义", message,
                      f"D4：消息要说明拒绝转义以免篡改证据，实际 {message!r}")

    def test_raw_body_with_marker_line_raises_adapter_error(self):
        path = self.write_text("marker.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/plain")],
            response_body=f"x\n{RESPONSE_MARKER}\ny\n"))
        with self.assertRaises(AdapterError):
            load_exchange(path)

    # ---- D5 丢弃字段必须留痕 ----
    def test_har_cookies_and_querystring_are_noted(self):
        entry = har_entry(
            url="https://example.com/a?token=abc123",
            request_headers=[("Host", "example.com")],
            cookies=[{"name": "sid", "value": "1"}],
            query_string=[{"name": "token", "value": "abc123"}],
            response_headers=[("Set-Cookie", "sid=1")],
        )
        loaded = self.load(self.write_text("d5.har", har_document([entry])))
        self.assert_note_mentions(loaded, "cookie")
        self.assert_note_mentions(loaded, "querystring")

    def test_curl_star_lines_are_noted(self):
        path = self.write_text("d5.curl", curl_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        loaded = self.load(path)
        text = self.notes_text(loaded).lower()
        self.assertTrue("*" in text or "连接" in text or "curl" in text,
                        f"D5：curl 的 `* ` 连接信息行被丢弃必须留痕，实际 {loaded.notes!r}")

    def test_burp_metadata_fields_are_noted(self):
        item = burp_item(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")],
            url="https://example.com/x", host="metadata.example",
            mimetype="HTML", extension="null", comment="from burp")
        loaded = self.load(self.write_text("d5.xml", burp_document(item)))
        notes = self.notes_text(loaded).lower()
        for keyword in ("url", "mimetype", "extension", "comment"):
            self.assertIn(keyword, notes,
                          f"D5：Burp 的 <{keyword}> 被丢弃必须留痕，实际 {loaded.notes!r}")

    # ---- D7 退出码 ----
    def test_unknown_format_value_exits_3(self):
        path = self.write_text("d7.har", har_document([har_entry()]))
        proc = subprocess.run(
            [sys.executable, "-m", "src.loader", str(path), "--format", "csv", "--info"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 3,
                         f"D7：`--format` 传未知值必须退出 3，实际 {proc.returncode}；"
                         f"stderr={proc.stderr[:200]}")

    def test_unknown_format_exits_2(self):
        path = self.write_text("d7.bin", "no format markers here\n")
        proc = subprocess.run(
            [sys.executable, "-m", "src.loader", str(path), "--info"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 2,
                         f"D7：格式未知必须退出 2，实际 {proc.returncode}")


# ===========================================================================
# 2.5.2-D8：raw 分界判据（先按声明消费正文，再找状态行）
# ===========================================================================
class TestRawBoundaryD8(LoaderCase):
    """D8：不得只靠行首匹配 `^HTTP/`，也不得把响应静默吞进请求正文。"""

    def test_status_line_glued_to_body_without_crlf(self):
        """真实抓包：请求正文末尾没 CRLF，状态行贴在同一行。"""
        text = ("POST /post HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 8\r\n"
                "\r\n"
                'sample"}'                    # 正好 8 字节，末尾无 CRLF
                "HTTP/1.1 200 OK\r\n"          # 状态行贴在同一行
                "Content-Type: text/html\r\n"
                "\r\n")
        loaded = self.load(self.write_text("glued.raw", text))
        self.assertIsNotNone(loaded.exchange.response,
                             "D8：状态行贴正文行时也必须分出响应，不能静默吞掉")
        self.assertEqual(loaded.exchange["status_code"], 200)
        self.assertEqual(loaded.exchange.request.body_bytes, b'sample"}',
                         "D8：正文必须按 Content-Length 精确消费")
        self.assertTrue(
            any("CRLF" in note and "同一行" in note for note in loaded.notes),
            f"D8：必须记 note 说明正文末尾无 CRLF、响应贴同一行，实际 {loaded.notes!r}",
        )

    def test_status_line_after_blank_lines_is_split(self):
        """CL 精确消费后紧跟 `\\r\\n\\r\\n` 再是状态行。"""
        text = ("POST /post HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "Content-Length: 4\r\n"
                "\r\n"
                "abcd"
                "\r\n\r\n"
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        loaded = self.load(self.write_text("blankgap.raw", text))
        self.assertIsNotNone(loaded.exchange.response)
        self.assertEqual(loaded.exchange.request.body, "abcd")
        self.assertEqual(loaded.exchange["status_code"], 200)

    def test_garbage_remainder_without_framing_raises(self):
        """既无 CL 无 TE、剩余又不是状态行 → AdapterError，不许假装成功。"""
        text = ("POST /post HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "\r\n"
                "this is not a status line at all\r\n")
        with self.assertRaises(AdapterError) as ctx:
            load_exchange(self.write_text("garbage.raw", text))
        message = str(ctx.exception)
        self.assertIn("剩余", message,
                      f"D8：错误消息要说明剩余字节，实际 {message!r}")

    def test_garbage_remainder_does_not_silently_become_body(self):
        """反向保障：不许把垃圾当正文吞掉、然后报 0 finding 成功返回。"""
        text = ("POST /post HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "Content-Length: 4\r\n"
                "\r\n"
                "abcd"
                "not-a-status-line\r\n")
        with self.assertRaises(AdapterError):
            load_exchange(self.write_text("tailgarbage.raw", text))

    def test_chunked_request_body_glued_to_status_line(self):
        """F6：请求正文用 chunked 编码且紧贴响应状态行（无尾随 CRLF），响应仍要正确分出。"""
        chunked_body = "4\r\nPOST\r\n0\r\n\r\n"
        text = ("POST /post HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "Transfer-Encoding: chunked\r\n"
                "\r\n"
                + chunked_body
                + "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
        loaded = self.load(self.write_text("chunkreq.raw", text))
        self.assertIsNotNone(loaded.exchange.response,
                             "F6：chunked 请求正文贴状态行时也必须分出响应")
        self.assertEqual(loaded.exchange["status_code"], 200)
        request = loaded.exchange.request
        self.assertEqual(request.body_kind, body_kind("BODY_CHUNKED"),
                         f"F6：请求正文应按 chunked 解码，实际 {request.body_kind!r}")
        self.assertEqual(request.body, "POST")


# ===========================================================================
# 2.5.4-F5：BodyKind 常量必须导出（断言不得用裸字符串）
# ===========================================================================
class TestBodyKindConstants(LoaderCase):
    """F5：`http_parser` 导出 body_kind 常量，测试全程用常量断言。"""

    EXPECTED = {
        "BODY_NONE": "none",
        "BODY_CONTENT_LENGTH": "content-length",
        "BODY_CHUNKED": "chunked",
        "BODY_CONFLICT": "conflict",
        "BODY_INVALID_CL": "invalid-cl",
        "BODY_INVALID_TE": "invalid-te",
        "BODY_TRUNCATED": "truncated",
        "BODY_OPAQUE": "opaque",
    }

    def test_constants_are_exported_with_expected_values(self):
        missing = [name for name in self.EXPECTED if not hasattr(hp, name)]
        self.assertEqual(missing, [], f"F5：http_parser 缺少常量 {missing}")
        for name, value in self.EXPECTED.items():
            self.assertEqual(getattr(hp, name), value,
                             f"F5：{name} 的值应为 {value!r}")

    def test_assertions_use_constants_not_bare_strings(self):
        """自证：本文件里 body_kind 的比较必须经由 body_kind() 取常量。"""
        source = Path(__file__).read_text(encoding="utf-8")
        banned = re.findall(
            r'body_kind\s*(?:==|,)\s*"(?:none|content-length|chunked|conflict'
            r'|invalid-cl|invalid-te|truncated|opaque)"',
            source,
        )
        self.assertEqual(banned, [],
                         f"F5：不得用裸字符串比较 body_kind，发现 {len(banned)} 处")


# 2.5.2-D9：LoadedExchange.scheme 通道
# ===========================================================================
class TestSchemeD9(LoaderCase):
    """D9：har/burp/curl/raw 四种来源各一条，缺线索时必须是 None。"""

    def _scheme(self, loaded):
        self.assertTrue(hasattr(loaded, "scheme"),
                        "D9：LoadedExchange 必须新增 scheme 字段")
        return loaded.scheme

    def test_har_scheme_from_url(self):
        https_har = self.write_text("s1.har", har_document([
            har_entry(url="https://example.com/a")]))
        http_har = self.write_text("s2.har", har_document([
            har_entry(url="http://example.com/a")]))
        self.assertEqual(self._scheme(self.load(https_har)), "https")
        self.assertEqual(self._scheme(self.load(http_har)), "http")

    def test_burp_scheme_from_url_element(self):
        https_burp = self.write_text("s3.xml", burp_document(burp_item(
            url="https://example.com/x")))
        http_burp = self.write_text("s4.xml", burp_document(burp_item(
            url="http://example.com/x")))
        no_url_burp = self.write_text("s5.xml", burp_document(burp_item()))
        self.assertEqual(self._scheme(self.load(https_burp)), "https")
        self.assertEqual(self._scheme(self.load(http_burp)), "http")
        self.assertIsNone(self._scheme(self.load(no_url_burp)),
                          "D9：Burp 没有 <url> 时 scheme 必须是 None")

    def test_curl_scheme_from_port_clue(self):
        https_curl = self.write_text("s6.curl", curl_document(port=443))
        http_curl = self.write_text("s7.curl", curl_document(port=80))
        self.assertEqual(self._scheme(self.load(https_curl)), "https")
        self.assertEqual(self._scheme(self.load(http_curl)), "http")

    def test_curl_scheme_none_without_clue(self):
        plain = self.write_text("s8.curl", curl_document(star_lines=False))
        self.assertIsNone(self._scheme(self.load(plain)),
                          "D9：curl 没有端口/URL 线索时 scheme 必须是 None")

    def test_raw_scheme_from_absolute_form(self):
        absolute = self.write_text("s9.raw", raw_document(
            target="https://example.com/x",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        self.assertEqual(self._scheme(self.load(absolute)), "https")

    def test_raw_scheme_from_host_port(self):
        host443 = self.write_text("s10.raw", raw_document(
            request_headers=[("Host", "example.com:443")],
            response_headers=[("Content-Type", "text/html")]))
        self.assertEqual(self._scheme(self.load(host443)), "https")

    def test_raw_scheme_none_without_clue(self):
        plain = self.write_text("s11.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        self.assertIsNone(self._scheme(self.load(plain)))

    def test_legacy_scheme_is_none(self):
        loaded = self.load(PROJECT_ROOT / "data" / "sample_http.txt")
        self.assertIsNone(self._scheme(loaded),
                          "D9：legacy 没有 scheme 来源，必须是 None")

    def test_scheme_none_puts_missing_hsts_into_skipped(self):
        plain = self.write_text("s12.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))
        loaded = self.load(plain)
        hint = {"https": True, "http": False}.get(loaded.scheme)
        report = analyze(loaded.exchange, https_hint=hint)
        self.assertEqual([f for f in report.findings if f.rule_id == "header.missing-hsts"],
                         [], "scheme 未知时不得报 missing-hsts")
        reasons = [reason for rule_id, reason in report.skipped
                   if rule_id == "header.missing-hsts"]
        self.assertTrue(reasons, f"D9：应进 skipped，实际 {report.skipped!r}")
        # 2.7.7-X1 统一了原因措辞（「传输方式未知（https_hint=None），无法判断 HSTS 是否生效」），
        # 这里断语义不断整句，避免下次统一措辞又假红。
        joined = " | ".join(reasons)
        self.assertTrue("传输方式未知" in joined or "未知是否 HTTPS" in joined,
                        f"D9：skipped 原因必须说明传输方式未知，实际 {joined!r}")


class TestHttpsHintCli(LoaderCase):
    """F1/F2：CLI 的 HTTPS 判定优先级。

    **F2 铁律**：JSON 输出一律先 `json.loads()`，只看 `payload["findings"]` 里的
    `rule_id`——绝不拿整段 stdout 做 `in`（stdout 的 `skipped`/`coverage` 里也有同样的字符串）。
    """

    def _run(self, path, *args):
        return subprocess.run(
            [sys.executable, "-m", "src.analyzer", str(path), "--json", *args],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=120)

    def _payload(self, proc):
        self.assertEqual(proc.returncode, 0, f"退出码应为 0，stderr={proc.stderr[:300]}")
        return json.loads(proc.stdout)          # F2：先结构化，再断言

    def _finding_ids(self, proc):
        payload = self._payload(proc)
        self.assertIn("findings", payload)
        return [item["rule_id"] for item in payload["findings"]]

    def _skipped_ids(self, proc):
        payload = self._payload(proc)
        return [entry[0] for entry in payload.get("skipped", [])]

    # ---- 三种样本 ----
    def _https_sample(self):
        return self.write_text("f1https.raw", raw_document(
            target="https://example.com/x",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))

    def _http_sample(self):
        return self.write_text("f1http.raw", raw_document(
            target="http://example.com/x",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))

    def _unknown_sample(self):
        return self.write_text("f1unknown.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))

    # ---- auto 三态 ----
    def test_auto_https_reports_hsts(self):
        ids = self._finding_ids(self._run(self._https_sample()))
        self.assertIn("header.missing-hsts", ids,
                      f"F1：auto + https 必须出 missing-hsts，实际 findings={ids}")

    def test_auto_http_does_not_report_hsts(self):
        ids = self._finding_ids(self._run(self._http_sample()))
        self.assertNotIn("header.missing-hsts", ids,
                         f"F1：auto + http 不得出 missing-hsts，实际 findings={ids}")

    def test_auto_unknown_goes_to_skipped(self):
        proc = self._run(self._unknown_sample())
        ids = self._finding_ids(proc)
        self.assertNotIn("header.missing-hsts", ids,
                         f"F1：auto + 未知 scheme 不得出 finding，实际 findings={ids}")
        self.assertIn("header.missing-hsts", self._skipped_ids(proc),
                      "F1：未知 scheme 必须进 skipped")

    def test_default_is_auto(self):
        ids = self._finding_ids(self._run(self._https_sample()))
        self.assertIn("header.missing-hsts", ids, "F1：默认（不传参数）等同 auto")

    # ---- 显式 yes / no ----
    def test_hint_yes_forces_report(self):
        ids = self._finding_ids(self._run(self._unknown_sample(), "--https-hint", "yes"))
        self.assertIn("header.missing-hsts", ids,
                      f"F1：--https-hint yes 必须强制判 HTTPS，实际 findings={ids}")

    def test_hint_no_suppresses(self):
        ids = self._finding_ids(self._run(self._https_sample(), "--https-hint", "no"))
        self.assertNotIn("header.missing-hsts", ids,
                         f"F1：--https-hint no 必须抑制，实际 findings={ids}")

    # ---- 优先级：hint 赢 --https ----
    def test_hint_wins_over_legacy_https_flag(self):
        proc = self._run(self._https_sample(), "--https", "yes", "--https-hint", "no")
        ids = self._finding_ids(proc)
        self.assertNotIn("header.missing-hsts", ids,
                         f"F1：hint 与 --https 矛盾时必须 hint 赢，实际 findings={ids}")
        self.assertTrue(proc.stderr.strip(),
                        "F1：两者矛盾时要记一条 stderr 提示（不报错）")

    def test_hint_yes_wins_over_legacy_https_no(self):
        proc = self._run(self._http_sample(), "--https", "no", "--https-hint", "yes")
        ids = self._finding_ids(proc)
        self.assertIn("header.missing-hsts", ids,
                      f"F1：hint=yes 应压过 --https no，实际 findings={ids}")

    # ---- 非法值 ----
    def test_illegal_hint_value_exits_3(self):
        proc = self._run(self._https_sample(), "--https-hint", "unknown")
        self.assertEqual(proc.returncode, 3,
                         f"F1：--https-hint 非法值必须退出 3，实际 {proc.returncode}")


# ===========================================================================
# 2.5.2-D13：HEAD 语义在四种格式上一致
# ===========================================================================
class TestHeadSemanticsD13(LoaderCase):
    """D13：HEAD 的响应正文恒为空，CL 只表示"GET 会取回多少"，不得报 body-truncated。"""

    def _assert_head_semantics(self, loaded, label):
        response = loaded.exchange.response
        self.assertIsNotNone(response, f"{label}：HEAD 也要产出响应侧")
        self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"),
                         f"{label}：D13 要求 body_kind=truncated，实际 {response.body_kind!r}")
        self.assertFalse(
            any("body-truncated" in warning for warning in response.warnings),
            f"{label}：D13 禁止 HEAD 出 body-truncated warning，实际 {response.warnings!r}")
        self.assertTrue(any("RFC 9110" in note and "9.3.2" in note for note in loaded.notes),
                        f"{label}：notes 必须引用 RFC 9110 §9.3.2，实际 {loaded.notes!r}")

    def test_head_in_raw(self):
        path = self.write_text("h.raw", raw_document(
            method="HEAD",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Length", "100")]))
        self._assert_head_semantics(self.load(path), "raw")

    def test_head_in_curl(self):
        path = self.write_text("h.curl", curl_document(
            method="HEAD",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Length", "100")]))
        self._assert_head_semantics(self.load(path), "curl")

    def test_head_in_har(self):
        path = self.write_text("h.har", har_document([har_entry(
            method="HEAD",
            url="https://example.com/x",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Length", "100")])]))
        self._assert_head_semantics(self.load(path), "har")

    def test_head_in_burp(self):
        path = self.write_text("h.xml", burp_document(burp_item(
            method="HEAD",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Length", "100")])))
        self._assert_head_semantics(self.load(path), "burp")


# ===========================================================================
# 2.5.2 §5：真实样本硬指标（我负责的那两项：崩溃 0 与 evidence 违规 0）
# ===========================================================================
class TestRealSamples(LoaderCase):
    """3BOT 采的真实样本在 `data/real/`；这里只做只读回归，不改任何样本。"""

    REAL_DIR = PROJECT_ROOT / "data" / "real"

    def _files(self):
        if not self.REAL_DIR.is_dir():
            self.skipTest("没有 data/real/（3BOT 的样本）")
        files = sorted(p for p in self.REAL_DIR.iterdir()
                       if p.is_file() and not p.name.startswith("."))
        if not files:
            self.skipTest("data/real/ 为空")
        return files

    def test_no_crash_and_evidence_always_in_canonical(self):
        crashes, violations = [], []
        for path in self._files():
            try:
                loaded = load_exchange(path)
            except Exception as exc:  # noqa: BLE001 —— 崩溃数就是指标本身
                crashes.append((path.name, f"{type(exc).__name__}: {exc}"))
                continue
            scheme = getattr(loaded, "scheme", None)
            https_hint = True if scheme == "https" else (False if scheme == "http" else None)
            report = analyze(loaded.exchange, https_hint=https_hint)
            for finding in report.findings:
                if finding.evidence not in loaded.canonical_text:
                    violations.append((path.name, finding.rule_id, finding.evidence))
        self.assertEqual(crashes, [], f"真实样本崩溃数必须为 0，实际：{crashes}")
        self.assertEqual(violations, [], f"evidence 子串违规必须为 0，实际：{violations}")

    def test_httpbin_post_raw_produces_findings(self):
        """配额指标：`py_httpbin_post.raw` 解析修复后必须出 finding（原来 0 条）。"""
        path = self.REAL_DIR / "py_httpbin_post.raw"
        if not path.is_file():
            self.skipTest("没有 py_httpbin_post.raw")
        loaded = self.load(path)
        self.assertIsNotNone(loaded.exchange.response,
                             "D8：这份样本必须能分出响应")
        report = analyze(loaded.exchange, https_hint=False)
        self.assertGreater(len(report.findings), 0,
                           "配额指标：py_httpbin_post.raw 的 finding 数必须 > 0")


# ===========================================================================
# 2.5.3-E5a：lenient_body × strict_markers 2×2 矩阵
# ===========================================================================
class TestLenientStrictMatrix(LoaderCase):
    """E5a：两个开关互不干扰，四种组合各测一遍。"""

    def _parse(self, document, *, lenient, strict):
        return hp.parse_http_bytes(document.encode("latin-1"),
                                   strict_markers=strict, lenient_body=lenient)

    def test_cl_mismatch_matrix(self):
        """`lenient_body` 决定是否降级；`strict_markers` 与它无关。"""
        document = marker_document(response_headers=("Content-Length: 10",), body="abcd")
        expectations = {
            (False, True): "raise",
            (True, True): "truncated",
            (False, False): "raise",
            (True, False): "truncated",
        }
        for (lenient, strict), expected in expectations.items():
            with self.subTest(lenient_body=lenient, strict_markers=strict):
                if expected == "raise":
                    with self.assertRaises(hp.MalformedBody):
                        self._parse(document, lenient=lenient, strict=strict)
                else:
                    response = self._parse(document, lenient=lenient, strict=strict).response
                    self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"))

    def test_missing_marker_matrix(self):
        """`strict_markers` 决定缺标记时是否报错；`lenient_body` 与它无关。"""
        document = f"{REQUEST_MARKER}\r\n\r\nGET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"
        for strict in (True, False):
            for lenient in (True, False):
                with self.subTest(lenient_body=lenient, strict_markers=strict):
                    if strict:
                        with self.assertRaises(hp.HttpParseError):
                            self._parse(document, lenient=lenient, strict=strict)
                    else:
                        exchange = self._parse(document, lenient=lenient, strict=strict)
                        self.assertEqual(len(exchange.transactions), 1)
                        self.assertIsNotNone(exchange.request)
                        self.assertIsNone(exchange.response)


# ===========================================================================
# 2.5.3-E5b：D5 的 notes 条数与可定位性
# ===========================================================================
class TestDroppedFieldNoteCounts(LoaderCase):
    """E5b：每个被丢弃字段来源**至少一条** note，且文本能定位到来源。"""

    def _count_notes_matching(self, loaded, *needles):
        hits = 0
        for note in loaded.notes:
            lowered = note.lower()
            if any(needle.lower() in lowered for needle in needles):
                hits += 1
        return hits

    def test_har_cookies_and_querystring_each_have_own_note(self):
        entry = har_entry(
            url="https://example.com/a?token=abc",
            request_headers=[("Host", "example.com")],
            cookies=[{"name": "sid", "value": "1"}],
            query_string=[{"name": "token", "value": "abc"}],
        )
        loaded = self.load(self.write_text("n1.har", har_document([entry])))
        self.assertGreaterEqual(self._count_notes_matching(loaded, "cookie"), 1,
                                f"HAR cookies 数组至少要一条 note，实际 {loaded.notes!r}")
        self.assertGreaterEqual(self._count_notes_matching(loaded, "querystring"), 1,
                                f"HAR queryString 数组至少要一条 note，实际 {loaded.notes!r}")

    def test_curl_star_lines_and_data_not_shown_each_have_own_note(self):
        doc = curl_document(request_headers=[("Host", "example.com")],
                            response_headers=[("Content-Type", "text/html")],
                            data_not_shown=True)
        loaded = self.load(self.write_text("n2.curl", doc))
        self.assertGreaterEqual(self._count_notes_matching(loaded, "* ", "连接信息"), 1,
                                f"D5：curl 的 `* ` 行要留 note，实际 {loaded.notes!r}")
        self.assertGreaterEqual(self._count_notes_matching(loaded, "data not shown"), 1,
                                f"D5：`[data not shown]` 要留 note，实际 {loaded.notes!r}")

    def test_burp_each_metadata_element_has_own_note(self):
        item = burp_item(request_headers=[("Host", "example.com")],
                         response_headers=[("Content-Type", "text/html")],
                         url="https://example.com/x", host="metadata.example",
                         mimetype="HTML", extension="null", comment="from burp")
        loaded = self.load(self.write_text("n3.xml", burp_document(item)))
        for needle in ("url", "host", "mimetype", "extension", "comment"):
            self.assertGreaterEqual(
                self._count_notes_matching(loaded, needle), 1,
                f"E5b：Burp 的 {needle} 至少要一条 note，实际 {loaded.notes!r}")

    def test_note_count_grows_with_dropped_fields(self):
        """丢掉 5 个元数据字段时，notes 条数必须比"什么都不丢"多。"clean" 基线可能为 1（宽松模式那条）。"""
        bare = self.load(self.write_text("n4.xml", burp_document(burp_item(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")]))))
        rich = self.load(self.write_text("n5.xml", burp_document(burp_item(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html")],
            url="https://example.com/x", host="metadata.example",
            mimetype="HTML", extension="null", comment="from burp"))))
        self.assertGreaterEqual(len(rich.notes), len(bare.notes) + 5,
                                f"E5b：5 个被丢弃字段应至少带来 5 条 note；"
                                f"bare={bare.notes!r} rich={rich.notes!r}")


# ===========================================================================
# 2.5.3-E5c / E2：TE 与 CL 并存时 TE 优先
# ===========================================================================
class TestTeClPriority(LoaderCase):
    """E2/E5c：TE 存在时只按 TE 语义处理；chunked 不可解 → `opaque` 且忽略 CL。"""

    def _parse(self, document, **kwargs):
        return hp.parse_http_bytes(document.encode("latin-1"), **kwargs)

    def test_te_unparsable_with_cl_is_opaque_and_ignores_cl(self):
        body = "<html>hi</html>"  # 14 字节，若按 CL=8 会截断
        document = marker_document(
            response_headers=("Transfer-Encoding: chunked", "Content-Length: 8"),
            body=body)
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_OPAQUE"),
                         f"E2：TE 不可解应 opaque，实际 {response.body_kind!r}")
        self.assertEqual(response.body, body,
                         "E2：opaque 必须忽略 CL（否则正文会被截成 8 字节）")
        self.assertTrue(any("chunked-unparsable" in warning for warning in response.warnings),
                        f"E2：要记 chunked-unparsable，实际 {response.warnings!r}")
        self.assertTrue(any("te-cl-conflict" in warning for warning in response.warnings),
                        f"E2：TE 与 CL 并存要记 te-cl-conflict，实际 {response.warnings!r}")

    def test_te_parsable_with_cl_is_chunked_and_records_conflict(self):
        document = marker_document(
            response_headers=("Transfer-Encoding: chunked", "Content-Length: 4"),
            body="4\r\nabcd\r\n0\r\n\r\n")
        response = self._parse(document, lenient_body=True).response
        self.assertEqual(response.body_kind, body_kind("BODY_CHUNKED"),
                         "E2：TE 可解时按 chunked 解码")
        self.assertEqual(response.body, "abcd")
        self.assertTrue(any("te-cl-conflict" in warning for warning in response.warnings),
                        f"E2：即使 chunked 可解，TE+CL 并存也要记 conflict，实际 {response.warnings!r}")

    def test_strict_mode_keeps_conflict_verdict(self):
        """E2 只改宽松模式；严格模式沿用 2.2 冻结行为：不猜、`conflict`、不抛异常。"""
        document = marker_document(
            response_headers=("Transfer-Encoding: chunked", "Content-Length: 8"),
            body="<html>hi</html>")
        response = self._parse(document).response
        self.assertEqual(response.body_kind, body_kind("BODY_CONFLICT"),
                         f"严格模式下 TE+CL 仍是 conflict（2.2 冻结），实际 {response.body_kind!r}")
        self.assertTrue(any("te-cl-conflict" in warning for warning in response.warnings))

    def test_headers_are_not_rewritten_in_conflict(self):
        document = marker_document(
            response_headers=("Transfer-Encoding: chunked", "Content-Length: 8"),
            body="<html>hi</html>")
        headers = self._parse(document, lenient_body=True).response.headers
        self.assertEqual(headers.get_all("content-length"), ["8"])
        self.assertEqual(headers.get_all("transfer-encoding"), ["chunked"])


# ===========================================================================
# 2.5.3-E3：warning 必须传播到 AnalysisReport
# ===========================================================================
class TestMessageWarningsInReport(LoaderCase):
    """E3：`AnalysisReport.message_warnings` 字段 + `to_dict()` + `to_markdown()` + CLI 的 `--json`。"""

    def _clean(self):
        path = self.write_text("e3clean.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", "2")],
            response_body="hi"))
        return self.load(path)

    def _truncated(self):
        path = self.write_text("e3trunc.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", "100")]))
        return self.load(path)

    def test_field_exists_and_is_empty_without_warnings(self):
        report = analyze(self._clean().exchange, https_hint=True)
        self.assertTrue(hasattr(report, "message_warnings"),
                        "E3：AnalysisReport 必须新增 message_warnings")
        self.assertIsInstance(report.message_warnings, list)
        payload = report.to_dict()
        self.assertIn("message_warnings", payload,
                      "E3：to_dict() 必须带该键（无 warning 时给空列表，不许省略）")
        self.assertEqual(payload["message_warnings"], [])

    def test_truncated_body_shows_up_as_structured_warning(self):
        report = analyze(self._truncated().exchange, https_hint=True)
        entries = report.to_dict()["message_warnings"]
        self.assertTrue(entries, "E3：截断正文的样本该键不得为空")
        for entry in entries:
            self.assertIsInstance(entry, dict)
            for key in ("where", "transaction", "warning"):
                self.assertIn(key, entry, f"E3：每条 warning 必须含 {key}，实际 {entry!r}")
            self.assertIn(entry["where"], ("request", "response"))
            self.assertIsInstance(entry["transaction"], int)
            self.assertIsInstance(entry["warning"], str)
        self.assertTrue(any("body-truncated" in entry["warning"] for entry in entries),
                        f"E3：应包含 body-truncated，实际 {entries!r}")

    def test_markdown_has_integrity_section(self):
        report = analyze(self._truncated().exchange, https_hint=True)
        markdown = report.to_markdown()
        self.assertIn("证据完整性", markdown,
                      "E3：to_markdown() 末尾必须加「证据完整性」一节")

    def test_cli_json_exposes_message_warnings(self):
        path = self.write_text("e3.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", "100")]))
        proc = subprocess.run([sys.executable, "-m", "src.analyzer", str(path), "--json"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr[:300]}")
        payload = json.loads(proc.stdout)
        self.assertIn("message_warnings", payload,
                      "E3：--json 输出必须含 message_warnings 键")
        self.assertTrue(payload["message_warnings"],
                        "E3：截断正文的样本，--json 里 message_warnings 不得为空")

    def _message_warnings(self, exchange):
        """报文层（不是报告层）的真警告，按 (where, transaction, 文本) 收集。"""
        pairs = []
        for transaction in exchange.transactions:
            for where, message in (("request", transaction.request),
                                   ("response", transaction.response)):
                if message is None:
                    continue
                for warning in getattr(message, "warnings", []) or []:
                    pairs.append((where, transaction.index, warning))
        return pairs

    def test_warning_propagates_with_matching_fields(self):
        """J2 正例：报文层有真 warning → 报告层必须逐条对上（where + transaction + 文本）。"""
        loaded = self._truncated()
        report = analyze(loaded.exchange, https_hint=True)
        entries = report.to_dict()["message_warnings"]
        pairs = self._message_warnings(loaded.exchange)
        self.assertTrue(pairs, "前置：这份报文层必须有 warning（CL 100 / 实际 0）")
        for where, index, warning in pairs:
            matches = [e for e in entries
                       if e["where"] == where
                       and e["transaction"] == index
                       and e["warning"] == warning]
            self.assertEqual(len(matches), 1,
                             f"J2：报文层 warning 必须原样传播到报告层，"
                             f"缺 {where}/{index}/{warning!r}，实际 entries={entries!r}")
        self.assertEqual(len(entries), len(pairs),
                         f"J2：报告层不得多出报文层没有的条目，entries={entries!r}")

    def test_no_message_warning_means_empty_list(self):
        """J2 反例：报文层无 warning → 报告层必须是空列表（键仍在）。"""
        loaded = self._clean()
        self.assertEqual(self._message_warnings(loaded.exchange), [],
                         "前置：干净样本报文层不该有 warning")
        payload = analyze(loaded.exchange, https_hint=True).to_dict()
        self.assertIn("message_warnings", payload)
        self.assertEqual(payload["message_warnings"], [])

    def test_head_explanation_is_not_a_message_warning(self):
        """J1：HEAD 无正文的 RFC 说明是解释不是警告——留在 notes，不进 message_warnings。"""
        path = self.write_text("j1head.raw", raw_document(
            method="HEAD",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", "1024")],
            response_body=None))
        loaded = self.load(path)
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_TRUNCATED"),
                         "前置：HEAD + CL>0 + 空正文应为 truncated")
        self.assertEqual(list(getattr(response, "warnings", []) or []), [],
                         "D2/J1：HEAD 的截断不得产生 body-truncated warning")
        payload = analyze(loaded.exchange, https_hint=True).to_dict()
        self.assertEqual(payload["message_warnings"], [],
                         f"J1：HEAD 的 RFC 说明不得进 message_warnings，"
                         f"实际 {payload['message_warnings']!r}")
        self.assertTrue(any("RFC 9110" in note and "9.3.2" in note for note in loaded.notes),
                        f"J1：解释应留在 notes，实际 notes={loaded.notes!r}")

    def test_real_samples_warnings_propagate_exactly(self):
        """J2 在真实样本上的机制断言：沿报文层逐条比对，不写"某文件必须有 N 条"。"""
        real_dir = PROJECT_ROOT / "data" / "real"
        if not real_dir.is_dir():
            self.skipTest("没有 data/real/")
        checked = 0
        for path in sorted(p for p in real_dir.iterdir()
                           if p.is_file() and not p.name.startswith(".")):
            try:
                loaded = load_exchange(path)
            except Exception:  # noqa: BLE001
                continue
            scheme = getattr(loaded, "scheme", None)
            hint = True if scheme == "https" else (False if scheme == "http" else None)
            entries = analyze(loaded.exchange, https_hint=hint).to_dict()["message_warnings"]
            pairs = self._message_warnings(loaded.exchange)
            self.assertEqual(
                sorted((e["where"], e["transaction"], e["warning"]) for e in entries),
                sorted(pairs),
                f"{path.name}：报告层 message_warnings 与报文层 warning 不一致")
            checked += 1
        if checked == 0:
            self.skipTest("没有可解析的真实样本")


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ===========================================================================
# 2.5.5-G1：curl 元信息行不是正文（修订 2.5.3-E1）
# ===========================================================================
def curl_raw(*, before_request=("* Trying 93.184.216.34:443...",),
             request_lines=("> GET /x HTTP/1.1", "> Host: example.com", ">"),
             after_request=(), response_lines=()):
    lines = list(before_request) + list(request_lines) + list(after_request) + list(response_lines)
    return "\r\n".join(lines) + "\r\n"


def curl_header_block(*, with_length=True, length="5"):
    lines = ["< HTTP/1.1 200 OK", "< Content-Type: text/html"]
    if with_length:
        lines.append(f"< Content-Length: {length}")
    lines.append("<")
    return lines


class TestCurlMetadataG1(LoaderCase):
    """G1：六类 curl 元信息行必须剔除，剔除后正文原样、不得造假降级。"""

    def _load(self, name, response_tail, *, with_length=True, length="5"):
        text = curl_raw(response_lines=curl_header_block(
            with_length=with_length, length=length) + list(response_tail))
        return self.load(self.write_text(name, text))

    def test_star_line_after_headers_not_in_body(self):
        loaded = self._load("g1star.curl", ["* TLSv1.3 (IN), TLS handshake, Finished", "hello"])
        self.assertEqual(loaded.exchange.response.body, "hello",
                         f"G1：`* ` 行不得进正文，实际 {loaded.exchange.response.body!r}")

    def test_progress_line_not_in_body(self):
        loaded = self._load("g1prog.curl", ["{ [16384 bytes data]", "hello"])
        self.assertEqual(loaded.exchange.response.body, "hello",
                         "G1：`{ [N bytes data]` 进度行不得进正文")

    def test_progress_lines_collapse_into_one_note(self):
        loaded = self._load("g1prog3.curl", ["{ [100 bytes data]", "{ [200 bytes data]",
                                            "{ [300 bytes data]", "hello"])
        notes = [note for note in loaded.notes if "bytes data" in note]
        self.assertEqual(len(notes), 1,
                         f"G1：同一类型只记一条 note，不许逐行刷屏，实际 {notes!r}")
        self.assertIn("3", notes[0],
                      f"G1：note 应说明被忽略的行数，实际 {notes[0]!r}")

    def test_data_not_shown_not_in_body(self):
        loaded = self._load("g1shown.curl", ["hello", "} [data not shown]"])
        self.assertEqual(loaded.exchange.response.body, "hello",
                         "G1：`} [data not shown]` 不得进正文")

    def test_brace_only_not_in_body(self):
        loaded = self._load("g1brace.curl", ["hello", "}"])
        self.assertEqual(loaded.exchange.response.body, "hello",
                         "G1：单独的 `}` 结束标记不得进正文")

    def test_percent_progress_not_in_body(self):
        loaded = self._load("g1pct.curl", ["% Total    % Received % Xferd  Average Speed", "hello"])
        self.assertEqual(loaded.exchange.response.body, "hello",
                         "G1：`% ` 进度表不得进正文")

    def test_blank_line_before_body_is_skipped(self):
        loaded = self._load("g1blank.curl", ["", "hello"])
        self.assertEqual(loaded.exchange.response.body, "hello",
                         "G1：正文起点前的空行必须跳过（否则正文会以 CRLF 开头）")

    def test_interleaved_metadata_only_strips_metadata(self):
        """G1 顺序性：元信息行与真实正文混排时，只剔元信息，正文逐行原序保留。"""
        loaded = self._load("g1mix.curl",
                            ["hello", "{ [100 bytes data]", "world", "}",
                             "* Connection #0 to host left intact", "tail"],
                            length="18")
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"),
                         f"G1：混排时正文仍按 CL 定界，实际 {response.body_kind!r}")
        self.assertEqual(response.body.splitlines(), ["hello", "world", "tail"],
                         f"G1：元信息必须剔除且正文保持原序，实际 {response.body!r}")
        self.assertNotIn("bytes data", response.body,
                         f"G1：进度行不得混进正文，实际 {response.body!r}")
        self.assertNotIn("Connection #0", response.body,
                         f"G1：`* ` 行不得混进正文，实际 {response.body!r}")

    def test_progress_table_second_row_not_in_body(self):
        r"""G1：`curl -v -#` 的进度表是**两行**，两行都不得进正文：

            % Total    % Received % Xferd  Average Speed   Time ...
                                             Dload  Upload   Total   Spent ...

        第一行命中 `^% ` 会被剔除，第二行以空格开头、不匹配六类里的任何一条，
        结果仍会混进正文并造出假 `body-truncated`——正是 G1 要消灭的那类污染。

        修复方向（需要裁决补模式）：剔除 `^% ` 行时，把紧随其后以空白开头的一行
        一并视为进度表的一部分；或新增模式 `^\s+Dload\s+Upload`。

        历史：本条曾标 @unittest.expectedFailure 钉住该缺口；2.5.10-K1 落地后转绿，装饰器已于 2026-10-31 删除。
        """
        loaded = self._load("g1pct2.curl",
                            ["% Total    % Received % Xferd  Average Speed   Time    Time",
                             "                                 Dload  Upload   Total   Spent",
                             "hello"],
                            length="5")
        response = loaded.exchange.response
        self.assertEqual(response.body, "hello",
                         f"G1：进度表两行都不该进正文，实际 {response.body!r}")
        self.assertNotIn("body-truncated", " ".join(response.warnings or []),
                         f"G1：不得因进度表造出假 body-truncated，实际 {response.warnings!r}")

    def test_indented_body_line_without_progress_header_is_kept(self):
        """K1 反向：没有进度表首行时，缩进的正文行不得被误杀。"""
        expected = "hello\r\n  indented json body\r\n"
        loaded = self._load("g1indent.curl",
                            ["hello", "{ [100 bytes data]", "  indented json body"],
                            length=str(len(expected)))
        response = loaded.exchange.response
        self.assertEqual(response.body, expected,
                         f"K1：缩进正文不得被当成元信息剔掉，实际 {response.body!r}")

    def test_indented_line_after_progress_header_without_token_is_kept(self):
        """K1 反向：进度表首行之后的缩进行若不含 Dload/Upload/Total/Spent，也必须保留。

        K1 原文：判据只认"进度表结构"，不做"凡空白开头就剔"的宽泛规则——正文行也可能缩进。
        """
        expected = "  not a progress token\r\nhello\r\n"
        loaded = self._load("g1indent2.curl",
                            ["% Total    % Received % Xferd  Average Speed",
                             "  not a progress token", "hello"],
                            length=str(len(expected)))
        response = loaded.exchange.response
        self.assertEqual(response.body, expected,
                         f"K1：只剔进度表结构，缩进的非进度行必须保留，实际 {response.body!r}")

    def test_metadata_only_body_is_none_without_fake_warnings(self):
        """G1 规则 3：剔除后正文为空 → body_kind=none，且不得编造降级 warning。"""
        loaded = self._load(
            "g1empty.curl",
            ["{ [2443 bytes data]", "}", "}", "* Connection #0 to host left intact",
             "% Total    % Received % Xferd"],
            length="2443")
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_NONE"),
                         f"G1：元信息剔除后应为 none，实际 {response.body_kind!r}，body={response.body!r}")
        joined = " ".join(response.warnings or [])
        self.assertNotIn("body-truncated", joined,
                         f"G1：不得产生假 body-truncated，实际 {response.warnings!r}")
        self.assertNotIn("chunked-unparsable", joined,
                         f"G1：不得产生假 chunked-unparsable，实际 {response.warnings!r}")

    def test_request_side_metadata_is_stripped(self):
        """G1 规则 5：请求侧同样适用。"""
        text = curl_raw(
            request_lines=("> POST /submit HTTP/1.1", "> Host: example.com",
                           "> Content-Length: 7", ">"),
            after_request=("a=1&b=2", "{ [7 bytes data]", "* Upload completely sent off: 7 bytes"),
            response_lines=curl_header_block())
        loaded = self.load(self.write_text("g1req.curl", text))
        self.assertEqual(loaded.exchange.request.body, "a=1&b=2",
                         f"G1：请求正文里的元信息行必须剔除，实际 {loaded.exchange.request.body!r}")


# ===========================================================================
# 2.5.6-H1：curl 的请求正文（`> ` 头块之后的非 `> ` 行）
# ===========================================================================
class TestCurlRequestBodyH1(LoaderCase):
    """H1：请求正文按非 `> ` 行收集，元信息剔除规则同样适用。"""

    def test_request_body_collected(self):
        text = curl_raw(request_lines=("> POST /submit HTTP/1.1", "> Host: example.com",
                                       "> Content-Length: 7", ">"),
                        after_request=("a=1&b=2",),
                        response_lines=curl_header_block())
        loaded = self.load(self.write_text("h1req.curl", text))
        request = loaded.exchange.request
        self.assertEqual(request.body, "a=1&b=2",
                         f"H1：`> ` 头块之后的非 `> ` 行必须是请求正文，实际 {request.body!r}")
        self.assertEqual(request.body_kind, body_kind("BODY_CONTENT_LENGTH"))

    def test_request_without_body_stays_none(self):
        text = curl_raw(response_lines=curl_header_block())
        loaded = self.load(self.write_text("h1noreq.curl", text))
        self.assertEqual(loaded.exchange.request.body_kind, body_kind("BODY_NONE"),
                         "H1：没有正文字段时请求正文应为 none")


# ===========================================================================
# 2.5.5-G2：适配器补的 CRLF 不得进 leftover
# ===========================================================================
class TestAdapterLeftoverG2(LoaderCase):
    def test_har_added_crlf_not_counted_as_leftover(self):
        entry = har_entry(response_headers=[("Content-Type", "text/html"),
                                            ("Content-Length", "5")],
                          content_text="hello")
        loaded = self.load(self.write_text("g2.har", har_document([entry]), encoding="utf-8"))
        warnings = list(getattr(loaded.exchange.response, "warnings", []) or [])
        leftovers = [w for w in warnings if "leftover" in w or "未被正文覆盖" in w]
        self.assertEqual(leftovers, [],
                         f"G2：适配器补的 CRLF 不得造出 cl-leftover，实际 {warnings!r}")


# ===========================================================================
# 2.5.5-G3：压缩正文必须留痕
# ===========================================================================
class TestCompressedBodyG3(LoaderCase):
    def _load(self, encoding):
        body = "".join(chr(value) for value in (0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00))
        path = self.write_text(f"g3{encoding}.raw", raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"),
                              ("Content-Encoding", encoding),
                              ("Content-Length", str(len(body)))],
            response_body=body))
        return self.load(path)

    def test_body_is_not_decompressed_and_noted(self):
        for encoding in ("gzip", "deflate", "br", "zstd"):
            with self.subTest(encoding=encoding):
                loaded = self._load(encoding)
                response = loaded.exchange.response
                self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"),
                                 "G3：body_kind 仍按 CL 判定，不因压缩改变")
                self.assertTrue(any("压缩" in note for note in loaded.notes),
                                f"G3：notes 必须记压缩未解压，实际 {loaded.notes!r}")
                report = analyze(loaded.exchange, https_hint=True)
                # 裁决 2.7.3-S3 把两件事拆开了：
                #   not-applicable = 这条规则对这个响应根本不适用
                #   skipped        = 规则适用，但某一部分（这里是正文）判不了
                # 压缩只影响触发点①「正文含敏感字面量」，所以记 skipped；
                # 记 not-applicable 会把「判不了」说成「不适用」，正好是漏报的掩护。
                self.assertEqual(report.coverage.get("header.cache-on-sensitive"),
                                 "skipped",
                                 "S3：规则适用、仅正文触发点判不了 -> skipped（不是 not-applicable）")


# ===========================================================================
# 2.5.6-H2/H4：正文不完整 → 正文相关规则进 skipped；与 message_warnings 不互斥
# ===========================================================================
class TestIncompleteBodySkippedH2(LoaderCase):
    def _truncated(self, name="h2trunc.raw"):
        return self.load(self.write_text(name, raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", "100")],
            response_body="token=leak")))

    def _opaque(self, name="h2opaque.raw"):
        text = curl_raw(response_lines=["< HTTP/1.1 200 OK",
                                        "< Content-Type: text/html",
                                        "< Transfer-Encoding: chunked",
                                        "<",
                                        "<html>not really chunked</html>"])
        return self.load(self.write_text(name, text))

    def test_truncated_body_skips_body_literal_rule(self):
        loaded = self._truncated()
        self.assertEqual(loaded.exchange.response.body_kind, body_kind("BODY_TRUNCATED"),
                         "前置：CL 100 / 实际 11 应为 truncated")
        report = analyze(loaded.exchange, https_hint=True)
        skipped = {entry[0]: entry[1] for entry in report.to_dict()["skipped"]}
        self.assertIn("header.cache-on-sensitive", skipped,
                      f"H2：正文不完整时该规则必须进 skipped，实际 {skipped!r}")
        self.assertIn("正文不完整", skipped["header.cache-on-sensitive"],
                      f"H2：skipped 原因要写明正文不完整，"
                      f"实际 {skipped['header.cache-on-sensitive']!r}")
        self.assertEqual(report.coverage.get("header.cache-on-sensitive"), "skipped",
                         "H2：coverage 必须是 skipped，不是 clean / not-applicable")

    def test_opaque_body_also_skips(self):
        loaded = self._opaque()
        self.assertEqual(loaded.exchange.response.body_kind, body_kind("BODY_OPAQUE"),
                         f"前置：伪造 chunked 应为 opaque，"
                         f"实际 {loaded.exchange.response.body_kind!r}")
        report = analyze(loaded.exchange, https_hint=True)
        self.assertEqual(report.coverage.get("header.cache-on-sensitive"), "skipped")

    def test_truncation_shows_in_both_message_warnings_and_skipped(self):
        """H4：报文级 warning 与规则级 skipped 不互斥。"""
        loaded = self._truncated("h4both.raw")
        payload = analyze(loaded.exchange, https_hint=True).to_dict()
        self.assertTrue(payload["message_warnings"], "H4：报文层必须有 body-truncated")
        skipped = {entry[0]: entry[1] for entry in payload["skipped"]}
        self.assertIn("header.cache-on-sensitive", skipped,
                      "H4：同一条截断事实也要在 skipped 里出现，两者不算重复")


# ===========================================================================
# 2.5.6-H3 / 2.5.8-J3：markdown 的「证据完整性」空节与真警告
# ===========================================================================
class TestMarkdownIntegritySectionH3(LoaderCase):
    def _load(self, name, length, body=None):
        return self.load(self.write_text(name, raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", length)],
            response_body=body)))

    def test_empty_section_keeps_placeholder_line(self):
        loaded = self._load("h3clean.raw", "2", "hi")
        markdown = analyze(loaded.exchange, https_hint=True).to_markdown()
        self.assertIn("证据完整性", markdown, "H3：无 warning 时也必须保留该节")
        self.assertIn("无证据完整性告警", markdown,
                      f"H3：空节正文必须写一行占位，末尾摘录={markdown[-300:]!r}")

    def test_section_lists_real_warning(self):
        loaded = self._load("h3trunc.raw", "100")
        markdown = analyze(loaded.exchange, https_hint=True).to_markdown()
        self.assertIn("证据完整性", markdown)
        self.assertIn("body-truncated", markdown, "J3：有真 warning 时该节必须列出来")


# ===========================================================================
# 2.5.7-I1：missing-hsts 的口径（看 coverage，不绑 finding 数）
# ===========================================================================
def _has_header(headers, name):
    """头名大小写不敏感地判存在（headers 是 HeaderMap，不是元组列表）。"""
    target = name.lower()
    keys = headers.keys() if hasattr(headers, "keys") else headers
    return any(str(key).lower() == target for key in keys)


class TestHstsVerdictI1(LoaderCase):
    def _analyze(self, name):
        path = PROJECT_ROOT / "data" / "real" / name
        if not path.is_file():
            self.skipTest(f"没有 data/real/{name}")
        loaded = load_exchange(path)
        scheme = getattr(loaded, "scheme", None)
        hint = True if scheme == "https" else (False if scheme == "http" else None)
        return loaded, analyze(loaded.exchange, https_hint=hint)

    def test_https_without_hsts_reports(self):
        """I1 正例：https 且响应无 HSTS → 必须出 finding。"""
        loaded, report = self._analyze("curl_baidu.curl")
        self.assertEqual(loaded.scheme, "https", "前置：该样本 scheme 应为 https")
        self.assertFalse(_has_header(loaded.exchange.response.headers,
                                     "strict-transport-security"),
                         "前置：该样本必须没有 HSTS 头，否则不是 D9 正例")
        self.assertIn("header.missing-hsts", [f.rule_id for f in report.findings],
                      f"I1：https 且无 HSTS 必须出 finding，"
                      f"实际 {[f.rule_id for f in report.findings]!r}")
        self.assertEqual(report.coverage.get("header.missing-hsts"), "hit")

    def test_https_with_hsts_is_clean_not_reported(self):
        """I1 反误报对照：https 且响应有 HSTS → 不报，coverage 为 clean。"""
        loaded, report = self._analyze("curl_github.curl")
        self.assertTrue(_has_header(loaded.exchange.response.headers,
                                    "strict-transport-security"),
                        "前置：该样本必须自带 HSTS 头（否则这条对照无意义）")
        self.assertNotIn("header.missing-hsts", [f.rule_id for f in report.findings],
                         "I1：已有 HSTS 却报 missing-hsts 就是误报")
        self.assertEqual(report.coverage.get("header.missing-hsts"), "clean",
                         "I2：用 coverage 判断规则是否跑过且干净")

    def test_multi_entry_judged_per_transaction(self):
        loaded, report = self._analyze("har_multi_2entries.har")
        self.assertGreaterEqual(len(loaded.exchange.transactions), 2,
                                "前置：该样本至少两个事务")
        hits = sorted(f.transaction for f in report.findings
                      if f.rule_id == "header.missing-hsts")
        self.assertEqual(hits, [1],
                         f"I1：应只在缺 HSTS 的那个事务上报出，实际事务号={hits!r}")


class TestWarningPropagationAllKinds(LoaderCase):
    """J1/J2：`message_warnings` 收的五种真警告，每种都要原样传播到报告层。

    机制断言：不绑"某文件必须出 N 条"，只断言"报文层有的，报告层必须有且字段对得上"。
    """

    CASES = {
        "body-truncated": ("j2trunc.raw", [("Content-Type", "text/html"),
                                          ("Content-Length", "100")], "hi"),
        "chunked-unparsable": ("j2chunk.raw", [("Content-Type", "text/html"),
                                              ("Transfer-Encoding", "chunked")],
                               "<html>not chunked</html>"),
        "cl-leftover": ("j2left.raw", [("Content-Type", "text/html"),
                                      ("Content-Length", "2")], "hello"),
        "te-cl-conflict": ("j2conflict.raw", [("Content-Type", "text/html"),
                                              ("Transfer-Encoding", "chunked"),
                                              ("Content-Length", "5")], "<html>no</html>"),
        "cl-mismatch": ("j2mismatch.raw", [("Content-Type", "text/html"),
                                           ("Content-Length", "5"),
                                           ("Content-Length", "7")], "hello"),
    }

    def _pairs(self, exchange):
        pairs = []
        for transaction in exchange.transactions:
            for where, message in (("request", transaction.request),
                                   ("response", transaction.response)):
                if message is None:
                    continue
                for warning in getattr(message, "warnings", []) or []:
                    pairs.append((where, transaction.index, warning))
        return pairs

    def test_each_real_warning_kind_propagates(self):
        for kind, (name, headers, body) in self.CASES.items():
            with self.subTest(kind=kind):
                path = self.write_text(name, raw_document(
                    request_headers=[("Host", "example.com")],
                    response_headers=headers,
                    response_body=body))
                loaded = self.load(path)
                pairs = self._pairs(loaded.exchange)
                self.assertTrue(
                    any(kind in warning for _, _, warning in pairs),
                    f"前置：{kind} 应出现在报文层，实际 {pairs!r}")
                entries = analyze(loaded.exchange, https_hint=True).to_dict()["message_warnings"]
                triples = [(e["where"], e["transaction"], e["warning"]) for e in entries]
                for where, index, warning in pairs:
                    self.assertIn((where, index, warning), triples,
                                  f"J2：{kind} 必须原样传播到报告层，"
                                  f"缺 {where}/{index}/{warning!r}，实际 {triples!r}")

    def test_head_explanation_never_becomes_a_warning_for_any_kind(self):
        """J1 反向：HEAD 的截断解释不得因为"和其他降级同时存在"而混进 message_warnings。"""
        path = self.write_text("j2head.raw", raw_document(
            method="HEAD",
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"), ("Content-Length", "1024")],
            response_body=None))
        loaded = self.load(path)
        entries = analyze(loaded.exchange, https_hint=True).to_dict()["message_warnings"]
        self.assertEqual(entries, [],
                         f"J1：HEAD 没有任何真 warning，报告层必须为空，实际 {entries!r}")
        for entry in entries:
            self.assertNotIn("RFC 9110", entry["warning"],
                             f"J1：解释性 note 不得进 message_warnings，实际 {entry!r}")


class TestRealCurlMetadataGuard(LoaderCase):
    """G1 在真实 curl 样本上的守卫（机制断言，不绑"某文件必须出 N 条"）。

    断言的是**不该出现的内容**：正文里不许有 curl 元信息 token，
    剔除后没有正文时不许有任何降级 warning。
    """

    METADATA_TOKENS = ("bytes data", "Dload", "data not shown", "Connection #0")
    FAKE_WARNINGS = ("body-truncated", "chunked-unparsable", "cl-leftover")

    def test_no_curl_metadata_leaks_into_body(self):
        real_dir = PROJECT_ROOT / "data" / "real"
        if not real_dir.is_dir():
            self.skipTest("没有 data/real/")
        samples = sorted(p for p in real_dir.glob("*.curl")
                         if p.is_file() and not p.name.startswith("."))
        if not samples:
            self.skipTest("data/real/ 里没有 curl 样本")
        for path in samples:
            with self.subTest(sample=path.name):
                loaded = load_exchange(path)
                response = loaded.exchange.response
                if response is None:
                    continue
                body = response.body or ""
                for token in self.METADATA_TOKENS:
                    self.assertNotIn(token, body,
                                     f"G1：{path.name} 的正文混进了 curl 元信息 {token!r}，"
                                     f"body={body!r}")
                self.assertFalse(body.lstrip().startswith("% "),
                                 f"G1：{path.name} 的正文以进度表开头，body={body!r}")

    def test_empty_body_after_stripping_has_no_degradation_warning(self):
        real_dir = PROJECT_ROOT / "data" / "real"
        if not real_dir.is_dir():
            self.skipTest("没有 data/real/")
        samples = sorted(p for p in real_dir.glob("*.curl")
                         if p.is_file() and not p.name.startswith("."))
        if not samples:
            self.skipTest("data/real/ 里没有 curl 样本")
        inspected = 0
        for path in samples:
            loaded = load_exchange(path)
            response = loaded.exchange.response
            if response is None:
                continue
            inspected += 1
            if response.body_kind != body_kind("BODY_NONE"):
                continue
            joined = " ".join(response.warnings or [])
            for kind in self.FAKE_WARNINGS:
                self.assertNotIn(kind, joined,
                                 f"G1 规则 3：{path.name} 剔除后已无正文，"
                                 f"不得再产 {kind}，实际 {response.warnings!r}")
        self.assertGreater(inspected, 0, "至少要检查到一个 curl 样本")

# ===========================================================================
# 2.5.11：curl `-#` 的裸 \r 覆盖（真实样本先给出的形态）
# ===========================================================================
class TestCurlCarriageReturnForms(LoaderCase):
    """2.5.11：`\\r` 覆盖次数 >=2、`* ` 行贴在 `\\r` 之后，剔除后必须无假 warning。"""

    def _doc(self, tail_lines, *, content_length=None):
        head = ["> GET /x HTTP/1.1", "> Host: example.com", ">",
                "< HTTP/1.1 200 OK", "< Content-Type: text/html"]
        if content_length is not None:
            head.append(f"< Content-Length: {content_length}")
        head.append("<")
        return CRLF.join(head) + CRLF + tail_lines

    def test_repeated_cr_overwrite_then_star_line(self):
        """进度条用裸 `\\r` 刷新多次，最后一条日志贴在 `\\r` 之后。"""
        bar = "####  25.0%" + CR + "########  50.0%" + CR + "############ 100.0%"
        tail = bar + "* Connection #0 to host example.com left intact" + CRLF + CRLF
        path = self.write_text("cr_two.curl", self._doc(tail, content_length=4000))
        loaded = self.load(path)
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_NONE"),
                         f"2.5.11：进度条与 `* ` 行都必须剔除，实际 {response.body_kind!r}，"
                         f"body={response.body!r}")
        joined = " ".join(response.warnings or [])
        for kind in ("body-truncated", "chunked-unparsable", "cl-leftover"):
            self.assertNotIn(kind, joined,
                             f"2.5.11：剔除后不得有假 {kind}，实际 {response.warnings!r}")
        self.assertNotIn("* Connection", response.body or "",
                         "2.5.11：`* ` 行不得进正文")

    def test_two_row_progress_table_with_leading_space(self):
        """TTY 两行进度表：首行 `% `，次行以空白开头且含 Dload/Upload。"""
        tail = (CRLF.join(["% Total    % Received % Xferd  Average Speed",
                           "                                 Dload  Upload   Total   Spent",
                           "hello"])
                + CRLF)
        path = self.write_text("cr_table.curl", self._doc(tail, content_length=5))
        loaded = self.load(path)
        response = loaded.exchange.response
        self.assertEqual(response.body, "hello",
                         f"2.5.11：两行进度表都要剔除，实际 body={response.body!r}")
        self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"))
        self.assertNotIn("body-truncated", " ".join(response.warnings or []),
                         f"2.5.11：不得造假降级，实际 {response.warnings!r}")

    def test_indented_body_after_cr_is_not_killed(self):
        """反向：`\\r` 之后以空白开头但不含进度表 token 的行仍是正文。"""
        tail = "line1" + CR + "  indented body line" + CRLF
        expected_len = len("line1" + CR + "  indented body line" + CRLF)
        path = self.write_text("cr_indent.curl",
                               self._doc(tail, content_length=expected_len))
        loaded = self.load(path)
        body = loaded.exchange.response.body
        self.assertIn("indented body line", body or "",
                      f"2.5.11 反向：缩进正文不得被误杀，实际 body={body!r}")


# ===========================================================================
# 2.5.11-L1/L2：\r 行分隔 + 字符进度条 + 反向防误杀
# ===========================================================================
class TestCarriageReturnAndCharBar(LoaderCase):
    """真实 `curl -v -#`（非 TTY）形态：`#` 字符条 + `\r` 原地覆盖。"""

    def _doc(self, tail, *, content_length=None):
        lines = ["> GET /x HTTP/1.1", "> Host: example.com", ">",
                 "< HTTP/1.1 200 OK", "< Content-Type: text/html"]
        if content_length is not None:
            lines.append(f"< Content-Length: {content_length}")
        lines.append("<")
        return CRLF.join(lines) + CRLF + tail

    def _load(self, name, tail, *, content_length=None):
        return self.load(self.write_text(name, self._doc(tail, content_length=content_length)))

    def test_no_metadata_leftovers_never_produce_cl_leftover(self):
        """机制断言（主管口径）：元信息剔除后正文为空时，不得出现 `cl-leftover`。

        不绑具体 CL 数值：逐个形态检查「如果有元信息被剔除且正文为空 → 零降级警报」。
        """
        shapes = {
            "bars_only": "###  49.4%" + CRLF + "##########  100.0%" + CRLF,
            "bars_cr_glued": ("###  49.4%" + CR + "#####  100.0%"
                              + "* Connection #0 to host x left intact" + CRLF + CRLF),
            "bar_then_brace": "#" * 20 + "  12.5%" + CRLF + "}" + CRLF,
        }
        for name, tail in shapes.items():
            with self.subTest(shape=name):
                loaded = self._load(f"cl_{name}.curl", tail, content_length=4096)
                response = loaded.exchange.response
                if response.body_kind != body_kind("BODY_NONE"):
                    self.skipTest(f"{name}：该形态剔除后仍有正文，不适用本条")
                joined = " ".join(response.warnings or [])
                self.assertNotIn("cl-leftover", joined,
                                 f"机制：正文为空时不得有 cl-leftover，实际 {response.warnings!r}")
                self.assertEqual((response.body or ""), "",
                                 f"机制：正文为空时必须真的是空串，实际 {response.body!r}")

    def test_no_metadata_no_rewrite_keeps_raw_cr(self):
        """2.5.12 裁定 (a)：重拼是剔除的后果；无元信息可剔时 `
` 必须原样保留。

        裁决理由：若对未污染的正文做 `
`→`

` 改写，正文就不再是输入子串，
        “证据可复核”会退化成“证据大致像”。
        """
        raw_body = "hello" + CR + "world"
        loaded = self._load("cr_norewrite.curl", raw_body + CRLF,
                            content_length=len(raw_body))
        body = loaded.exchange.response.body or ""
        self.assertIn(CR, body, f"2.5.12：无剔除时 `\r` 必须保留，实际 {body!r}")
        self.assertNotIn(CRLF, body,
                         f"2.5.12：无剔除时不得把 `\r` 改写成 CRLF，实际 {body!r}")
        self.assertIn("hello", body)
        self.assertIn("world", body)

    # ---- L1：`\r` 两态 ----
    def test_single_carriage_return_order_is_preserved(self):
        """L1：`
` 是行终止符，切分后正文顺序不得变。

        歧义说明：L1 原文是「**剔除后**按原顺序用 `\r\n` 重新拼接」。
        本用例没有元信息可剔，两种读法都成立——
          (a) 严格按字面：只有发生剔除时才重拼，否则保留原始 `\r`（当前实现选这个，对证据保真更有利）；
          (b) 一律重拼成 CRLF。
        因此这里只断言两读法共有的事实：两段都在、顺序不变。
        重拼行为本身另有用例 `test_body_text_between_bars_is_preserved_full_span`（有剔除 → 必须重拼）。
        """
        raw_body = "hello" + CR + "world"
        loaded = self._load("cr_single.curl", raw_body + CRLF,
                            content_length=len(raw_body))
        response = loaded.exchange.response
        body = response.body or ""
        self.assertIn("hello", body, f"L1：第一段必须保留，实际 {body!r}")
        self.assertIn("world", body, f"L1：第二段必须保留，实际 {body!r}")
        self.assertLess(body.index("hello"), body.index("world"),
                        f"L1：`\r` 切分后顺序必须保持，实际 {body!r}")
        self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"))
        self.assertEqual(response.body_kind, body_kind("BODY_CONTENT_LENGTH"))

    def test_repeated_carriage_return_with_glued_star_line(self):
        """现实形态：两根 `#` 条用 `\\r` 覆盖，`* Connection #0 …` 贴在条尾。"""
        bar = "#" * 30 + "  49.4%" + CR + "#" * 40 + "  100.0%"
        tail = bar + "* Connection #0 to host curl.se:443 left intact" + CRLF + CRLF
        loaded = self._load("cr_multi.curl", tail, content_length=13864)
        response = loaded.exchange.response
        self.assertEqual(response.body_kind, body_kind("BODY_NONE"),
                         f"L1/L2：字符条与贴行的 `* ` 行都必须剔除，"
                         f"实际 {response.body_kind!r} body={response.body!r}")
        joined = " ".join(response.warnings or [])
        for kind in ("body-truncated", "chunked-unparsable", "cl-leftover"):
            self.assertNotIn(kind, joined,
                             f"L1：剔除后不得有假 {kind}，实际 {response.warnings!r}")

    def test_body_text_between_bars_is_preserved(self):
        expected = "line1" + CRLF + "line2"
        tail = "line1" + CRLF + "#" * 20 + "  42.0%" + CRLF + "line2" + CRLF
        loaded = self._load("cr_between.curl", tail, content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         "L1：剔除字符条后正文顺序与内容不得变")

    # ---- L2：三种字符条都要剔 ----
    def test_hash_bar_is_stripped(self):
        expected = "hello"
        loaded = self._load("bar_hash.curl", "###  49.4%" + CRLF + "hello" + CRLF,
                            content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         f"L2-1：`###  49.4%` 必须剔除，实际 {loaded.exchange.response.body!r}")

    def test_hash_bar_100_percent_is_stripped(self):
        expected = "hello"
        loaded = self._load("bar_hash100.curl",
                            "##########  100.0%" + CRLF + "hello" + CRLF,
                            content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         "L2-1：`##########  100.0%` 必须剔除")

    def test_equals_bar_is_stripped(self):
        expected = "hello"
        loaded = self._load("bar_eq.curl", "====  33%" + CRLF + "hello" + CRLF,
                            content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         "L2（百分比尾随）：`====  33%` 必须剔除")

    # ---- L2 反向：三个限制条件各自防一类误杀 ----
    def test_short_hashtag_word_is_kept(self):
        expected = "#tag"
        loaded = self._load("rev_tag.curl", "#tag" + CRLF, content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         f"L2 反向：`#tag` 长度 <10，不得被误剔，实际 {loaded.exchange.response.body!r}")

    def test_percent_with_colon_is_kept(self):
        expected = "Progress: 80%"
        loaded = self._load("rev_progress.curl", expected + CRLF, content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         "L2 反向：含冒号的 `Progress: 80%` 不得被误剔")

    def test_too_short_hash_word_is_kept(self):
        expected = "a#b"
        loaded = self._load("rev_ab.curl", expected + CRLF, content_length=len(expected))
        self.assertEqual(loaded.exchange.response.body, expected,
                         "L2 反向：`a#b` 长度不足，不得被误剔")

    def test_reverse_cases_together_survive(self):
        lines = ["#tag", "Progress: 80%", "a#b"]
        expected = CRLF.join(lines)
        loaded = self._load("rev_all.curl", expected + CRLF, content_length=len(expected))
        body = loaded.exchange.response.body
        for line in lines:
            self.assertIn(line, body or "",
                          f"L2 反向：{line!r} 必须保留，实际 {body!r}")

    # ---- L1：孤立 `\r` 属异常信号，要记 note ----
    def test_isolated_cr_is_noted(self):
        expected = "hello" + CRLF + "world"
        loaded = self._load("cr_note.curl", "hello" + CR + "world" + CRLF,
                            content_length=len(expected))
        notes = " ".join(loaded.notes)
        self.assertTrue(any(token in notes for token in ("\\r", "回车", "孤立")),
                        f"L1：正文里的孤立 `\\r` 应记 note，实际 {loaded.notes!r}")
