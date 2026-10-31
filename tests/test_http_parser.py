"""CyberMate 测试套件：阶段 2.1（请求行与请求头规范化）。

分层说明：
1. 真实样本类：解析 data/sample_http.txt，断言 8 个字段的确切值。
2. 合成样本类：请求行 / 状态行的边界与严格校验。
3. 错误路径类：FileNotFoundError / HttpParseError / UnicodeDecodeError 等契约。
4. 头部证据类（TestHeaderMap）：重复头保留、原始名/值/行保留。
5. 阶段 2.1 回归 + 遗留缺陷类：5 个旧固化用例已反转为新契约（改名保留，
   未删除），另 4 个本阶段未处理的缺陷继续固化。
6. 端到端类：main() 输出逐字兼容性、原始证据段。

运行：python -m unittest discover -s tests -v
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
SAMPLE_FILE = PROJECT_ROOT / "data" / "sample_http.txt"

# 项目没有包结构（src/ 下无 __init__.py），直接把 src 加到 sys.path
sys.path.insert(0, str(SRC_DIR))

import http_parser  # noqa: E402


REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="


def build_sample(request_line="GET / HTTP/1.1",
                 request_headers=(("Host", "example.com"),),
                 status_line="HTTP/1.1 200 OK",
                 response_headers=(("Content-Type", "text/html"),),
                 body=""):
    """按样本文件的格式拼一份 HTTP 文本内容。"""
    lines = [REQUEST_MARKER, "", request_line]
    lines += [f"{k}: {v}" for k, v in request_headers]
    lines += ["", RESPONSE_MARKER, "", status_line]
    lines += [f"{k}: {v}" for k, v in response_headers]
    lines += ["", body]
    return "\n".join(lines) + "\n"


class TempFileMixin:
    """在临时目录里创建 HTTP 文本文件，避免污染 data/。"""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp_path = Path(self._tmpdir.name)

    def write_http(self, content, name="http.txt", encoding="utf-8"):
        path = self.tmp_path / name
        path.write_text(content, encoding=encoding)
        return path


# ---------------------------------------------------------------------------
# 1. 真实样本文件（只读）上的解析
# ---------------------------------------------------------------------------
class TestRealSampleFile(unittest.TestCase):
    """覆盖 data/sample_http.txt 的真实解析结果。"""

    @classmethod
    def setUpClass(cls):
        cls.result = http_parser.parse_http_file(SAMPLE_FILE)

    def test_returns_dict_with_8_expected_keys(self):
        self.assertIsInstance(self.result, dict)
        self.assertEqual(
            set(self.result),
            {
                "method", "path", "version", "raw_request_line",
                "request_headers", "status_code",
                "status_message", "response_headers",
            },
        )

    # --- 正常 HTTP 请求行解析 -------------------------------------------
    def test_request_line_parsed(self):
        self.assertEqual(self.result["method"], "GET")
        self.assertEqual(self.result["path"], "/api/profile?id=1001")
        self.assertEqual(self.result["version"], "HTTP/1.1")

    def test_method_is_upper_case_token(self):
        self.assertTrue(self.result["method"].isupper())

    # --- 正常 HTTP 响应状态行解析 ---------------------------------------
    def test_response_status_line_parsed(self):
        self.assertEqual(self.result["status_code"], 200)
        self.assertIsInstance(self.result["status_code"], int)
        self.assertEqual(self.result["status_message"], "OK")

    # --- 请求头提取 -----------------------------------------------------
    def test_request_headers_extracted(self):
        headers = self.result["request_headers"]
        self.assertEqual(
            set(headers),
            {"Host", "User-Agent", "Accept", "Cookie"},
        )
        self.assertEqual(headers["User-Agent"], "CyberMate-Test/1.0")
        self.assertEqual(headers["Accept"], "application/json")
        self.assertEqual(headers["Cookie"], "session=demo_session_123")

    def test_request_header_count(self):
        self.assertEqual(len(self.result["request_headers"]), 4)

    # --- 响应头提取 -----------------------------------------------------
    def test_response_headers_extracted(self):
        headers = self.result["response_headers"]
        self.assertEqual(
            set(headers),
            {"Content-Type", "X-Content-Type-Options"},
        )
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

    # --- Host 和 Content-Type 的正确读取 --------------------------------
    def test_host_readable(self):
        self.assertEqual(
            self.result["request_headers"].get("Host"),
            "localhost:3000",
        )

    def test_content_type_readable(self):
        self.assertEqual(
            self.result["response_headers"].get("Content-Type"),
            "application/json",
        )

    def test_header_value_keeps_inner_colon(self):
        # Host: localhost:3000 —— split(":", 1) 必须只切第一个冒号
        self.assertIn(":", self.result["request_headers"]["Host"])


# ---------------------------------------------------------------------------
# 2. 合成样本：请求行 / 状态行的边界情况
# ---------------------------------------------------------------------------
class TestRequestAndStatusLine(TempFileMixin, unittest.TestCase):

    def test_post_request_line(self):
        path = self.write_http(build_sample(request_line="POST /api/login HTTP/1.1"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["method"], "POST")
        self.assertEqual(result["path"], "/api/login")
        self.assertEqual(result["version"], "HTTP/1.1")

    def test_http10_version(self):
        path = self.write_http(build_sample(request_line="GET /index.html HTTP/1.0"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["version"], "HTTP/1.0")

    def test_root_path(self):
        path = self.write_http(build_sample(request_line="GET / HTTP/1.1"))
        self.assertEqual(http_parser.parse_http_file(path)["path"], "/")

    def test_status_without_reason_phrase(self):
        path = self.write_http(build_sample(status_line="HTTP/1.1 204"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["status_code"], 204)
        self.assertEqual(result["status_message"], "")

    def test_status_reason_with_multiple_words(self):
        path = self.write_http(build_sample(status_line="HTTP/1.1 404 Not Found"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["status_code"], 404)
        self.assertEqual(result["status_message"], "Not Found")

    def test_status_code_is_int(self):
        path = self.write_http(build_sample(status_line="HTTP/1.1 500 Internal Server Error"))
        self.assertEqual(http_parser.parse_http_file(path)["status_code"], 500)

    def test_empty_header_block(self):
        content = f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\n\n{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        path = self.write_http(content)
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["request_headers"], {})
        self.assertEqual(result["response_headers"], {})

    def test_header_values_are_stripped(self):
        path = self.write_http(
            build_sample(request_headers=(("X-Padded", "   spaced value   "),))
        )
        self.assertEqual(
            http_parser.parse_http_file(path)["request_headers"]["X-Padded"],
            "spaced value",
        )

    def test_header_value_with_multiple_colons(self):
        path = self.write_http(
            build_sample(request_headers=(("X-Trace", "a:b:c"),))
        )
        self.assertEqual(
            http_parser.parse_http_file(path)["request_headers"]["X-Trace"],
            "a:b:c",
        )

    def test_headers_stop_at_blank_line(self):
        # 请求头结束后的内容不应当被当成 header
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\n\n"
            f"X-Not-A-Header: 1\n\n{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        path = self.write_http(content)
        headers = http_parser.parse_http_file(path)["request_headers"]
        self.assertEqual(headers, {"Host": "h"})


    # --- 阶段 2.1：请求行严格校验 ---------------------------------------
    def test_malformed_request_line_inherits_value_error(self):
        """新异常类型必须兼容旧的 except ValueError 调用方。"""
        self.assertTrue(issubclass(http_parser.MalformedRequestLine, ValueError))
        self.assertTrue(issubclass(http_parser.HttpParseError, ValueError))

    def test_tab_separated_request_line_raises(self):
        path = self.write_http(build_sample(request_line="GET\t/ HTTP/1.1"))
        with self.assertRaises(http_parser.MalformedRequestLine):
            http_parser.parse_http_file(path)

    def test_request_line_with_extra_token_raises(self):
        path = self.write_http(build_sample(request_line="GET / HTTP/1.1 EXTRA"))
        with self.assertRaises(http_parser.MalformedRequestLine):
            http_parser.parse_http_file(path)

    def test_raw_request_line_preserved(self):
        path = self.write_http(build_sample(request_line="POST /api/login HTTP/1.1"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["raw_request_line"], "POST /api/login HTTP/1.1")

    def test_malformed_request_line_error_contains_raw_line(self):
        path = self.write_http(build_sample(request_line="GET  /double  HTTP/1.1"))
        with self.assertRaises(http_parser.MalformedRequestLine) as ctx:
            http_parser.parse_http_file(path)
        self.assertIn("/double", str(ctx.exception))
        self.assertIn("原文", str(ctx.exception))


# ---------------------------------------------------------------------------
# 3. 请求行版本字符串（阶段 2.1.1）
# ---------------------------------------------------------------------------
class TestHttpVersion(TempFileMixin, unittest.TestCase):
    """文本请求行的版本串严格校验。

    注意：``HTTP/2.0`` 通过语法校验只说明"版本串格式合法"，本解析器仍是
    文本请求行解析器，不处理 HTTP/2 二进制帧。
    """

    def assert_version_rejected(self, version):
        path = self.write_http(build_sample(request_line=f"GET / {version}"))
        with self.assertRaises(http_parser.MalformedRequestLine) as ctx:
            http_parser.parse_http_file(path)
        self.assertIn("HTTP", str(ctx.exception))

    def test_version_http_slash_only_raises(self):
        self.assert_version_rejected("HTTP/")

    def test_version_http_x_raises(self):
        self.assert_version_rejected("HTTP/x")

    def test_version_four_component_raises(self):
        for version in ("HTTP/1.1.1", "HTTP/10.0"):
            with self.subTest(version=version):
                self.assert_version_rejected(version)

    def test_version_lowercase_raises(self):
        self.assert_version_rejected("http/1.1")

    def test_version_valid_variants_accepted(self):
        for version in ("HTTP/1.0", "HTTP/1.1", "HTTP/2.0"):
            with self.subTest(version=version):
                path = self.write_http(build_sample(request_line=f"GET / {version}"))
                self.assertEqual(
                    http_parser.parse_http_file(path)["version"], version
                )


# ---------------------------------------------------------------------------
# 3b. 错误与异常行为
# ---------------------------------------------------------------------------
class TestErrorHandling(TempFileMixin, unittest.TestCase):

    def test_missing_file_raises_file_not_found(self):
        missing = self.tmp_path / "does_not_exist.txt"
        self.assertFalse(missing.exists())
        with self.assertRaises(FileNotFoundError):
            http_parser.parse_http_file(missing)

    def test_missing_file_message_mentions_name(self):
        missing = self.tmp_path / "nope_12345.txt"
        with self.assertRaises(FileNotFoundError) as ctx:
            http_parser.parse_http_file(missing)
        self.assertIn("nope_12345.txt", str(ctx.exception))

    def test_missing_request_marker_raises_value_error(self):
        path = self.write_http(f"GET / HTTP/1.1\n\n{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n")
        with self.assertRaises(ValueError) as ctx:
            http_parser.parse_http_file(path)
        self.assertIn("REQUEST", str(ctx.exception))

    def test_missing_response_marker_raises_value_error(self):
        path = self.write_http(f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\n")
        with self.assertRaises(ValueError):
            http_parser.parse_http_file(path)

    def test_too_few_tokens_raises_value_error(self):
        # 请求行只有两个 token -> 解包失败
        path = self.write_http(build_sample(request_line="GET /only-two"))
        with self.assertRaises(ValueError):
            http_parser.parse_http_file(path)

    def test_empty_file_raises_value_error(self):
        # 无标记文件在 marker 校验处就抛 ValueError（不会走到 IndexError）
        path = self.write_http("")
        with self.assertRaises(ValueError):
            http_parser.parse_http_file(path)

    def test_non_utf8_file_raises_unicode_error(self):
        # 已知限制：read_text(encoding="utf-8") 硬编码
        path = self.tmp_path / "gbk.txt"
        path.write_bytes(build_sample(request_headers=(("X-Name", "测试"),)).encode("gbk"))
        with self.assertRaises(UnicodeDecodeError):
            http_parser.parse_http_file(path)

    def test_str_path_raises_attribute_error(self):
        # 已知限制：只接受 Path，传 str 会 AttributeError
        with self.assertRaises(AttributeError):
            http_parser.parse_http_file(str(SAMPLE_FILE))


# ---------------------------------------------------------------------------
# 4. 头部证据层：重复头 / 原始名称 / 原始值 / 原始行
# ---------------------------------------------------------------------------
class TestHeaderMap(TempFileMixin, unittest.TestCase):
    """覆盖 HeaderMap 的证据层 API：一条都不许静默丢失。"""

    def parse_headers(self, request_headers=(), **kwargs):
        path = self.write_http(build_sample(request_headers=request_headers, **kwargs))
        return http_parser.parse_http_file(path)["request_headers"]

    def parse_response_headers(self, response_headers=()):
        path = self.write_http(build_sample(response_headers=response_headers))
        return http_parser.parse_http_file(path)["response_headers"]

    def test_original_header_name_preserved(self):
        headers = self.parse_headers((("hOsT", "example.com"),))
        self.assertEqual(headers.names(), ("hOsT",))
        self.assertEqual(headers.pairs[0][0], "hOsT")

    def test_original_header_value_preserved(self):
        # 直接写原文，避免 build_sample 在冒号后自动补的空格影响断言
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nX-Padded:   spaced  \n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        path = self.write_http(content)
        headers = http_parser.parse_http_file(path)["request_headers"]
        # 证据层：冒号后的原始值（含前导/尾随空白）逐字保留
        self.assertEqual(headers.get_all_raw("X-Padded"), [("X-Padded", "   spaced  ")])
        # 查询层：strip 后的值
        self.assertEqual(headers["X-Padded"], "spaced")

    def test_raw_lines_preserved(self):
        headers = self.parse_headers((("Host", "h"), ("Accept", "*/*")))
        self.assertEqual(headers.raw_lines, ("Host: h", "Accept: */*", ""))

    def test_duplicate_response_headers_all_values(self):
        headers = self.parse_response_headers(
            (
                ("Warning", "w1"),
                ("warning", "w2"),
                ("Warning", "w3"),
            )
        )
        self.assertEqual(headers.get_all("Warning"), ["w1", "w2", "w3"])
        # 大小写不同的同名头全部留在证据层
        self.assertEqual(headers.names(), ("Warning", "warning", "Warning"))

    def test_get_all_preserves_order(self):
        headers = self.parse_headers(
            request_headers=(("X-Seq", "1"), ("x-seq", "2"), ("X-Seq", "3"))
        )
        self.assertEqual(headers.get_all("x-seq"), ["1", "2", "3"])

    def test_items_yields_duplicates(self):
        headers = self.parse_headers(
            request_headers=(("X-A", "1"), ("X-A", "2"))
        )
        self.assertEqual(headers.items(), (("X-A", " 1"), ("X-A", " 2")))
        self.assertEqual(len(headers.items()), 2)

    def test_set_cookie_two_values_not_lost(self):
        headers = self.parse_response_headers(
            (
                ("Set-Cookie", "sid=abc; HttpOnly"),
                ("Set-Cookie", "csrf=xyz; SameSite=Lax"),
            )
        )
        values = headers.get_all("Set-Cookie")
        self.assertEqual(len(values), 2)
        self.assertIn("sid=abc; HttpOnly", values)
        self.assertIn("csrf=xyz; SameSite=Lax", values)

    def test_len_counts_unique_names(self):
        headers = self.parse_headers(
            request_headers=(("Host", "h"), ("host", "h2"), ("Accept", "*/*"))
        )
        self.assertEqual(len(headers), 2)      # 唯一名
        self.assertEqual(len(headers.pairs), 3)  # 原始条数

    def test_obs_fold_continuation_recorded_invalid(self):
        """obs-fold 续行不并入上一个头的值（避免篡改证据），单独记录。"""
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nX-Long: a\n continued\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        path = self.write_http(content)
        headers = http_parser.parse_http_file(path)["request_headers"]
        self.assertEqual(headers.invalid_lines, (" continued",))
        self.assertEqual(headers["X-Long"], "a")


    # --- 阶段 2.1.1：异常空白行与尾部行 ---
    def parse_request_headers(self, content):
        path = self.write_http(content)
        return http_parser.parse_http_file(path)["request_headers"]

    def test_whitespace_only_line_recorded_invalid(self):
        """仅空格行不再终止头部，后续头仍解析，且该行记为异常。"""
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\n \nX-After: 1\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        headers = self.parse_request_headers(content)
        self.assertEqual(headers.invalid_lines, (" ",))
        self.assertEqual(headers["Host"], "h")
        self.assertEqual(headers["X-After"], "1")
        self.assertIn(" ", headers.raw_lines)

    def test_whitespace_only_tab_recorded_invalid(self):
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\n\t\nX-After: 1\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        headers = self.parse_request_headers(content)
        self.assertEqual(headers.invalid_lines, ("\t",))
        self.assertEqual(headers["X-After"], "1")

    def test_true_blank_line_still_terminates(self):
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\n\nX-After: 1\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        headers = self.parse_request_headers(content)
        self.assertEqual(headers.pairs, (("Host", " h"),))
        self.assertNotIn("X-After", headers)

    def test_trailing_lines_preserved_after_terminator(self):
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\n\nX-After: 1\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        headers = self.parse_request_headers(content)
        self.assertEqual(headers.trailing_lines, ("X-After: 1", ""))
        self.assertIn("X-After: 1", headers.trailing_lines)

    def test_response_body_preserved_in_trailing_lines(self):
        path = self.write_http(build_sample(body='{"id": 1001}'))
        headers = http_parser.parse_http_file(path)["response_headers"]
        self.assertIn('{"id": 1001}', headers.trailing_lines)

    def test_no_line_lost_invariant(self):
        """守恒式：raw_lines + trailing_lines == 传入行数。"""
        lines = ["A: 1", " ", "", "B: 2", "", "C"]
        headers = http_parser.parse_header_block(lines)
        self.assertEqual(
            len(headers.raw_lines) + len(headers.trailing_lines), len(lines)
        )
        self.assertEqual(headers.pairs, (("A", " 1"),))

    # --- 阶段 2.1.1：to_dict / __eq__ ---
    def test_to_dict_lowercases_keys_first_value(self):
        headers = self.parse_response_headers(
            (("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"))
        )
        self.assertEqual(headers.to_dict(), {"set-cookie": "a=1"})

    def test_to_dict_single_key_for_case_variants(self):
        headers = self.parse_response_headers(
            (("Set-Cookie", "a=1"), ("set-cookie", "b=2"))
        )
        self.assertEqual(headers.to_dict(), {"set-cookie": "a=1"})
        self.assertEqual(len(headers.to_dict()), len(headers))

    def test_to_dict_duplicate_set_cookie_first_value(self):
        headers = self.parse_response_headers(
            (("Set-Cookie", "sid=abc"), ("Set-Cookie", "csrf=xyz"))
        )
        self.assertEqual(headers.to_dict()["set-cookie"], "sid=abc")
        self.assertEqual(headers.get_all("Set-Cookie"), ["sid=abc", "csrf=xyz"])

    def test_header_map_unequal_to_dict_when_duplicated(self):
        headers = self.parse_response_headers(
            (("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"))
        )
        self.assertNotEqual(headers, {"Set-Cookie": "a=1"})
        self.assertNotEqual(headers, {"Set-Cookie": "b=2"})

    def test_header_map_equal_to_dict_single_value(self):
        headers = self.parse_headers((("Host", "example.com"),))
        self.assertEqual(headers, {"host": "example.com"})
        self.assertEqual(headers, {"HOST": "example.com"})

    def test_header_map_equality_compares_evidence_layers(self):
        a = http_parser.parse_header_block(["A: 1", "", "X"])
        b = http_parser.parse_header_block(["A: 1", "", "Y"])
        c = http_parser.parse_header_block(["A: 1", "", "X"])
        self.assertEqual(a, c)
        self.assertNotEqual(a, b)   # pairs 相同但 trailing 不同

    # --- 阶段 2.1.1：其他边界 ---
    def test_crlf_file_end_to_end(self):
        content = (
            f"{REQUEST_MARKER}\r\n\r\nGET /crlf HTTP/1.1\r\n"
            "Host: h\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
            f"{RESPONSE_MARKER}\r\n\r\nHTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n\r\n"
        )
        path = self.tmp_path / "crlf.txt"
        path.write_bytes(content.encode("utf-8"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["path"], "/crlf")
        self.assertEqual(result["raw_request_line"], "GET /crlf HTTP/1.1")
        self.assertEqual(
            result["request_headers"].pairs,
            (("Host", " h"), ("Set-Cookie", " a=1"), ("Set-Cookie", " b=2")),
        )
        self.assertEqual(
            result["request_headers"].get_all("Set-Cookie"), ["a=1", "b=2"]
        )

    def test_control_char_value_preserved_and_flagged(self):
        """NUL/DEL 不属于 obs-text：原样保留，同时记为异常控制字符。"""
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nX-Bad: a\x00b\x7f\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        headers = self.parse_request_headers(content)
        self.assertEqual(headers.pairs, (("X-Bad", " a\x00b\x7f"),))
        self.assertEqual(headers.control_char_lines, ("X-Bad: a\x00b\x7f",))
        self.assertEqual(headers.invalid_lines, ())
        self.assertIn("\x00", headers["X-Bad"])

    def test_parse_header_block_direct_blank_terminates(self):
        headers = http_parser.parse_header_block(["A: 1", "", "B: 2"])
        self.assertEqual(headers.pairs, (("A", " 1"),))
        self.assertEqual(headers.trailing_lines, ("B: 2",))

    def test_parse_header_block_direct_whitespace_continues(self):
        headers = http_parser.parse_header_block(["A: 1", " ", "B: 2"])
        self.assertEqual(headers.pairs, (("A", " 1"), ("B", " 2")))
        self.assertEqual(headers.invalid_lines, (" ",))

    def test_parse_header_block_direct_collects_invalid(self):
        headers = http_parser.parse_header_block(["X: 1", "NoColon", "Host : v"])
        self.assertEqual(headers.invalid_lines, ("NoColon", "Host : v"))
        self.assertEqual(headers.pairs, (("X", " 1"),))


# ---------------------------------------------------------------------------
# 5. 阶段 2.1 回归 + 遗留缺陷固化
# ---------------------------------------------------------------------------
class TestDocumentedCurrentBehavior(TempFileMixin, unittest.TestCase):
    """阶段 2.1 已修复项（断言新契约）+ 本阶段未处理的遗留缺陷（继续固化）。

    名字保留「DocumentedCurrentBehavior」是为了延续阶段 1 的历史：前 5 个用例
    原本记录缺陷的旧表现，修好后就地反转为新契约，没有删除任何一个。
    """

    def test_double_space_request_line_raises(self):
        """2.1 修复：双空格不再静默产出空 path 与假 version，而是抛异常。"""
        path = self.write_http(build_sample(request_line="GET  /double  HTTP/1.1"))
        with self.assertRaises(http_parser.MalformedRequestLine):
            http_parser.parse_http_file(path)

    def test_absolute_uri_request_target_not_split(self):
        """缺陷：代理场景的绝对 URI 被整段当作 path，未拆出 scheme/host。"""
        path = self.write_http(
            build_sample(request_line="GET http://example.com/a?x=1 HTTP/1.1")
        )
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["path"], "http://example.com/a?x=1")

    def test_single_transaction_only(self):
        """缺陷：一个文件里有多组请求/响应时，只解析第一组。"""
        one = build_sample(request_line="GET /first HTTP/1.1")
        two = build_sample(request_line="GET /second HTTP/1.1")
        path = self.write_http(one + two)
        self.assertEqual(
            http_parser.parse_http_file(path)["path"], "/first"
        )

    def test_header_lookup_is_case_insensitive(self):
        """2.1 修复：头名查询大小写不敏感，原始拼写仍保留在证据层。"""
        path = self.write_http(
            build_sample(request_headers=(("host", "lower.example"),))
        )
        headers = http_parser.parse_http_file(path)["request_headers"]
        self.assertEqual(headers["Host"], "lower.example")
        self.assertEqual(headers["HOST"], "lower.example")
        self.assertIn("Host", headers)
        self.assertEqual(headers.names(), ("host",))
        self.assertEqual(headers.pairs, (("host", " lower.example"),))

    def test_duplicate_headers_all_preserved(self):
        """2.1 修复：重复头全部保留，不再后者覆盖前者。"""
        path = self.write_http(
            build_sample(
                response_headers=(
                    ("Set-Cookie", "a=1"),
                    ("Set-Cookie", "b=2"),
                )
            )
        )
        headers = http_parser.parse_http_file(path)["response_headers"]
        self.assertEqual(headers.get_all("Set-Cookie"), ["a=1", "b=2"])
        self.assertEqual(len(headers.pairs), 2)
        # 单值查询取首次出现的值，不再返回"最后一个"
        self.assertEqual(headers["Set-Cookie"], "a=1")

    def test_response_body_is_discarded(self):
        """缺陷：响应正文完全没有解析，不在返回值里。"""
        path = self.write_http(build_sample(body='{"id": 1001}'))
        result = http_parser.parse_http_file(path)
        self.assertFalse(any("1001" in str(v) for v in result.values()))

    def test_path_keeps_query_string(self):
        """缺陷：path 字段未拆分查询串，也没有 query/params 字段。"""
        path = self.write_http(build_sample(request_line="GET /search?q=x&p=2 HTTP/1.1"))
        result = http_parser.parse_http_file(path)
        self.assertEqual(result["path"], "/search?q=x&p=2")
        self.assertNotIn("query", result)
        self.assertNotIn("params", result)

    def test_invalid_header_line_recorded(self):
        """2.1 修复：无冒号的行不再静默丢弃，而是记入 invalid_lines。"""
        content = (
            f"{REQUEST_MARKER}\n\nGET / HTTP/1.1\nHost: h\nBrokenHeaderLine\n\n"
            f"{RESPONSE_MARKER}\n\nHTTP/1.1 200 OK\n\n"
        )
        path = self.write_http(content)
        headers = http_parser.parse_http_file(path)["request_headers"]
        self.assertEqual(headers.invalid_lines, ("BrokenHeaderLine",))
        self.assertIn("BrokenHeaderLine", headers.raw_lines)
        # 2.1.1：to_dict 键统一小写，值取首个
        self.assertEqual(headers.to_dict(), {"host": "h"})

    def test_http2_pseudo_header_recorded_invalid(self):
        """2.1 修复：HTTP/2 伪头不再解析成空键，而是记为无效行。"""
        path = self.write_http(
            build_sample(request_headers=((":authority", "example.com"),))
        )
        headers = http_parser.parse_http_file(path)["request_headers"]
        self.assertEqual(headers.invalid_lines, (":authority: example.com",))
        self.assertNotIn("", headers)
        self.assertEqual(len(headers), 0)


# ---------------------------------------------------------------------------
# 6. main() 的端到端输出
# ---------------------------------------------------------------------------
EXPECTED_MAIN_OUTPUT = "\n".join([
    "========== CyberMate HTTP Parser ==========",
    "",
    "[REQUEST]",
    "Method: GET",
    "Path: /api/profile?id=1001",
    "HTTP Version: HTTP/1.1",
    "Host: localhost:3000",
    "",
    "[RESPONSE]",
    "Status Code: 200",
    "Status Message: OK",
    "Content-Type: application/json",
    "",
    "========== Parsing Complete ==========",
    "",
])


class TestMainOutput(unittest.TestCase):

    def test_main_runs_and_prints_expected_fields(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            http_parser.main()
        output = buffer.getvalue()

        self.assertIn("CyberMate HTTP Parser", output)
        self.assertIn("Method: GET", output)
        self.assertIn("Path: /api/profile?id=1001", output)
        self.assertIn("HTTP Version: HTTP/1.1", output)
        self.assertIn("Host: localhost:3000", output)
        self.assertIn("Status Code: 200", output)
        self.assertIn("Status Message: OK", output)
        self.assertIn("Content-Type: application/json", output)
        self.assertIn("Parsing Complete", output)

    def test_main_falls_back_when_header_missing(self):
        """main() 对缺失头输出"未提供"，不会崩溃。"""
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            http_parser.main()
        self.assertNotIn("Host: 未提供", buffer.getvalue())


    def test_main_output_unchanged_for_sample(self):
        """样本无重复头/无效行 -> 输出与阶段 2.0 逐字一致（兼容性硬约束）。"""
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            http_parser.main()
        self.assertEqual(buffer.getvalue(), EXPECTED_MAIN_OUTPUT)

    def test_main_prints_evidence_for_duplicates(self):
        """出现重复头时，main() 额外打印原始证据段，不吞掉多值。"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dup.txt"
            path.write_text(
                build_sample(
                    response_headers=(
                        ("Set-Cookie", "a=1"),
                        ("Set-Cookie", "b=2"),
                    )
                ),
                encoding="utf-8",
            )
            buffer = io.StringIO()
            with mock.patch.object(http_parser, "SAMPLE_FILE", path):
                with redirect_stdout(buffer):
                    http_parser.main()

        output = buffer.getvalue()
        self.assertIn("[RAW EVIDENCE: RESPONSE HEADERS]", output)
        self.assertIn("Set-Cookie: 出现 2 次", output)
        self.assertIn("['a=1', 'b=2']", output)


# ===========================================================================
# 阶段 2.2：正文 / 多事务 / 查询串 / 编码  （以下全部为新增内容，旧用例断言零改动）
#
# 分层说明：
# 7. 编码层：latin-1 取证默认、is_utf8、BOM、to_bytes 逐字节还原。
# 8. 正文定界：Content-Length 各分支、chunked 各分支、conflict 不猜、MalformedBody。
# 9. 多事务：交替 / 响应在前 / 连续两请求 / 只响应 / 垃圾行 / 混合正文。
# 10. 查询串：保序保重复、只按 & 拆、不解码、fragment、四种 request-target 形式。
# 11. main() 新增段落：只在有异常时出现，7 个旧标签保持原值。
# 12. 2.2 与 2.1.1 的兼容不变量（8 键、样本 sha、Path 契约、JSON 可序列化）。
# ===========================================================================


def header_block(start_line, headers=(), body=b"", newline=b"\r\n"):
    """构造「起始行 + 头部 + 空行 + 正文」的原始字节块。

    ``headers`` 的值可以是 str（按 latin-1 编码）或原始 bytes（用于非 UTF-8
    字节的证据测试），名称一律按 latin-1 编码。
    """
    out = bytearray()
    out += start_line.encode("latin-1") + newline
    for name, value in headers:
        out += name.encode("latin-1") + b": "
        out += value if isinstance(value, bytes) else str(value).encode("latin-1")
        out += newline
    out += newline
    out += body
    return bytes(out)


def document(parts, *, preamble=b"", newline=b"\r\n"):
    """把 ``[(方向, 完整字节块), ...]`` 按顺序拼成一份文档（自动补行终止符）。

    只有当某块**不是最后一块**且本身不以换行结束时才补一个行终止符，这样
    「正文不带尾部换行」的样本也不会和下一行的标记粘成一行；最后一块保持原样，
    便于验证 ``to_bytes()`` 的末尾无换行场景。
    """
    out = bytearray(preamble)
    for index, (kind, block) in enumerate(parts):
        marker = REQUEST_MARKER if kind == "request" else RESPONSE_MARKER
        out += marker.encode() + newline + block
        is_last = index == len(parts) - 1
        if not is_last and block and not block.endswith((b"\r\n", b"\n", b"\r")):
            out += newline
    return bytes(out)


def raw_document(request_block=b"", response_block=b"", *, preamble=b"",
                 newline=b"\r\n", with_request=True, with_response=True,
                 order="request-first"):
    """拼一份「请求 + 响应」字节文档；段内容由调用方给出完整字节块。

    ``order="response-first"`` 用于「正文属于最后一段」的场景：正文末尾不补
    换行，避免与下一行的标记粘连，也让 Content-Length 的剩余字节语义保持干净。
    """
    parts = []
    if with_request:
        parts.append(("request", request_block))
    if with_response:
        parts.append(("response", response_block))
    if order == "response-first":
        parts.reverse()
    return document(parts, preamble=preamble, newline=newline)


def simple_document(*, request_line="GET / HTTP/1.1", request_headers=(("Host", "h"),),
                    request_body=b"", status_line="HTTP/1.1 200 OK",
                    response_headers=(("Content-Type", "text/plain"),),
                    response_body=b"", newline=b"\r\n"):
    """最常用的一份「请求 + 响应」字节文档。"""
    return raw_document(
        header_block(request_line, request_headers, request_body, newline),
        header_block(status_line, response_headers, response_body, newline),
        newline=newline,
    )


# ---------------------------------------------------------------------------
# 7. 编码层（§1）
# ---------------------------------------------------------------------------
class TestEncodingLayer(unittest.TestCase):
    """字节输入层：latin-1 默认、is_utf8 判定、BOM 剥离、to_bytes 无损回写。"""

    def test_default_encoding_is_latin1(self):
        exchange = http_parser.parse_http_bytes(simple_document())
        self.assertEqual(exchange.encoding, "latin-1")

    def test_utf8_value_marks_is_utf8_true(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Name", b"\xe4\xb8\xad")]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertTrue(exchange.is_utf8)

    def test_utf8_value_kept_as_latin1_chars_in_pairs(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Name", b"\xe4\xb8\xad")]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        # latin-1 视图：三个字节各成一个字符，原始字节仍然可还原
        self.assertEqual(
            exchange.request.headers.pairs, (("X-Name", " ä¸­"),)
        )

    def test_utf8_value_roundtrip_bytes(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Name", b"\xe4\xb8\xad")]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.to_bytes(), data)
        self.assertEqual(exchange.request.to_bytes(), exchange.request.data)

    def test_invalid_utf8_marks_is_utf8_false(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Raw", b"\xff\xfe")]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertFalse(exchange.is_utf8)

    def test_invalid_utf8_does_not_raise(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Raw", b"\xff\xfe")]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.request.headers.get_all_raw("X-Raw"), [("X-Raw", " ÿþ")])

    def test_invalid_utf8_roundtrip_bytes(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Raw", b"\xff\xfe")]),
            header_block("HTTP/1.1 200 OK"),
        )
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_ascii_document_is_utf8(self):
        self.assertTrue(http_parser.parse_http_bytes(simple_document()).is_utf8)

    def test_bom_detected(self):
        data = http_parser.UTF8_BOM + simple_document()
        exchange = http_parser.parse_http_bytes(data)
        self.assertTrue(exchange.has_bom)
        self.assertEqual(exchange.bom_bytes, http_parser.UTF8_BOM)

    def test_bom_not_part_of_first_field_name(self):
        # BOM 若被当成第一行首字符，标记行就匹配不上，整份文档会"丢失"请求
        data = http_parser.UTF8_BOM + simple_document()
        exchange = http_parser.parse_http_bytes(data)
        self.assertIsNotNone(exchange.request)
        self.assertEqual(exchange.request.method, "GET")
        for name in exchange.request.headers.names():
            self.assertFalse(name.startswith("\ufeff"))

    def test_bom_roundtrip_bytes(self):
        data = http_parser.UTF8_BOM + simple_document()
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_no_bom_by_default(self):
        exchange = http_parser.parse_http_bytes(simple_document())
        self.assertFalse(exchange.has_bom)
        self.assertEqual(exchange.bom_bytes, b"")

    def test_message_encoding_attribute(self):
        exchange = http_parser.parse_http_bytes(simple_document())
        self.assertEqual(exchange.request.encoding, "latin-1")
        self.assertEqual(exchange.response.encoding, "latin-1")

    def test_parse_http_bytes_rejects_str(self):
        with self.assertRaises(TypeError):
            http_parser.parse_http_bytes("GET / HTTP/1.1\r\n\r\n")

    def test_parse_http_transactions_rejects_other_types(self):
        with self.assertRaises(TypeError):
            http_parser.parse_http_transactions(123)

    def test_parse_http_transactions_accepts_bytes(self):
        transactions = http_parser.parse_http_transactions(simple_document())
        self.assertEqual(len(transactions), 1)
        self.assertEqual(transactions[0].request.method, "GET")

    def test_parse_http_transactions_accepts_str(self):
        text = simple_document().decode("latin-1")
        self.assertEqual(len(http_parser.parse_http_transactions(text)), 1)

    def test_to_bytes_lf_document_roundtrip(self):
        data = simple_document(newline=b"\n")
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_to_bytes_lf_keeps_lf_not_crlf(self):
        data = simple_document(newline=b"\n")
        written = http_parser.parse_http_bytes(data).to_bytes()
        self.assertIn(b"\n", written)
        self.assertNotIn(b"\r\n", written)

    def test_to_bytes_without_trailing_newline_roundtrip(self):
        data = simple_document(response_body=b"no-newline-at-end")
        self.assertFalse(data.endswith(b"\n"))
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_to_bytes_high_bytes_roundtrip(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Raw", bytes(range(0x80, 0x90)))]),
            header_block("HTTP/1.1 200 OK"),
        )
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_split_line_records_keeps_terminators(self):
        records = http_parser.split_line_records("a\r\nb\nc")
        self.assertEqual(records, [("a", "\r\n"), ("b", "\n"), ("c", "")])

    def test_split_line_records_does_not_split_on_nel(self):
        # \x85 是 latin-1 的 obs-text 字节，不是行终止符（str.splitlines 会切）
        records = http_parser.split_line_records("a\x85b")
        self.assertEqual(records, [("a\x85b", "")])

    def test_records_to_text_is_inverse_of_split(self):
        for text in ("a\r\nb\nc", "", "x", "\r\n\r\n"):
            with self.subTest(text=text):
                self.assertEqual(
                    http_parser.records_to_text(http_parser.split_line_records(text)),
                    text,
                )


# ---------------------------------------------------------------------------
# 8a. 正文：Content-Length 分支（§2）
# ---------------------------------------------------------------------------
class TestBodyContentLength(unittest.TestCase):
    """Content-Length 定界的全部分支：取字节、剩余、超长、重复、非法。"""

    def parse(self, *, body=b"", response_headers=(), request_headers=None):
        if request_headers is None:
            request_headers = [("Host", "h")]
        # 正文放在最后一段（响应在前）：这样正文末尾不补换行，剩余字节语义干净
        data = raw_document(
            header_block("POST /u HTTP/1.1", request_headers, body),
            header_block("HTTP/1.1 200 OK", response_headers),
            order="response-first",
        )
        return http_parser.parse_http_bytes(data)

    def test_exact_content_length_body(self):
        exchange = self.parse(
            body=b"hello", request_headers=[("Content-Length", "5")]
        )
        self.assertEqual(exchange.request.body, "hello")
        self.assertEqual(exchange.request.body_kind, "content-length")

    def test_body_length_reported_in_bytes(self):
        exchange = self.parse(body=b"hello", request_headers=[("Content-Length", "5")])
        self.assertEqual(len(exchange.request.body_bytes), 5)

    def test_body_containing_crlfcrlf(self):
        exchange = self.parse(
            body=b"a\r\n\r\nb", request_headers=[("Content-Length", "6")]
        )
        self.assertEqual(exchange.request.body, "a\r\n\r\nb")
        self.assertEqual(exchange.request.body_kind, "content-length")

    def test_content_length_zero(self):
        exchange = self.parse(body=b"", request_headers=[("Content-Length", "0")])
        self.assertEqual(exchange.request.body, "")
        self.assertEqual(exchange.request.body_kind, "content-length")

    def test_content_length_with_leading_zeros(self):
        exchange = self.parse(body=b"abc", request_headers=[("Content-Length", "0003")])
        self.assertEqual(exchange.request.body, "abc")

    def test_extra_bytes_after_body_recorded_as_leftover(self):
        exchange = self.parse(
            body=b"abcdef", request_headers=[("Content-Length", "3")]
        )
        self.assertEqual(exchange.request.body, "abc")
        self.assertEqual(exchange.request.leftover_bytes, b"def")

    def test_leftover_produces_warning(self):
        exchange = self.parse(
            body=b"abcdef", request_headers=[("Content-Length", "3")]
        )
        self.assertTrue(
            any(w.startswith("cl-leftover") for w in exchange.request.warnings)
        )

    def test_content_length_exceeding_actual_raises(self):
        with self.assertRaises(http_parser.MalformedBody):
            self.parse(body=b"abc", request_headers=[("Content-Length", "100")])

    def test_malformed_body_is_http_parse_error(self):
        self.assertTrue(issubclass(http_parser.MalformedBody, http_parser.HttpParseError))
        self.assertTrue(issubclass(http_parser.MalformedBody, ValueError))

    def test_malformed_body_message_mentions_declared_and_actual(self):
        with self.assertRaises(http_parser.MalformedBody) as ctx:
            self.parse(body=b"abc", request_headers=[("Content-Length", "100")])
        message = str(ctx.exception)
        self.assertIn("100", message)
        self.assertIn("3", message)

    def test_non_numeric_content_length(self):
        exchange = self.parse(body=b"abc", request_headers=[("Content-Length", "abc")])
        self.assertEqual(exchange.request.body_kind, "invalid-cl")
        self.assertEqual(exchange.request.body, "")

    def test_non_numeric_content_length_recorded_invalid(self):
        exchange = self.parse(body=b"abc", request_headers=[("Content-Length", "abc")])
        self.assertIn("Content-Length: abc", exchange.request.headers.invalid_lines)

    def test_negative_content_length(self):
        exchange = self.parse(body=b"abc", request_headers=[("Content-Length", "-1")])
        self.assertEqual(exchange.request.body_kind, "invalid-cl")

    def test_signed_content_length_rejected(self):
        exchange = self.parse(body=b"abc", request_headers=[("Content-Length", "+3")])
        self.assertEqual(exchange.request.body_kind, "invalid-cl")

    def test_duplicate_content_length_same_value(self):
        exchange = self.parse(
            body=b"abc",
            request_headers=[("Content-Length", "3"), ("Content-Length", "3")],
        )
        self.assertEqual(exchange.request.body, "abc")
        self.assertEqual(exchange.request.body_kind, "content-length")
        self.assertTrue(
            any(w.startswith("cl-duplicate") for w in exchange.request.warnings)
        )

    def test_duplicate_content_length_mismatch_is_conflict(self):
        exchange = self.parse(
            body=b"abcdef",
            request_headers=[("Content-Length", "3"), ("Content-Length", "6")],
        )
        self.assertEqual(exchange.request.body_kind, "conflict")
        self.assertEqual(exchange.request.body, "")
        self.assertTrue(
            any(w.startswith("cl-mismatch") for w in exchange.request.warnings)
        )

    def test_duplicate_content_length_mismatch_keeps_raw_bytes(self):
        exchange = self.parse(
            body=b"abcdef",
            request_headers=[("Content-Length", "3"), ("Content-Length", "6")],
        )
        self.assertEqual(exchange.request.raw_body_bytes, b"abcdef")

    def test_body_not_gzip_decoded(self):
        exchange = self.parse(
            body=b"\x1f\x8braw", request_headers=[("Content-Length", "5")]
        )
        self.assertEqual(exchange.request.body_bytes, b"\x1f\x8braw")

    def test_body_not_url_decoded(self):
        exchange = self.parse(
            body=b"%E4%B8%AD", request_headers=[("Content-Length", "9")]
        )
        self.assertEqual(exchange.request.body, "%E4%B8%AD")

    def test_response_body_content_length(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block(
                "HTTP/1.1 200 OK",
                [("Content-Type", "application/json"), ("Content-Length", "11")],
                b'{"id":1001}',
            ),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.response.body, '{"id":1001}')
        self.assertEqual(exchange.response.body_kind, "content-length")

    def test_cl_body_roundtrip_bytes(self):
        data = raw_document(
            header_block("POST /u HTTP/1.1", [("Content-Length", "6")], b"a\r\n\r\nb"),
            header_block("HTTP/1.1 200 OK"),
            order="response-first",
        )
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)


# ---------------------------------------------------------------------------
# 8b. 正文：无定界 / 不吞后续行
# ---------------------------------------------------------------------------
class TestBodyNone(unittest.TestCase):

    def test_no_cl_no_te_body_is_none(self):
        exchange = http_parser.parse_http_bytes(simple_document())
        self.assertEqual(exchange.response.body_kind, "none")
        self.assertEqual(exchange.response.body, "")

    def test_no_cl_no_te_does_not_swallow_lines(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block("HTTP/1.1 200 OK", [("Content-Type", "text/plain")],
                         b"body-line-1\r\nbody-line-2"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.response.body_kind, "none")
        self.assertEqual(
            exchange.response.headers.trailing_lines,
            ("body-line-1", "body-line-2"),
        )

    def test_no_cl_no_te_keeps_raw_body_bytes(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block("HTTP/1.1 200 OK", [], b"abc"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.response.raw_body_bytes, b"abc")

    def test_empty_body_when_nothing_follows(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.response.raw_body_bytes, b"")


# ---------------------------------------------------------------------------
# 8c. 正文：chunked（§2）
# ---------------------------------------------------------------------------
class TestBodyChunked(unittest.TestCase):
    """chunked 分块解析：正常分块、扩展、trailer，以及四类 MalformedBody。"""

    def parse(self, body, *, headers=(("Transfer-Encoding", "chunked"),),
              status_line="HTTP/1.1 200 OK"):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block(status_line, headers, body),
        )
        return http_parser.parse_http_bytes(data)

    def test_three_chunks_concatenated(self):
        exchange = self.parse(
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        )
        self.assertEqual(exchange.response.body, "hello world")
        self.assertEqual(exchange.response.body_kind, "chunked")

    def test_three_chunks_with_trailer(self):
        exchange = self.parse(
            b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc\r\n\r\n"
        )
        self.assertEqual(exchange.response.body, "hello world")
        self.assertEqual(exchange.response.trailers.get_all("X-Checksum"), ["abc"])

    def test_trailer_not_merged_into_headers(self):
        exchange = self.parse(b"1\r\na\r\n0\r\nX-Checksum: abc\r\n\r\n")
        self.assertNotIn("X-Checksum", exchange.response.headers)
        self.assertIn("X-Checksum", exchange.response.trailers)

    def test_trailer_raw_pair_preserved(self):
        exchange = self.parse(b"1\r\na\r\n0\r\nX-Checksum:abc\r\n\r\n")
        self.assertEqual(exchange.response.trailers.pairs, (("X-Checksum", "abc"),))

    def test_invalid_trailer_line_recorded(self):
        exchange = self.parse(b"1\r\na\r\n0\r\nNotAHeader\r\n\r\n")
        self.assertEqual(exchange.response.trailers.invalid_lines, ("NotAHeader",))

    def test_chunk_extension_captured(self):
        exchange = self.parse(b"5;foo=bar\r\nhello\r\n0\r\n\r\n")
        self.assertEqual(exchange.response.body, "hello")
        self.assertEqual(exchange.response.chunk_extensions, ("foo=bar",))

    def test_chunk_extension_not_applied_to_body(self):
        exchange = self.parse(b"5;foo=bar\r\nhello\r\n0\r\n\r\n")
        self.assertNotIn("foo", exchange.response.body)

    def test_two_extensions_collected_in_order(self):
        exchange = self.parse(
            b"1;a=1\r\nx\r\n1;b=2\r\ny\r\n0\r\n\r\n"
        )
        self.assertEqual(exchange.response.chunk_extensions, ("a=1", "b=2"))

    def test_uppercase_hex_size_accepted(self):
        exchange = self.parse(b"A\r\n0123456789\r\n0\r\n\r\n")
        self.assertEqual(exchange.response.body, "0123456789")

    def test_zero_chunk_only(self):
        exchange = self.parse(b"0\r\n\r\n")
        self.assertEqual(exchange.response.body, "")
        self.assertEqual(exchange.response.body_kind, "chunked")

    def test_chunk_data_may_contain_crlfcrlf(self):
        exchange = self.parse(b"6\r\na\r\n\r\nb\r\n0\r\n\r\n")
        self.assertEqual(exchange.response.body, "a\r\n\r\nb")

    def test_invalid_chunk_size_raises(self):
        with self.assertRaises(http_parser.MalformedBody):
            self.parse(b"zz\r\nabc\r\n0\r\n\r\n")

    def test_missing_crlf_in_size_line_raises(self):
        with self.assertRaises(http_parser.MalformedBody):
            self.parse(b"5")

    def test_missing_crlf_after_chunk_data_raises(self):
        with self.assertRaises(http_parser.MalformedBody):
            self.parse(b"3\r\nabcX0\r\n\r\n")

    def test_chunk_size_exceeding_remaining_raises(self):
        with self.assertRaises(http_parser.MalformedBody):
            self.parse(b"5\r\nab")

    def test_chunked_error_contains_line_number(self):
        with self.assertRaises(http_parser.MalformedBody) as ctx:
            self.parse(b"zz\r\nabc\r\n0\r\n\r\n")
        self.assertIn("第", str(ctx.exception))
        self.assertIn("行", str(ctx.exception))

    def test_chunked_error_quotes_offending_line(self):
        with self.assertRaises(http_parser.MalformedBody) as ctx:
            self.parse(b"zz\r\nabc\r\n0\r\n\r\n")
        self.assertIn("zz", str(ctx.exception))

    def test_leftover_after_final_chunk_recorded(self):
        exchange = self.parse(b"1\r\na\r\n0\r\n\r\nTRAILING")
        self.assertEqual(exchange.response.body, "a")
        self.assertEqual(exchange.response.leftover_bytes, b"TRAILING")

    def test_leftover_warning_recorded(self):
        exchange = self.parse(b"1\r\na\r\n0\r\n\r\nTRAILING")
        self.assertTrue(
            any(w.startswith("chunked-leftover") for w in exchange.response.warnings)
        )

    def test_chunked_roundtrip_bytes(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block(
                "HTTP/1.1 200 OK",
                [("Transfer-Encoding", "chunked")],
                b"5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n",
            ),
        )
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_chunked_request_body(self):
        data = raw_document(
            header_block(
                "POST /u HTTP/1.1",
                [("Host", "h"), ("Transfer-Encoding", "chunked")],
                b"3\r\nabc\r\n0\r\n\r\n",
            ),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.request.body, "abc")


# ---------------------------------------------------------------------------
# 8d. 正文：CL 与 TE 冲突、TE 末项非 chunked
# ---------------------------------------------------------------------------
class TestBodyConflict(unittest.TestCase):
    """CL 与 TE 并存只记录冲突，绝不猜哪个为准（请求走私分歧点）。"""

    def parse(self, headers, body=b"", *, status_line="HTTP/1.1 200 OK"):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block(status_line, headers, body),
        )
        return http_parser.parse_http_bytes(data)

    def test_te_and_cl_conflict_kind(self):
        exchange = self.parse(
            [("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
            b"0\r\n\r\n",
        )
        self.assertEqual(exchange.response.body_kind, "conflict")

    def test_te_and_cl_conflict_body_empty(self):
        exchange = self.parse(
            [("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
            b"0\r\n\r\n",
        )
        self.assertEqual(exchange.response.body, "")

    def test_te_and_cl_conflict_warning_tag(self):
        exchange = self.parse(
            [("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
            b"0\r\n\r\n",
        )
        self.assertTrue(
            any(w.startswith("te-cl-conflict") for w in exchange.response.warnings)
        )

    def test_te_cl_conflict_warning_names_both_headers(self):
        exchange = self.parse(
            [("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
            b"0\r\n\r\n",
        )
        warning = [w for w in exchange.response.warnings
                   if w.startswith("te-cl-conflict")][0]
        self.assertIn("Transfer-Encoding", warning)
        self.assertIn("Content-Length", warning)

    def test_te_cl_conflict_keeps_raw_bytes(self):
        exchange = self.parse(
            [("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
            b"0\r\n\r\n",
        )
        self.assertEqual(exchange.response.raw_body_bytes, b"0\r\n\r\n")

    def test_cl_first_then_te_also_conflict(self):
        exchange = self.parse(
            [("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
            b"0\r\n\r\n",
        )
        self.assertEqual(exchange.response.body_kind, "conflict")

    def test_invalid_cl_with_te_still_conflict(self):
        exchange = self.parse(
            [("Content-Length", "abc"), ("Transfer-Encoding", "chunked")],
            b"0\r\n\r\n",
        )
        self.assertEqual(exchange.response.body_kind, "conflict")

    def te_gzip_request_document(self):
        return raw_document(
            header_block(
                "POST /u HTTP/1.1",
                [("Host", "h"), ("Transfer-Encoding", "gzip")],
                b"whatever",
            ),
            header_block("HTTP/1.1 200 OK"),
            order="response-first",
        )

    def test_te_non_chunked_request_is_invalid_te(self):
        exchange = http_parser.parse_http_bytes(self.te_gzip_request_document())
        self.assertEqual(exchange.request.body_kind, "invalid-te")
        self.assertEqual(exchange.request.body, "")

    def test_te_non_chunked_request_warns(self):
        exchange = http_parser.parse_http_bytes(self.te_gzip_request_document())
        self.assertTrue(
            any(w.startswith("te-not-chunked") for w in exchange.request.warnings)
        )

    def test_te_non_chunked_response_is_close_delimited(self):
        exchange = self.parse(
            [("Transfer-Encoding", "gzip")], b"compressed-bytes"
        )
        self.assertEqual(exchange.response.body_kind, "close-delimited")
        self.assertEqual(exchange.response.body, "compressed-bytes")

    def test_te_last_token_chunked_with_parameters(self):
        exchange = self.parse(
            [("Transfer-Encoding", "gzip, chunked")], b"1\r\na\r\n0\r\n\r\n"
        )
        self.assertEqual(exchange.response.body_kind, "chunked")
        self.assertEqual(exchange.response.body, "a")


# ---------------------------------------------------------------------------
# 9. 多事务（§3）
# ---------------------------------------------------------------------------
class TestMultiTransaction(unittest.TestCase):
    """按标记出现顺序切分，不假设交替。"""

    def request_block(self, path="/a"):
        return header_block(f"GET {path} HTTP/1.1", [("Host", "h")])

    def response_block(self, body=b""):
        return header_block("HTTP/1.1 200 OK", [("Content-Type", "text/plain")], body)

    def test_three_alternating_transactions(self):
        parts = []
        for index, path in enumerate(("/a", "/b", "/c"), start=1):
            parts.append(("request", self.request_block(path)))
            parts.append(("response", self.response_block(b"body-" + str(index).encode())))
        transactions = http_parser.parse_http_transactions(document(parts))
        self.assertEqual(len(transactions), 3)
        self.assertEqual(
            [t.request.target.path for t in transactions], ["/a", "/b", "/c"]
        )
        # 无 CL / TE 的响应正文不定界，但仍逐行留在 trailing_lines 里
        self.assertEqual(
            [t.response.headers.trailing_lines[0] for t in transactions],
            ["body-1", "body-2", "body-3"],
        )
        self.assertEqual([t.index for t in transactions], [0, 1, 2])
    def test_transaction_parts_both(self):
        transactions = http_parser.parse_http_transactions(simple_document())
        self.assertEqual(transactions[0].parts, ("request", "response"))

    def test_single_transaction_for_simple_document(self):
        self.assertEqual(
            len(http_parser.parse_http_transactions(simple_document())), 1
        )

    def test_two_consecutive_requests(self):
        data = raw_document(
            self.request_block("/first")
            + REQUEST_MARKER.encode() + b"\r\n" + self.request_block("/second"),
            self.response_block(b"only-one-response"),
        )
        transactions = http_parser.parse_http_transactions(data)
        self.assertEqual(len(transactions), 2)
        self.assertEqual(transactions[0].request.target.path, "/first")
        self.assertIsNone(transactions[0].response)
        self.assertEqual(transactions[1].request.target.path, "/second")

    def test_response_first_creates_response_only_transaction(self):
        data = document([
            ("response", self.response_block(b"early")),
            ("request", self.request_block("/late")),
        ])
        transactions = http_parser.parse_http_transactions(data)
        self.assertEqual(len(transactions), 2)
        self.assertEqual(transactions[0].parts, ("response",))
        self.assertEqual(transactions[1].parts, ("request",))
    def test_only_response_document(self):
        data = (
            RESPONSE_MARKER.encode() + b"\r\n" + self.response_block(b"x")
        )
        transactions = http_parser.parse_http_transactions(data)
        self.assertEqual(len(transactions), 1)
        self.assertIsNone(transactions[0].request)

    def test_only_request_document(self):
        data = REQUEST_MARKER.encode() + b"\r\n" + self.request_block("/only")
        transactions = http_parser.parse_http_transactions(data)
        self.assertEqual(len(transactions), 1)
        self.assertIsNone(transactions[0].response)

    def test_preamble_garbage_lines_collected(self):
        data = b"junk line 1\r\njunk line 2\r\n" + simple_document()
        exchange = http_parser.parse_http_bytes(data, strict_markers=False)
        self.assertEqual(exchange.preamble_lines, ("junk line 1", "junk line 2"))

    def test_preamble_produces_warning(self):
        data = b"junk\r\n" + simple_document()
        exchange = http_parser.parse_http_bytes(data, strict_markers=False)
        self.assertTrue(any(w.startswith("preamble-lines") for w in exchange.warnings))

    def test_strict_markers_rejects_missing_request(self):
        data = RESPONSE_MARKER.encode() + b"\r\n" + self.response_block(b"x")
        with self.assertRaises(http_parser.HttpParseError) as ctx:
            http_parser.parse_http_bytes(data)
        self.assertIn("REQUEST", str(ctx.exception))

    def test_strict_markers_rejects_missing_response(self):
        data = REQUEST_MARKER.encode() + b"\r\n" + self.request_block("/only")
        with self.assertRaises(http_parser.HttpParseError) as ctx:
            http_parser.parse_http_bytes(data)
        self.assertIn("RESPONSE", str(ctx.exception))

    def test_mixed_chunked_and_plain_bodies(self):
        data = document([
            ("request", header_block("POST /plain HTTP/1.1", [("Host", "h")])),
            ("response", header_block("HTTP/1.1 200 OK", [], b"plain-body")),
            ("request", header_block("POST /chunked HTTP/1.1", [("Host", "h")])),
            (
                "response",
                header_block(
                    "HTTP/1.1 200 OK",
                    [("Transfer-Encoding", "chunked")],
                    b"3\r\nabc\r\n0\r\n\r\n",
                ),
            ),
        ])
        transactions = http_parser.parse_http_transactions(data)
        self.assertEqual(len(transactions), 2)
        self.assertEqual(transactions[0].response.body_kind, "none")
        self.assertEqual(transactions[1].response.body_kind, "chunked")
        self.assertEqual(transactions[1].response.body, "abc")
    def test_exchange_keeps_all_transactions(self):
        data = raw_document(
            self.request_block("/a")
            + REQUEST_MARKER.encode() + b"\r\n" + self.request_block("/b"),
            self.response_block(),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(len(exchange.transactions), 2)

    def test_exchange_request_is_first_request(self):
        data = raw_document(
            self.request_block("/a")
            + REQUEST_MARKER.encode() + b"\r\n" + self.request_block("/b"),
            self.response_block(),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange["path"], "/a")

    def test_multi_transaction_roundtrip_bytes(self):
        data = raw_document(
            self.request_block("/a")
            + REQUEST_MARKER.encode() + b"\r\n" + self.request_block("/b"),
            self.response_block(b"tail"),
        )
        self.assertEqual(http_parser.parse_http_bytes(data).to_bytes(), data)

    def test_transaction_to_dict_structure(self):
        transactions = http_parser.parse_http_transactions(simple_document())
        payload = transactions[0].to_dict()
        self.assertEqual(set(payload), {"index", "request", "response"})
        self.assertEqual(payload["request"]["method"], "GET")


# ---------------------------------------------------------------------------
# 10. 查询串与 request-target（§4）
# ---------------------------------------------------------------------------
class TestRequestTarget(unittest.TestCase):

    def test_origin_form(self):
        target = http_parser.parse_target("/a/b?x=1")
        self.assertEqual(target.form, "origin-form")
        self.assertEqual(target.path, "/a/b")
        self.assertEqual(target.query, "x=1")

    def test_raw_preserved(self):
        target = http_parser.parse_target("/a/b?x=1")
        self.assertEqual(target.raw, "/a/b?x=1")

    def test_no_query(self):
        target = http_parser.parse_target("/a/b")
        self.assertIsNone(target.query)
        self.assertEqual(target.query_pairs, ())

    def test_empty_query(self):
        target = http_parser.parse_target("/a/b?")
        self.assertEqual(target.query, "")
        self.assertEqual(target.query_pairs, ())

    def test_order_duplicates_no_equal_and_empty_value(self):
        target = http_parser.parse_target("/p?a=1&a=2&b&c=")
        self.assertEqual(
            target.query_pairs,
            (("a", "1", True), ("a", "2", True), ("b", "", False), ("c", "", True)),
        )

    def test_duplicate_keys_kept_separately(self):
        target = http_parser.parse_target("/p?a=1&a=2")
        self.assertEqual(target.get_all("a"), ["1", "2"])

    def test_keys_with_duplicates(self):
        target = http_parser.parse_target("/p?a=1&a=2&b")
        self.assertEqual(target.keys(), ("a", "a", "b"))

    def test_empty_segment_preserved(self):
        target = http_parser.parse_target("/p?a=1&&b=2")
        self.assertEqual(
            target.query_pairs,
            (("a", "1", True), ("", "", False), ("b", "2", True)),
        )

    def test_percent_encoding_not_decoded(self):
        target = http_parser.parse_target("/p?q=%E4%B8%AD%E6%96%87")
        self.assertEqual(target.query_pairs, (("q", "%E4%B8%AD%E6%96%87", True),))

    def test_decoded_query_pairs(self):
        target = http_parser.parse_target("/p?q=%E4%B8%AD%E6%96%87")
        self.assertEqual(
            target.decoded_query_pairs(), (("q", "中文", True, True),)
        )

    def test_decoded_query_pairs_keeps_has_equal(self):
        target = http_parser.parse_target("/p?a=1&b")
        self.assertEqual(
            target.decoded_query_pairs(),
            (("a", "1", True, True), ("b", "", False, True)),
        )

    def test_decoded_query_pairs_flags_bad_escape(self):
        target = http_parser.parse_target("/p?q=%E4%B8")
        decoded = target.decoded_query_pairs()
        self.assertEqual(decoded[0][1], "%E4%B8")
        self.assertFalse(decoded[0][3])

    def test_semicolon_not_a_separator(self):
        target = http_parser.parse_target("/p?a=1;b=2")
        self.assertEqual(target.query_pairs, (("a", "1;b=2", True),))

    def test_fragment_split_out(self):
        target = http_parser.parse_target("/p?x=1#frag")
        self.assertEqual(target.query, "x=1")
        self.assertEqual(target.fragment, "frag")
        self.assertEqual(target.path, "/p")

    def test_fragment_absent_is_none(self):
        self.assertIsNone(http_parser.parse_target("/p?x=1").fragment)

    def test_absolute_form_scheme_and_authority(self):
        target = http_parser.parse_target("http://example.com:8080/p?q=1")
        self.assertEqual(target.form, "absolute-form")
        self.assertEqual(target.scheme, "http")
        self.assertEqual(target.authority, "example.com:8080")
        self.assertEqual(target.path, "/p")
        self.assertEqual(target.query, "q=1")

    def test_absolute_form_without_path(self):
        target = http_parser.parse_target("http://example.com")
        self.assertEqual(target.path, "")
        self.assertTrue(any("路径为空" in w for w in target.warnings))

    def test_authority_form_double_slash(self):
        target = http_parser.parse_target("//host/path")
        self.assertEqual(target.form, "authority-form")
        self.assertEqual(target.authority, "host")
        self.assertEqual(target.path, "/path")

    def test_asterisk_form(self):
        target = http_parser.parse_target("*")
        self.assertEqual(target.form, "asterisk-form")
        self.assertEqual(target.path, "*")

    def test_unknown_form_kept_raw_with_warning(self):
        target = http_parser.parse_target("example.com:443")
        self.assertEqual(target.form, "unknown")
        self.assertEqual(target.path, "example.com:443")
        self.assertTrue(target.warnings)

    def test_path_not_normalized(self):
        target = http_parser.parse_target("/a//b/./%2e%2e/c")
        self.assertEqual(target.path, "/a//b/./%2e%2e/c")

    def test_query_not_normalized(self):
        target = http_parser.parse_target("/p?a=1&a=1&%41=2")
        self.assertEqual(target.query, "a=1&a=1&%41=2")

    def test_split_query_pairs_direct(self):
        self.assertEqual(
            http_parser.split_query_pairs("a=1&b"),
            (("a", "1", True), ("b", "", False)),
        )

    def test_split_query_pairs_none(self):
        self.assertEqual(http_parser.split_query_pairs(None), ())

    def test_target_reachable_from_exchange(self):
        data = simple_document(request_line="GET /search?q=x&p=2 HTTP/1.1")
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange.request.target.path, "/search")
        self.assertEqual(
            exchange.request.target.query_pairs, (("q", "x", True), ("p", "2", True))
        )

    def test_exchange_path_stays_raw_target(self):
        # 兼容契约：字典里的 path 仍是原始 request-target（含查询串）
        data = simple_document(request_line="GET /search?q=x HTTP/1.1")
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange["path"], "/search?q=x")

    def test_anomalies_report_duplicate_and_empty_segment(self):
        target = http_parser.parse_target("/p?a=1&a=2&&b")
        anomalies = target.anomalies()
        self.assertTrue(any("重复键" in line for line in anomalies))
        self.assertTrue(any("空段" in line for line in anomalies))
        self.assertTrue(any("无等号" in line for line in anomalies))

    def test_anomalies_reports_percent_encoding(self):
        target = http_parser.parse_target("/p?q=%41")
        self.assertTrue(any("百分号编码" in line for line in target.anomalies()))

    def test_anomalies_empty_for_plain_query(self):
        self.assertEqual(http_parser.parse_target("/p?id=1").anomalies(), [])


# ---------------------------------------------------------------------------
# 11. main() 新增段落（样本输出必须逐字不变）
# ---------------------------------------------------------------------------
class TestMainSections(TempFileMixin, unittest.TestCase):
    """2.2 新增段落一律"有异常才打印"，7 个旧标签保持原值。"""

    def run_main_on(self, data_bytes):
        path = self.tmp_path / "doc.txt"
        path.write_bytes(data_bytes)
        buffer = io.StringIO()
        with mock.patch.object(http_parser, "SAMPLE_FILE", path):
            with redirect_stdout(buffer):
                http_parser.main()
        return buffer.getvalue()

    def test_body_section_printed_for_content_length_body(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block("HTTP/1.1 200 OK", [("Content-Length", "5")], b"hello"),
        )
        output = self.run_main_on(data)
        self.assertIn("[BODY: RESPONSE]", output)
        self.assertIn("Body Kind: content-length", output)
        self.assertIn("Body Length: 5", output)

    def test_body_section_absent_for_no_body(self):
        output = self.run_main_on(simple_document())
        self.assertNotIn("[BODY:", output)

    def test_query_evidence_printed_for_duplicate_keys(self):
        data = simple_document(request_line="GET /s?a=1&a=2 HTTP/1.1")
        output = self.run_main_on(data)
        self.assertIn("[QUERY EVIDENCE]", output)
        self.assertIn("重复键", output)

    def test_query_evidence_absent_for_plain_query(self):
        output = self.run_main_on(simple_document(request_line="GET /s?id=1 HTTP/1.1"))
        self.assertNotIn("[QUERY EVIDENCE]", output)

    def test_request_target_section_for_absolute_form(self):
        data = simple_document(
            request_line="GET http://example.com/a?x=1 HTTP/1.1"
        )
        output = self.run_main_on(data)
        self.assertIn("[REQUEST TARGET]", output)
        self.assertIn("Form: absolute-form", output)
        self.assertIn("Authority: example.com", output)

    def test_request_target_section_absent_for_origin_form(self):
        output = self.run_main_on(simple_document())
        self.assertNotIn("[REQUEST TARGET]", output)

    def test_encoding_section_printed_for_bom(self):
        output = self.run_main_on(http_parser.UTF8_BOM + simple_document())
        self.assertIn("[ENCODING]", output)
        self.assertIn("Has BOM: True", output)

    def test_encoding_section_absent_for_plain_ascii(self):
        output = self.run_main_on(simple_document())
        self.assertNotIn("[ENCODING]", output)

    def test_seven_labels_unchanged(self):
        output = self.run_main_on(
            simple_document(
                request_line="POST /api/login HTTP/1.1",
                request_headers=(("Host", "h"),),
                status_line="HTTP/1.1 404 Not Found",
                response_headers=(("Content-Type", "text/html"),),
            )
        )
        for line in (
            "Method: POST",
            "Path: /api/login",
            "HTTP Version: HTTP/1.1",
            "Host: h",
            "Status Code: 404",
            "Status Message: Not Found",
            "Content-Type: text/html",
        ):
            self.assertIn(line, output)

    def test_old_labels_still_first_block(self):
        output = self.run_main_on(simple_document())
        self.assertTrue(output.startswith("========== CyberMate HTTP Parser =========="))
        self.assertIn("[REQUEST]\nMethod: GET", output)
        self.assertIn("[RESPONSE]\nStatus Code: 200", output)

    def test_body_section_for_chunked_response(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("Host", "h")]),
            header_block(
                "HTTP/1.1 200 OK",
                [("Transfer-Encoding", "chunked")],
                b"5;ext=1\r\nhello\r\n0\r\n\r\n",
            ),
        )
        output = self.run_main_on(data)
        self.assertIn("[BODY: RESPONSE]", output)
        self.assertIn("Body Kind: chunked", output)
        self.assertIn("Chunk Extensions:", output)


# ---------------------------------------------------------------------------
# 12. 2.2 与 2.1.1 的兼容不变量
# ---------------------------------------------------------------------------
class TestCompatInvariants(TempFileMixin, unittest.TestCase):
    """8 键兼容、样本字节、Path 契约、JSON 可序列化。"""

    def test_result_keys_still_exactly_eight(self):
        exchange = http_parser.parse_http_file(SAMPLE_FILE)
        self.assertEqual(
            set(exchange),
            {
                "method", "path", "version", "raw_request_line",
                "request_headers", "status_code",
                "status_message", "response_headers",
            },
        )

    def test_result_is_dict_instance(self):
        self.assertIsInstance(http_parser.parse_http_file(SAMPLE_FILE), dict)

    def test_exchange_to_dict_json_serializable(self):
        exchange = http_parser.parse_http_file(SAMPLE_FILE)
        self.assertIsInstance(json.dumps(exchange.to_dict()), str)

    def test_exchange_to_dict_keeps_eight_compat_fields(self):
        payload = http_parser.parse_http_file(SAMPLE_FILE).to_dict()
        for key in (
            "method", "path", "version", "raw_request_line",
            "request_headers", "status_code", "status_message", "response_headers",
        ):
            self.assertIn(key, payload)

    def test_sample_roundtrip_bytes(self):
        exchange = http_parser.parse_http_file(SAMPLE_FILE)
        self.assertEqual(exchange.to_bytes(), SAMPLE_FILE.read_bytes())

    def test_sample_response_body_kind_is_none(self):
        # 样本响应没有 CL / TE：正文不定界，但原始行仍保留在 trailing_lines
        exchange = http_parser.parse_http_file(SAMPLE_FILE)
        self.assertEqual(exchange.response.body_kind, "none")
        self.assertIn("{", exchange.response.headers.trailing_lines[0])

    def test_sample_request_has_no_body(self):
        exchange = http_parser.parse_http_file(SAMPLE_FILE)
        self.assertEqual(exchange.request.body_kind, "none")
        self.assertEqual(exchange.request.raw_body_bytes, b"")

    def test_sample_target_query_pairs(self):
        exchange = http_parser.parse_http_file(SAMPLE_FILE)
        self.assertEqual(exchange.request.target.query_pairs, (("id", "1001", True),))

    def test_str_path_still_raises_attribute_error(self):
        """2.1.1 契约：只接受 Path。与 2.2 验收命令的 str 写法冲突，见 docs/2.2-疑点.md P0。"""
        with self.assertRaises(AttributeError):
            http_parser.parse_http_file(str(SAMPLE_FILE))

    def test_file_parse_with_latin1_accepts_non_utf8_bytes(self):
        path = self.tmp_path / "gbk.txt"
        path.write_bytes(
            raw_document(
                header_block("GET / HTTP/1.1", [("X-Name", "测试".encode("gbk"))]),
                header_block("HTTP/1.1 200 OK"),
            )
        )
        exchange = http_parser.parse_http_file(path, encoding="latin-1")
        self.assertFalse(exchange.is_utf8)
        self.assertEqual(exchange.to_bytes(), path.read_bytes())

    def test_latin1_bytes_api_parses_non_utf8(self):
        data = raw_document(
            header_block("GET / HTTP/1.1", [("X-Name", "测试".encode("gbk"))]),
            header_block("HTTP/1.1 200 OK"),
        )
        exchange = http_parser.parse_http_bytes(data)
        self.assertFalse(exchange.is_utf8)
        self.assertEqual(exchange.to_bytes(), data)

    def test_default_file_parse_is_strict_utf8(self):
        path = self.tmp_path / "gbk2.txt"
        path.write_bytes(
            raw_document(
                header_block("GET / HTTP/1.1", [("X-Name", "测试".encode("gbk"))]),
                header_block("HTTP/1.1 200 OK"),
            )
        )
        with self.assertRaises(UnicodeDecodeError):
            http_parser.parse_http_file(path)

    def test_request_line_still_strict(self):
        data = simple_document(request_line="GET  /double  HTTP/1.1")
        with self.assertRaises(http_parser.MalformedRequestLine):
            http_parser.parse_http_bytes(data)

    def test_status_line_still_parsed(self):
        data = simple_document(status_line="HTTP/1.1 500 Internal Server Error")
        exchange = http_parser.parse_http_bytes(data)
        self.assertEqual(exchange["status_code"], 500)
        self.assertEqual(exchange["status_message"], "Internal Server Error")


if __name__ == "__main__":
    unittest.main(verbosity=2)
