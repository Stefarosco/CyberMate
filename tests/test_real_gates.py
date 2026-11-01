"""2.5.5 G1/G2/G3 的真实样本断言（锁定当前达标状态，防止回退）。

对应裁决 2.5.5：
- G1：curl 元信息（含 `{ [N bytes data]`、`% ` 转发表、正文起点前的空行）剔除后若为空，
  `body_kind` 必须是 `none` 且 **零 warning**（不许 body-truncated / chunked-unparsable）。
  四份样本（含两份 CRLF 变体）逐一锁。
- G2：适配器为让标记独立成行补的 `\\r\\n` 不算"未覆盖字节"——`leftover_bytes` 可以留着
  （那是原始事实），但 `cl-leftover` 警告必须撤销。
- G3：`Content-Encoding: gzip` 的正文不解压：notes 必须写"压缩"，且
  `coverage["header.cache-on-sensitive"]` 必须是 `not-applicable`（不是 `clean`）。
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

CURL_SAMPLES = (
    "curl_baidu.curl",
    "curl_baidu_crlf.curl",
    "curl_github.curl",
    "curl_github_crlf.curl",
)


def hint_for(scheme):
    return True if scheme == "https" else (False if scheme == "http" else None)


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestG1CurlMetadata(unittest.TestCase):

    def test_body_is_none_and_silent(self):
        for name in CURL_SAMPLES:
            with self.subTest(sample=name):
                loaded = ld.load_exchange(REAL_DIR / name)
                response = loaded.exchange.response
                self.assertIsNotNone(response)
                self.assertEqual(response.body, "", "正文必须为空")
                self.assertEqual(response.raw_body_bytes, b"", "原始正文必须为空")
                self.assertEqual(response.body_kind, hp.BODY_NONE,
                                 f"{name}: 剔除元信息后应为 none，实际 {response.body_kind}")
                self.assertEqual(response.warnings, [],
                                 f"{name}: 不许有假降级警告 {response.warnings}")

    def test_no_fake_degradation_warnings_anywhere(self):
        for name in CURL_SAMPLES:
            with self.subTest(sample=name):
                loaded = ld.load_exchange(REAL_DIR / name)
                for transaction in loaded.exchange.transactions:
                    for message in (transaction.request, transaction.response):
                        if message is None:
                            continue
                        for warning in message.warnings:
                            self.assertFalse(
                                warning.startswith(("body-truncated", "chunked-unparsable")),
                                f"{name}: {warning}",
                            )

    def test_report_message_warnings_do_not_carry_fake_entries(self):
        for name in CURL_SAMPLES:
            with self.subTest(sample=name):
                loaded = ld.load_exchange(REAL_DIR / name)
                report = az.analyze(loaded.exchange, https_hint=hint_for(loaded.scheme))
                fake = [item for item in report.message_warnings
                        if item["warning"].startswith(
                            ("body-truncated", "chunked-unparsable"))]
                self.assertEqual(fake, [], f"{name}: 报告层不许出现假降级 {fake}")


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestG2AddedSeparator(unittest.TestCase):

    def test_post_sample_has_no_cl_leftover_warning(self):
        loaded = ld.load_exchange(REAL_DIR / "py_httpbin_post.raw")
        request = loaded.exchange.request
        self.assertTrue(request is not None)
        # leftover 保留（原始字节是事实），但警告必须撤销
        self.assertEqual(request.leftover_bytes, b"\r\n")
        self.assertEqual(request.warnings, [])

    def test_no_cl_leftover_anywhere_in_real_samples(self):
        for path in sorted(p for p in REAL_DIR.iterdir()
                           if p.is_file() and not p.name.startswith(".")):
            loaded = ld.load_exchange(path)
            for transaction in loaded.exchange.transactions:
                for message in (transaction.request, transaction.response):
                    if message is None:
                        continue
                    with self.subTest(sample=path.name, side=message.kind):
                        self.assertFalse(
                            any(w.startswith("cl-leftover") for w in message.warnings),
                            message.warnings,
                        )


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestG3CompressedBody(unittest.TestCase):

    def setUp(self):
        self.loaded = ld.load_exchange(REAL_DIR / "py_httpbin_gzip.raw")
        self.report = az.analyze(self.loaded.exchange,
                                 https_hint=hint_for(self.loaded.scheme))

    def test_notes_mention_compression(self):
        self.assertTrue(any("压缩" in note for note in self.loaded.notes), self.loaded.notes)

    def test_body_not_decompressed(self):
        body = self.loaded.exchange.response.raw_body_bytes
        self.assertTrue(body.startswith(b"\x1f\x8b"), "正文必须保持 gzip 原始字节")

    def test_gzip_body_is_now_checked_not_skipped(self):
        """gzip 正文现在会被解压后检查：查不到字面量记 checked（不再 skipped）。

        旧契约（压缩 → skipped）已废弃：那等于对一份能解开的正文放弃检查。
        """
        coverage = self.report.coverage.get("header.cache-on-sensitive")
        self.assertIn(coverage, ("checked", "clean"),
                      f"gzip 正文应已检查（checked/clean），实际 {coverage}")

    def test_unsupported_encoding_still_skipped(self):
        """br / zstd 没有标准库实现 → 仍 skipped，但原因要写清是哪种编码。

        用真实 gzip 样本改头部编码名（等长替换，不动 Content-Length 与正文），
        这样 body_kind 仍是 content-length，走到"解压"这一支。
        """
        import analyzer as az
        import loader as ld
        source = (Path(__file__).resolve().parent.parent
                  / "data" / "real" / "py_httpbin_gzip.raw")
        data = source.read_bytes()
        marker = b"content-encoding: gzip"
        pos = data.lower().find(marker)
        self.assertGreater(pos, 0, "前置：样本里应有 content-encoding: gzip")
        for encoding in (b"br  ", b"zstd"):
            patched = data[:pos] + b"content-encoding: " + encoding + data[pos + len(marker):]
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "x.raw"
                path.write_bytes(patched)
                loaded = ld.load_exchange(path)
            report = az.analyze(loaded.exchange, https_hint=True)
            self.assertEqual(report.coverage.get("header.cache-on-sensitive"), "skipped")
            reasons = " ".join(str(item) for item in getattr(report, "skipped", ()))
            self.assertIn(encoding.strip().decode(), reasons,
                          f"跳过原因必须写清是哪种编码：{reasons}")

    def _legacy_coverage_is_not_applicable_not_clean(self):
        self.assertEqual(
            self.report.coverage["header.cache-on-sensitive"], "not-applicable",
            "压缩正文没查过，判 clean 会变成假干净",
        )

    def test_no_body_literal_finding(self):
        self.assertNotIn(
            "header.cache-on-sensitive",
            [f.rule_id for f in self.report.findings],
        )


# ---------------------------------------------------------------------------
# 2.5.10-K1：`curl -#` 两行进度表
# ---------------------------------------------------------------------------
class TempDirMixin(unittest.TestCase):
    """临时目录夹具（本文件自用）。"""

    def setUp(self):
        import tempfile
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write(self, name, content):
        path = self.tmp / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode("latin-1"))
        return path


class TestCurlDashHashProgress(TempDirMixin):

    def test_two_line_progress_table_stripped(self):
        text = (
            "> GET /x HTTP/1.1\n> Host: a\n>\n"
            "< HTTP/1.1 200 OK\n< Content-Length: 5\n<\n"
            "% Total    % Received % Xferd  Average Speed   Time    Time\n"
            "                                   Dload  Upload   Total   Spent\n"
            "hello\n"
        )
        loaded = ld.load_exchange(self.write("dash.curl", text))
        response = loaded.exchange.response
        self.assertEqual(response.body, "hello")
        self.assertEqual(response.warnings, [])

    def test_progress_table_only_becomes_none(self):
        text = (
            "> GET /x HTTP/1.1\n> Host: a\n>\n"
            "< HTTP/1.1 200 OK\n< Content-Length: 2443\n<\n"
            "% Total    % Received % Xferd  Average Speed   Time    Time\n"
            "                                   Dload  Upload   Total   Spent\n"
        )
        loaded = ld.load_exchange(self.write("dashonly.curl", text))
        response = loaded.exchange.response
        self.assertEqual(response.body, "")
        self.assertEqual(response.body_kind, hp.BODY_NONE)
        self.assertEqual(response.warnings, [])
        self.assertFalse(any(w.startswith("body-truncated") for w in response.warnings))
        self.assertFalse(any(w.startswith("cl-leftover") for w in response.warnings))

    def test_indented_body_line_is_preserved(self):
        """反向用例：缩进的正文行必须保留（不能"凡空白开头就剔"）。"""
        body = "  indented body\nplain tail\n"
        text = (
            "> POST /x HTTP/1.1\n> Host: a\n"
            "> Content-Length: %d\n>\n"
            "< HTTP/1.1 200 OK\n<\n"
            "%s" % (len(body), body)
        )
        loaded = ld.load_exchange(self.write("indented.curl", text))
        self.assertIn("  indented body", loaded.canonical_text)
        self.assertIn("plain tail", loaded.canonical_text)

    def test_star_prefixed_progress_head(self):
        text = (
            "> GET /x HTTP/1.1\n> Host: a\n>\n"
            "< HTTP/1.1 200 OK\n< Content-Length: 5\n<\n"
            "* % Total    % Received % Xferd  Average Speed\n"
            "                                   Dload  Upload   Total   Spent\n"
            "hello\n"
        )
        loaded = ld.load_exchange(self.write("star.curl", text))
        self.assertEqual(loaded.exchange.response.body, "hello")

    def test_progress_lines_counted_in_one_note(self):
        text = (
            "> GET /x HTTP/1.1\n> Host: a\n>\n"
            "< HTTP/1.1 200 OK\n< Content-Length: 5\n<\n"
            "% Total    % Received % Xferd  Average Speed\n"
            "                                   Dload  Upload   Total   Spent\n"
            "hello\n"
        )
        loaded = ld.load_exchange(self.write("note.curl", text))
        progress_notes = [note for note in loaded.notes if "进度表" in note]
        self.assertEqual(len(progress_notes), 1, loaded.notes)
        self.assertIn("2", progress_notes[0])


# ---------------------------------------------------------------------------
# 2.5.11-L1/L2：非 TTY 的字符进度条 + `\r` 原地覆盖
# ---------------------------------------------------------------------------
class TestCurlBarProgress(TempDirMixin):

    BAR = "#" * 20

    def bar_document(self, tail=""):
        text = (
            "> GET /x HTTP/1.1\n> Host: curl.se\n>\n"
            "< HTTP/1.1 200 OK\n< Content-Length: 13864\n<\n"
            f"{self.BAR}  49.4%\r{self.BAR}  100.0%* Connection #0 to host curl.se:443 "
            f"left intact\r\n{tail}"
        )
        return text

    def test_bar_and_cr_merged_connection_line_stripped(self):
        loaded = ld.load_exchange(self.write("bar.curl", self.bar_document()))
        response = loaded.exchange.response
        self.assertEqual(response.body, "")
        self.assertEqual(response.body_kind, hp.BODY_NONE)
        self.assertEqual(response.warnings, [])

    def test_no_body_truncated_warning(self):
        loaded = ld.load_exchange(self.write("bar2.curl", self.bar_document()))
        self.assertFalse(any(w.startswith("body-truncated")
                             for w in loaded.exchange.response.warnings))

    def test_bar_notes_recorded(self):
        loaded = ld.load_exchange(self.write("bar3.curl", self.bar_document()))
        self.assertTrue(any("字符进度条" in note for note in loaded.notes), loaded.notes)
        self.assertTrue(any("孤立" in note and "\\r" in note for note in loaded.notes))

    def test_real_body_after_bars_survives(self):
        loaded = ld.load_exchange(
            self.write("bar4.curl", self.bar_document("<html>real body</html>\n")))
        self.assertEqual(loaded.exchange.response.body, "<html>real body</html>\n")

    def test_hash_tag_body_line_preserved(self):
        """反向用例：`#tag` 这类正文不得被当成进度条（判定层）。"""
        self.assertFalse(ld.is_curl_progress_bar("#tag line here"))
        self.assertFalse(ld.strip_curl_progress_bar("#tag line here")[1])

    def test_progress_with_colon_preserved(self):
        """反向用例：含冒号的 `Progress: 80%` 不是进度条（判定层）。"""
        self.assertFalse(ld.is_curl_progress_bar("Progress: 80%"))
        self.assertFalse(ld.strip_curl_progress_bar("Progress: 80%")[1])

    def test_is_curl_progress_bar_helper(self):
        self.assertTrue(ld.is_curl_progress_bar(self.BAR + "  49.4%"))
        self.assertTrue(ld.is_curl_progress_bar("=" * 12 + " 100.0%"))
        self.assertFalse(ld.is_curl_progress_bar("#tag line here"))
        self.assertFalse(ld.is_curl_progress_bar("Progress: 80%"))
        self.assertFalse(ld.is_curl_progress_bar("#"))          # 太短
        self.assertFalse(ld.is_curl_progress_bar("#### 49.4"))  # 不以 % 结尾


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestRealCurlBodiesCleanL5(unittest.TestCase):
    """L5 门槛：真实 curl 样本的响应正文不得含 `#` / `% ` / `bytes data`。"""

    def test_no_progress_leftovers_in_real_curl_bodies(self):
        for path in sorted(REAL_DIR.glob("*.curl")):
            if path.name.startswith("."):
                continue
            loaded = ld.load_exchange(path)
            for transaction in loaded.exchange.transactions:
                message = transaction.response
                if message is None:
                    continue
                with self.subTest(sample=path.name):
                    self.assertNotIn("#", message.body)
                    self.assertNotIn("% ", message.body)
                    self.assertNotIn("bytes data", message.body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
