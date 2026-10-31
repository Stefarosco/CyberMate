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

    def test_coverage_is_not_applicable_not_clean(self):
        self.assertEqual(
            self.report.coverage["header.cache-on-sensitive"], "not-applicable",
            "压缩正文没查过，判 clean 会变成假干净",
        )

    def test_no_body_literal_finding(self):
        self.assertNotIn(
            "header.cache-on-sensitive",
            [f.rule_id for f in self.report.findings],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
