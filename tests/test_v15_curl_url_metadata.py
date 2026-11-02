"""`curl -D` 抓包不带协议前缀 → 通道判不出来 → HSTS 类规则全进 skipped。

91 份语料里 78 份是这样，等于「HSTS 配没配」这件事在最常见的抓法下根本没被检查过，
而读者看到的只是一行「通道未判定」。

修法：允许抓包时追加一行显式元数据（`# curl_url: https://…`），loader 只认这一种行，
**不从文件名/目录名猜**。这条用例同时钉两半：有这行 → https；没这行 → 仍然 unknown。
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

HEADERS = (
    "HTTP/1.1 200 OK\r\n"
    "content-type: text/html\r\n"
    "strict-transport-security: max-age=31536000\r\n"
    "x-frame-options: DENY\r\n"
    "x-content-type-options: nosniff\r\n"
    "content-security-policy: default-src 'self'\r\n"
    "cross-origin-opener-policy: same-origin\r\n"
    "cross-origin-resource-policy: same-origin\r\n"
    "referrer-policy: no-referrer\r\n"
    "content-length: 0\r\n"
    "\r\n"
)


def run(text: str):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "site.raw"
        path.write_text(text, encoding="utf-8", newline="")
        proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                               "--no-timestamp"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-400:]
    return json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]


class TestCurlUrlMetadata(unittest.TestCase):

    def test_without_metadata_channel_is_unknown_and_hsts_skipped(self):
        payload = run(HEADERS)
        self.assertIn(payload["inputs"][0].get("scheme"), (None, "unknown"),
                      "没有 URL 元数据时不许猜通道")
        self.assertEqual(payload["inputs"][0]["coverage"].get("header.missing-hsts"), "skipped",
                         "通道未知时 HSTS 规则应记 skipped（不是 clean）")

    def test_with_metadata_channel_is_https_and_hsts_is_evaluated(self):
        payload = run(HEADERS + "# curl_url: https://example.com/path?q=1" + chr(10))
        self.assertEqual(payload["inputs"][0].get("scheme"), "https")
        self.assertEqual(payload["inputs"][0]["coverage"].get("header.missing-hsts"), "clean",
                         "通道已知且响应带 STS 头时，这条应记 clean（真的看过了）")

    def test_http_metadata_makes_hsts_skipped_but_for_the_right_reason(self):
        payload = run(HEADERS + "# curl_url: http://example.com/" + chr(10))
        self.assertEqual(payload["inputs"][0].get("scheme"), "http")
        self.assertEqual(payload["inputs"][0]["coverage"].get("header.missing-hsts"),
                         "not-applicable",
                         "明文通道上 HSTS 本来就不适用（不是 skipped）")

    def test_filename_is_not_used_as_a_hint(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "https_example_com.raw"     # 文件名带 https
            path.write_text(HEADERS, encoding="utf-8", newline="")
            proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                                   "--no-timestamp"], cwd=str(PROJECT_ROOT),
                                  capture_output=True, text=True)
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        self.assertIn(payload["inputs"][0].get("scheme"), (None, "unknown"),
                      "文件名不是证据：不许从名字猜通道")


if __name__ == "__main__":
    unittest.main()
