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

    def test_meta_on_first_line_is_accepted(self):
        """2 BOT 黑盒：把 `# curl_url:` 放到**首行**时整份输入会被判「无法识别格式」。

        标记是我们让用户写的，位置却把格式识别搞崩 —— 这是产品缺陷，不是用户的错。
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "first_line.raw"
            path.write_text("# curl_url: https://example.com/" + chr(10) + HEADERS,
                            encoding="utf-8", newline="")
            proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                                   "--no-timestamp"], cwd=str(PROJECT_ROOT),
                                  capture_output=True, text=True)
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        self.assertEqual(payload["summary"]["failed"], 0,
                         "首行元数据把输入搞坏了：" + (proc.stderr or "")[-160:])
        self.assertEqual(payload["inputs"][0].get("scheme"), "https")

    def test_meta_only_file_says_what_is_missing(self):
        """只有元数据行、没有报文正文时，报错要说清"缺正文"，而不是"格式不支持"。"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "only_meta.raw"
            path.write_text("# curl_url: https://example.com/" + chr(10), encoding="utf-8", newline="")
            proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                                   "--no-timestamp"], cwd=str(PROJECT_ROOT),
                                  capture_output=True, text=True)
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        self.assertEqual(payload["summary"]["failed"], 1)
        # 报错必须点名"缺正文"，别让用户以为自己的导出格式不被支持
        from src import loader
        with self.assertRaises(loader.UnknownFormatError) as ctx:
            loader.detect_format(b"# curl_url: https://example.com/" + bytes([10]))
        self.assertIn("正文", str(ctx.exception))


    def test_meta_without_hash_is_named(self):
        """2 BOT：照手册抄成 `curl_url:`（漏了 `#`）时，报错要点名这个错，不是笼统"格式不支持"。"""
        from src import loader
        data = b"curl_url: https://example.com/" + bytes([10]) + b"HTTP/1.1 200 OK" + bytes([13, 10, 13, 10])
        with self.assertRaises(loader.UnknownFormatError) as ctx:
            loader.detect_format(data)
        self.assertIn("缺少开头的 `#`", str(ctx.exception))

    # ---------------- P4-5c：空输入与「只有元数据」是两种错 ----------------
    # 修前两者共用一句「只有 `# curl_url:` 元数据行、没有报文正文」，
    # 对 0 字节文件会把排查方向指反（该查"为什么是空的"，却被要求"把报文一起放进来"）。

    def test_empty_file_says_it_is_empty_not_meta_only(self):
        """0 字节文件必须报「空」，不得报「只有元数据行」。"""
        from src import loader
        with self.assertRaises(loader.UnknownFormatError) as ctx:
            loader.detect_format(b"")
        msg = str(ctx.exception)
        self.assertIn("空的", msg)
        self.assertNotIn("只有 `# curl_url:`", msg,
                         f"0 字节文件仍被报成「只有元数据行」，排查方向会被指反：{msg}")

    def test_whitespace_only_file_says_it_is_empty(self):
        """只有空白（空格/换行/制表符）的文件同样算空，且不指向元数据行。"""
        from src import loader
        for data in (b"   ", bytes([13, 10, 13, 10]), b" " + bytes([9]) + bytes([10])):
            with self.assertRaises(loader.UnknownFormatError) as ctx:
                loader.detect_format(data)
            msg = str(ctx.exception)
            self.assertIn("空的", msg, f"{data!r} 应报空")
            self.assertNotIn("只有 `# curl_url:`", msg)

    def test_bom_only_file_says_it_is_empty(self):
        """只有 UTF-8 BOM 的文件也算空（BOM 被剥掉后无正文）。"""
        from src import loader
        with self.assertRaises(loader.UnknownFormatError) as ctx:
            loader.detect_format(b"\xef\xbb\xbf")
        self.assertIn("空的", str(ctx.exception))

    def test_meta_only_still_says_meta_only(self):
        """反向锚：真的只有元数据行时，必须仍报「只有元数据行」——不能一刀切成「空」。"""
        from src import loader
        data = b"# curl_url: https://example.com/" + bytes([10])
        with self.assertRaises(loader.UnknownFormatError) as ctx:
            loader.detect_format(data)
        msg = str(ctx.exception)
        self.assertIn("只有 `# curl_url:`", msg, f"真·只有元数据行时改错了：{msg}")
        self.assertNotIn("空的", msg)

    def test_non_empty_garbage_is_not_reported_as_empty(self):
        """反向锚：有内容但不认识时，仍报「无法识别格式」，不得被空输入分支吞掉。"""
        from src import loader
        with self.assertRaises(loader.UnknownFormatError) as ctx:
            loader.detect_format(b"garbage no request line" + bytes([10]))
        msg = str(ctx.exception)
        self.assertNotIn("空的", msg)
        self.assertIn("无法识别输入格式", msg)


if __name__ == "__main__":
    unittest.main()
