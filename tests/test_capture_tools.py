"""三个真实抓包脚本的冒烟用例（不起网络）。

守的是什么：这三个脚本是 473 份真实语料的**唯一来源**。它们一旦坏掉，
下一次扩量就会悄悄产出畸形语料，而语料的毛病往往要到解析阶段才暴露
（N11 就是这么踩出来的：抓包没问题，是格式识别误判）。

所以这里只钉最少但最要命的三件事：

1. **能被导入**——语法/依赖坏了，跑 `--help` 就崩，别等到抓了 100 份才发现
2. **`--help` 退出码为 0**——argparse 定义坏掉（重复参数、缺默认值）会在这里露馅
3. **目标清单解析与请求构造正确**——`name|url|METHOD|body|ctype` 五段式必须能解析出
   方法、正文、content-type，且构造出的字节里 `Content-Length` 与正文长度一致
   （这条一旦错，服务端会回 400 或不回，抓到的就是垃圾）

不测网络：抓包结果依赖外部站点，放进用例只会变成 flaky。
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

CRLF = chr(13) + chr(10)


def _import(name):
    return __import__(name)


class TestScriptsImportable(unittest.TestCase):
    def test_all_three_import(self):
        for name in ("capture_direct", "capture_burp", "capture_zap"):
            with self.subTest(script=name):
                mod = _import(name)
                self.assertTrue(callable(mod.main), f"{name}.main 不是可调用对象")

    def test_help_exits_zero(self):
        for name in ("capture_direct", "capture_burp", "capture_zap"):
            with self.subTest(script=name):
                proc = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "tools" / f"{name}.py"), "--help"],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc.returncode, 0,
                                 f"{name} --help 退出码 {proc.returncode}：{proc.stderr[:200]}")
                self.assertIn("--targets", proc.stdout, f"{name} --help 里没有 --targets")


class TestTargetParsing(unittest.TestCase):
    TARGETS = CRLF.join([
        "# 注释行应被忽略",
        "plain-get|https://example.com/a?x=1|GET",
        "with-body|https://example.com/b|POST|{\"k\":\"v\"}|application/json",
    ]) + CRLF

    def _write(self):
        import tempfile
        fd = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8", newline="")
        fd.write(self.TARGETS)
        fd.close()
        return Path(fd.name)

    def test_direct_and_burp_parse_five_columns(self):
        path = self._write()
        try:
            for name in ("capture_direct", "capture_burp"):
                with self.subTest(script=name):
                    mod = _import(name)
                    targets = {t["name"]: t for t in mod.parse_targets(path)}
                    self.assertEqual(set(targets), {"plain-get", "with-body"})
                    self.assertEqual(targets["with-body"]["method"], "POST")
                    self.assertEqual(targets["with-body"]["body"], b'{"k":"v"}')
                    self.assertEqual(targets["with-body"]["ctype"], "application/json")
                    self.assertEqual(targets["plain-get"]["body"], b"")
        finally:
            path.unlink(missing_ok=True)

    def test_zap_parses_same_format(self):
        path = self._write()
        try:
            mod = _import("capture_zap")
            targets = {t["name"]: t for t in mod.parse_targets(path)}
            self.assertEqual(set(targets), {"plain-get", "with-body"})
            self.assertEqual(targets["with-body"]["method"], "POST")
        finally:
            path.unlink(missing_ok=True)


class TestRequestConstruction(unittest.TestCase):
    def test_content_length_matches_body(self):
        body = b'{"k":"v"}'
        for name in ("capture_direct", "capture_burp"):
            with self.subTest(script=name):
                mod = _import(name)
                target = {"name": "t", "url": "https://example.com/b?q=1",
                          "method": "POST", "body": body, "ctype": "application/json"}
                raw = mod.build_request(target)
                head, _, payload = raw.partition((CRLF + CRLF).encode())
                self.assertEqual(payload, body)
                self.assertIn(f"Content-Length: {len(body)}".encode(), head)
                self.assertIn(b"Content-Type: application/json", head)
                # 请求行必须是 origin-form + HTTP/1.1（不能把 netloc 写进去）
                self.assertTrue(head.startswith(b"POST /b?q=1 HTTP/1.1"), head[:40])

    def test_host_header_present(self):
        for name in ("capture_direct", "capture_burp"):
            with self.subTest(script=name):
                mod = _import(name)
                target = {"name": "t", "url": "https://example.com/", "method": "GET",
                          "body": b"", "ctype": ""}
                raw = mod.build_request(target)
                self.assertIn(b"Host: example.com", raw)


if __name__ == "__main__":
    unittest.main()
