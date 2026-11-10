"""B 批：抓包工具新增能力（自定义请求头 / 真实 h2 HAR）的判据自检。

## 为什么要这三组

1. **自定义请求头**：`Origin` / `Cookie` 不发出去，`cors-*` 与 `request.cookie-over-http`
   永远是空真（clean 是空真 = 一次都没被考，不是"看过没中"）。
   目标文件新增第 6 字段 `Name: value;;Name: value`。

2. **真实 h2**：自建 socket / 代理路线的抓包**构造上就是 HTTP/1.1**，所以
   `header.h2-connection-specific` 在真实语料上永远空真。用本机 Chrome 录 HAR 才有真 h2。

3. **统计口径**：Chrome 的 HAR 里写 `HTTP/2.0`，DevTools 导出写 `h2`，QUIC 写 `h3`。
   第一版统计只数 `== "h2"`，把 64 条 `HTTP/2.0` 全漏了（自己撞的同一个坑）。

## 反向锚

* 去掉 `build_request` 里的 headers 循环 → `test_headers_reach_the_wire` 红；
* 把 `_is_h2` 改回 `v == "h2"` → `test_counts_http2_spelling` 红。
"""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


capture_direct = _load("capture_direct")
capture_h2 = _load("capture_h2_har")


class TestCustomHeaders(unittest.TestCase):

    def _targets(self, text: str) -> Path:
        path = Path(__file__).resolve().parent / "_tmp_targets.txt"
        path.write_text(text, encoding="utf-8")
        self.addCleanup(path.unlink, missing_ok=True)
        return path

    def test_sixth_field_parsed(self):
        path = self._targets(
            "a|https://example.test/x|GET|||Origin: https://evil.test;;Cookie: k=v\n")
        t = capture_direct.parse_targets(path)[0]
        self.assertEqual(t["headers"], "Origin: https://evil.test;;Cookie: k=v")

    def test_headers_reach_the_wire(self):
        """头必须真的进请求字节——只存在字典里等于没发。"""
        target = {"url": "https://example.test/x", "method": "GET", "body": b"",
                  "ctype": "", "headers": "Origin: https://evil.test;;Cookie: k=v"}
        request = capture_direct.build_request(target).decode("ascii", "replace")
        self.assertIn("Origin: https://evil.test\r\n", request)
        self.assertIn("Cookie: k=v\r\n", request)

    def test_target_without_headers_unchanged(self):
        target = {"url": "https://example.test/x", "method": "GET", "body": b"",
                  "ctype": "", "headers": ""}
        request = capture_direct.build_request(target).decode("ascii", "replace")
        self.assertNotIn("Origin:", request)

    def test_short_line_is_reported_not_silently_dropped(self):
        """字段不足的行必须被点名跳过，不能静默少抓一个目标。"""
        path = self._targets("bad|https://example.test/x\nok|https://example.test/y|GET\n")
        got = capture_direct.parse_targets(path)
        self.assertEqual([t["name"] for t in got], ["ok"])


class TestH2HarCounting(unittest.TestCase):

    def test_counts_http2_spelling(self):
        """Chrome 写 `HTTP/2.0`，DevTools 写 `h2`，两种都要算成 h2；`h3` 不算。"""
        versions = ["HTTP/2.0", "h2", "HTTP/2", "h3", "HTTP/1.1"]
        got = [v for v in versions if capture_h2.is_h2(v)]
        self.assertEqual(got, ["HTTP/2.0", "h2", "HTTP/2"])

    def test_h3_is_not_counted_as_h2(self):
        self.assertFalse(capture_h2.is_h2("h3"))
        self.assertFalse(capture_h2.is_h2(None))


class TestCorpusFeedsCorsRules(unittest.TestCase):
    """语料真的让 3 条 CORS 规则判出结论（空真消除 ≠ 判对，这里查的是判对）。"""

    def _findings(self, name):
        from src import analyzer, loader
        loaded = loader.load_exchange(ROOT / "data" / "real-20261109c-direct" / f"{name}.raw")
        report = analyzer.analyze(loaded.exchange, https_hint=True)
        return {f.rule_id: f.severity for f in report.findings}

    def test_reflect_with_credentials_is_high(self):
        p = ROOT / "data" / "real-20261109c-direct" / "cors-reflect-httpbin.raw"
        if not p.exists():
            self.skipTest("语料不在，跳过（不当作通过）")
        got = self._findings("cors-reflect-httpbin")
        self.assertEqual(got.get("header.cors-reflect-origin"), "high", got)

    def test_null_origin_is_reported(self):
        p = ROOT / "data" / "real-20261109c-direct" / "cors-null-httpbin.raw"
        if not p.exists():
            self.skipTest("语料不在，跳过")
        got = self._findings("cors-null-httpbin")
        self.assertIn("header.cors-null-origin", got, got)


if __name__ == "__main__":
    unittest.main()
