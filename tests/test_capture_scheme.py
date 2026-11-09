"""抓包必须自带传输方式（scheme），否则整族 header 规则永远判不了。

## 这条守的是什么

`loader.detect_scheme` 判传输方式只认三种证据：

    · 请求目标里的绝对 URI（`GET https://host/ HTTP/1.1`）
    · `Host: host:443`（带端口的 Host 头）
    · 元数据行 `# curl_url: https://host/`（`src/loader.py` 的前缀正则）

三者都没有 → `scheme=None` → `report._hint_for(auto)` 返回 `None` →
`analyzer` 里 `header.missing-hsts` / `header.missing-corp` 这一族**整族 skipped**。

**这条真被踩过两次**：

    2026-11-08 新增的 112 份抓包 —— 只有 origin-form + 裸 Host，HSTS 一条都判不了
    现存 `data/real/*.raw` 12 份 —— 同样问题；只有 `.curl` / `.har` 那 13 份能判

## 为什么选元数据行，而不是 Host 带端口

两种写法都能让 scheme 判得出来，但**只有元数据行不改变线上实际发出的请求**：

    Host: host:443   合法（RFC 7230 允许），但默认端口通常省略，
                     个别严格 vhost / CDN 会回 400/421 或换内容；
                     而且 Burp / ZAP 导出的请求块普遍省略默认端口，
                     写成带端口会让三条路线的 request_bytes 天生对不上。

    # curl_url: …    只是文件里的一行元数据，线上请求一字不变，
                     同时留下"这份抓包来自哪个 URL"，反而补上了出处。

（历史备注：第一版修法用的是 Host 带端口，1 BOT 复核时指出元数据行方案更省事，
实测 `loader` 认这一行 —— 于是改成现在这样。两条路都留了对照用例，谁改回去都会红。）
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRLF = chr(13) + chr(10)


def _cap():
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tools"))
    import capture_real  # noqa: WPS433

    return capture_real


def _target(**kw):
    cap = _cap()
    base = dict(name="t", url="https://example.com/path?q=1", method="GET",
                host="example.com", port=443, path="/path?q=1", tls=True)
    base.update(kw)
    return cap.Target(**base)


def _ok_response() -> bytes:
    lines = [
        "HTTP/1.1 200 OK",
        "Content-Type: text/html",
        "Content-Length: 0",
    ]
    return (CRLF.join(lines) + CRLF + CRLF).encode("ascii")


def _load(blob: bytes):
    sys.path.insert(0, str(ROOT))
    import src.loader as loader  # noqa: WPS433

    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "sample.raw"
        f.write_bytes(blob)
        return loader.load_exchange(str(f))


class TestCaptureDeclaresScheme(unittest.TestCase):
    def test_metadata_line_declares_url(self):
        """抓包首行必须是 `# curl_url: <完整 URL>` —— 这是 scheme 的显式凭据。"""
        head_lines = _cap().build_request_bytes(_target()).decode("ascii").split(CRLF)
        self.assertTrue(
            head_lines[0].startswith("# curl_url: https://example.com/path?q=1"),
            f"首行不是元数据行：{head_lines[0]!r}")

    def test_host_keeps_standard_form_without_default_port(self):
        """Host 不许带 `:443`：默认端口通常省略，带上会让 vhost 行为与代理对账失真。"""
        head_lines = _cap().build_request_bytes(_target()).decode("ascii").split(CRLF)
        self.assertIn("Host: example.com", head_lines)
        self.assertFalse(
            any(line.startswith("Host: ") and line.endswith(":443") for line in head_lines),
            f"Host 不该带默认端口：{[l for l in head_lines if l.startswith('Host')]!r}")

    def test_non_default_port_declared_in_metadata_not_host(self):
        """非默认端口写在 URL 里，Host 仍按标准写法。"""
        head_lines = _cap().build_request_bytes(
            _target(url="https://example.com:8443/x", port=8443, path="/x")
        ).decode("ascii").split(CRLF)
        self.assertIn("# curl_url: https://example.com:8443/x", head_lines[0])
        self.assertIn("Host: example.com", head_lines)

    def test_assembled_capture_is_judged_https_by_loader(self):
        """端到端：装配出的抓包喂给 loader，scheme 必须判得出 https，且仍是 1 个事务。"""
        sys.path.insert(0, str(ROOT))
        import src.report as report_mod  # noqa: WPS433

        loaded = _load(_cap().build_request_bytes(_target()) + _ok_response())
        self.assertEqual(loaded.scheme, "https",
                         "loader 没能判出 https —— 元数据行没被识别")
        self.assertIs(report_mod._hint_for(loaded, "auto"), True)
        self.assertEqual(len(loaded.exchange.transactions), 1,
                         "元数据行不该被当成额外事务")

    def test_hsts_rule_is_not_skipped_once_scheme_known(self):
        """scheme 判得出来时，`header.missing-hsts` 必须真的执行（响应无该头 → hit）。"""
        sys.path.insert(0, str(ROOT))
        import src.analyzer as analyzer  # noqa: WPS433
        import src.report as report_mod  # noqa: WPS433

        loaded = _load(_cap().build_request_bytes(_target()) + _ok_response())
        rep = analyzer.analyze(loaded.exchange,
                               https_hint=report_mod._hint_for(loaded, "auto"))
        self.assertEqual(rep.coverage.get("header.missing-hsts"), "hit",
                         "响应没有 Strict-Transport-Security，scheme 已知时应为 hit")

    def test_known_scheme_changes_verdict_vs_no_scheme(self):
        """对照：同一份响应去掉元数据行后，HSTS 必须回落到 skipped。

        没有这条对照，"修复有效"就只是单侧断言 —— 分不清是元数据行起了作用，
        还是别的什么地方碰巧让它变成 hit。
        """
        sys.path.insert(0, str(ROOT))
        import src.analyzer as analyzer  # noqa: WPS433
        import src.report as report_mod  # noqa: WPS433

        request_lines = _cap().build_request_bytes(_target()).decode("ascii").split(CRLF)
        without_meta = CRLF.join(line for line in request_lines if not line.startswith("#"))
        loaded = _load(without_meta.encode("ascii") + _ok_response())
        self.assertIsNone(loaded.scheme, "去掉元数据行后不该还能判出 scheme")
        rep = analyzer.analyze(loaded.exchange,
                               https_hint=report_mod._hint_for(loaded, "auto"))
        self.assertEqual(rep.coverage.get("header.missing-hsts"), "skipped",
                         "无 scheme 时 HSTS 应为 skipped（未判断 ≠ 通过）")


if __name__ == "__main__":
    unittest.main()
