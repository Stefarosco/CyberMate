# -*- coding: utf-8 -*-
"""Markdown 交付件里唯一出现 title 的地方是「规则清单」，它必须形态中立。

V2 核到代码级：md 的段落标题是 `#### rule_id`（一个段落按 (规则, severity) 分组，
一条标题底下可能挂多条 finding，逐条 title 放不进去），所以 `_RuleSpec.title`
是 md 里**唯一**能出现标题的地方——它对「头存在但无效」的形态就是假话。

两层分工：
- JSON 的逐条 title 保持精确（缺失 / 无效 / 显式关闭）；
- 静态 spec.title 只求「三种形态下都成立」。
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _md(headers, *, https=True) -> str:
    response = ["HTTP/1.1 200 OK", "Content-Type: text/html; charset=utf-8"]
    response += [f"{name}: {value}" for name, value in headers]
    text = ("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
            + "\r\n".join(response) + "\r\nContent-Length: 1\r\n\r\nx")
    with tempfile.TemporaryDirectory(prefix="cm-md-") as tmp:
        path = pathlib.Path(tmp) / "c.raw"
        path.write_bytes(("# curl_url: https://a.test/\n" + text).encode("utf-8"))
        cmd = [sys.executable, "-m", "src.report", str(path), "--no-timestamp"]
        if https:
            cmd += ["--https-hint", "yes"]
        proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        return proc.stdout


class TestMarkdownRuleTitlesAreFormNeutral(unittest.TestCase):

    def test_hsts_title_covers_all_three_forms(self):
        for headers in ([("X-Thing", "1")],
                        [("Strict-Transport-Security", "max-age=abc")],
                        [("Strict-Transport-Security", "max-age=0")]):
            with self.subTest(headers=headers):
                text = _md(headers)
                self.assertIn("HSTS 未声明或已失效", text,
                              "规则清单里的 HSTS 标题必须三态通用")
                self.assertNotIn("响应未声明 Strict-Transport-Security", text,
                                 "这句只对\"缺头\"成立，是假话")

    def test_coop_title_covers_declared_but_off(self):
        text = _md([("Cross-Origin-Opener-Policy", "unsafe-none")])
        self.assertIn("COOP 缺失或被显式关闭", text)
        self.assertNotIn("未声明 Cross-Origin-Opener-Policy", text,
                         "头就在包里，规则清单不许说\"未声明\"")

    def test_coep_title_covers_declared_but_off(self):
        text = _md([("Cross-Origin-Embedder-Policy", "unsafe-none")])
        self.assertIn("COEP 缺失或被显式关闭", text)
        self.assertNotIn("未声明 Cross-Origin-Embedder-Policy", text)

    def test_detail_heading_is_rule_id(self):
        """段落标题保持 `#### rule_id`：它是机器检索锚，不让中文标题破坏检索。"""
        text = _md([("Cross-Origin-Opener-Policy", "unsafe-none")])
        self.assertIn("#### `header.missing-coop`", text)


if __name__ == "__main__":
    unittest.main()
