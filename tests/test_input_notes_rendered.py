"""适配器改写过输入时，报告必须把它说出来。

3BOT 的原话：

> 证据行仍写 `h2 200`（原始串）——**证据忠实、结论透明，但"改写输入"没说**。
> 这工具的卖点是"每条结论可回溯"，**改写输入却不说，是会被客户抓到的那类小事**。

具体到本项目的三种改写：
- 版本串归一（`h2` → `HTTP/2.0`，HAR 的常见写法）
- 宽松正文模式（声明长度与实际不符时降级不抛错）
- HAR 的 `queryString` 数组被忽略（query 一律取 URL 原文）

这些都在 `LoadedExchange.notes` 里，但**只存在于变量里就等于没告诉读者**。
"""

import re
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp         # noqa: E402

H2_HAR = PROJECT_ROOT / "data" / "formats" / "h2" / "wire_csp-two-headers.h2.har"


class TestInputNotesAreRendered(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        md = Path(cls.tmp.name) / "r.md"
        html = Path(cls.tmp.name) / "r.html"
        assert rp.main([str(H2_HAR), "--no-timestamp", "-o", str(md)]) == 0
        assert rp.main([str(H2_HAR), "--no-timestamp", "-o", str(html)]) == 0
        cls.md = md.read_text(encoding="utf-8")
        cls.html = html.read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_markdown_shows_version_rewrite(self):
        self.assertIn("输入注记", self.md, "Markdown 必须渲染输入注记")
        self.assertRegex(self.md, r"输入注记：.*h2.*HTTP/2\.0",
                         "版本串被归一过，报告必须写明")

    def test_html_shows_version_rewrite(self):
        self.assertIn("输入注记", self.html, "HTML 必须渲染输入注记")
        self.assertRegex(self.html, r"输入注记：.*h2.*HTTP/2\.0")

    def test_evidence_keeps_original_version_string(self):
        """反向锚：**证据行不许被改写**——改写的是"说明"，不是"证据"。"""
        self.assertIn("h2 ", self.md.replace("'h2'", ""),
                      "证据里应保留原始版本串 h2（否则就不是输入原文了）")

    def test_notes_only_exist_when_adapter_rewrote_something(self):
        """没有改写的输入不该冒出空注记行。"""
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "clean.md"
            sample = PROJECT_ROOT / "data" / "real" / "py_github_head.raw"
            self.assertEqual(rp.main([str(sample), "--no-timestamp", "-o", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
            # 只检查「- 输入注记：…」这种注记行本身；正文里提到"见输入注记"不算注记行
            # （第一版用 `"输入注记" in line` 做守卫，被新增的一句检查范围文案打成 IndexError）
            bad = [line for line in text.splitlines()
                   if line.strip().startswith("- 输入注记：")
                   and not line.split("输入注记：", 1)[1].strip()]
            self.assertEqual(bad, [], "不许出现空的注记行")

    def test_json_includes_notes(self):
        """3BOT：`notes` 曾是只写字段——JSON 也必须给，否则下游看不到"工具改写了什么"。"""
        import json
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "r.json"
            self.assertEqual(rp.main([str(H2_HAR), "--no-timestamp", "--format", "json",
                                      "-o", str(out)]), 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("inputs", payload, "JSON 必须有 inputs 数组")
            notes = payload["inputs"][0]["notes"]
            self.assertTrue(notes, "前置：该输入适配器确实产生了 note")
            self.assertTrue(any("HTTP/2.0" in note for note in notes),
                            f"notes 里应能看到版本串归一：{notes}")

    def test_every_input_with_notes_is_listed_in_json(self):
        """反向锚：有 note 的输入一条都不许漏（只给第一个不够）。"""
        import json
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "many.json"
            inputs = [H2_HAR, PROJECT_ROOT / "data" / "real" / "py_github_head.raw"]
            self.assertEqual(rp.main([str(p) for p in inputs] + ["--no-timestamp",
                                                                 "--format", "json",
                                                                 "-o", str(out)]), 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["inputs"]), len(inputs), "每个输入都要有一项")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
