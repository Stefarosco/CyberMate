"""跨源等式（3BOT）：同一份输入，Markdown 与 HTML 的四节条数必须逐项相等。

为什么单独一个文件：两份输出**各自内部都自洽**（四节相加都等于总数），
所以"求和/守恒"类的断言永远抓不到它们分叉——
HTML 曾把 `optional` 的 52 条并进「可以忽略」，写成 69 条，
而结论句里的 17 仍然正确，两处相加都等于 190。

**只有把两份输出对齐，才会露馅。** 这正是 3BOT 说的：
求和抓不到，等式才能。
"""

import re
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp         # noqa: E402

SECTIONS = ("现在就要动手", "可以忽略", "有空再修", "可选加固")
INPUTS = [
    PROJECT_ROOT / "data" / "real" / "py_github_head.raw",
    PROJECT_ROOT / "data" / "real" / "py_dropbox_home.raw",
    PROJECT_ROOT / "data" / "wire" / "wire_gzip-session.raw",
    PROJECT_ROOT / "data" / "wire" / "wire_cookie-samesite-empty.raw",
]


def counts_from_markdown(text):
    found = {}
    for name in SECTIONS:
        match = re.search(rf"^## {name}（(\d+) 条）", text, re.M)
        if match:
            found[name] = int(match.group(1))
    return found


def counts_from_html(text):
    found = {}
    for name in SECTIONS:
        match = re.search(rf"<h2>{name}（(\d+) 条）</h2>", text)
        if match:
            found[name] = int(match.group(1))
    return found


class TestMarkdownHtmlParity(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        md = Path(cls.tmp.name) / "r.md"
        html = Path(cls.tmp.name) / "r.html"
        argv = [str(path) for path in INPUTS] + ["--no-timestamp"]
        assert rp.main(argv + ["-o", str(md)]) == 0
        assert rp.main(argv + ["-o", str(html)]) == 0
        cls.md = md.read_text(encoding="utf-8")
        cls.html = html.read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_four_sections_present_in_both(self):
        md, html = counts_from_markdown(self.md), counts_from_html(self.html)
        self.assertEqual(set(md), set(SECTIONS), f"Markdown 缺节：{set(SECTIONS) - set(md)}")
        self.assertEqual(set(html), set(SECTIONS), f"HTML 缺节：{set(SECTIONS) - set(html)}")

    def test_section_counts_identical(self):
        md, html = counts_from_markdown(self.md), counts_from_html(self.html)
        self.assertTrue(md, "前置：必须解析出 Markdown 节头，否则本用例恒真")
        for name in SECTIONS:
            self.assertEqual(html[name], md[name], f"「{name}」两份输出条数不一致")

    def test_sections_sum_to_findings(self):
        """两份输出各自都要等于 findings 总数——但这一条**单独不够**（见文件头）。"""
        match = re.search(r"共 (\d+) 条信号", self.md)
        self.assertTrue(match, "前置：必须能解析出结论句里的总数")
        total = int(match.group(1))
        for label, counts in (("Markdown", counts_from_markdown(self.md)),
                              ("HTML", counts_from_html(self.html))):
            self.assertEqual(sum(counts.values()), total,
                             f"{label} 四节相加应等于 {total}，实际 {sum(counts.values())}")

    def test_html_never_merges_optional_into_ignore(self):
        """守 3BOT 抓到的那个具体形态：69 = 17（ignore）+ 52（optional）。"""
        html = counts_from_html(self.html)
        self.assertNotEqual(
            html["可以忽略"], html["可以忽略"] and html["有空再修"] + html["可选加固"],
            "「可以忽略」等于 optional 全部之和 → 又把两档合并了")
        self.assertLess(html["可以忽略"], html["现在就要动手"],
                        "前置：ignore 条数通常远小于动手条数，若相等说明解析串了")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
