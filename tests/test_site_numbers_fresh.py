"""站点页上的数字必须与当前产物一致。

站点首页是手写的（不是自动生成），所以它最容易落后：3.0 时期就出现过
"页面写 3 份 35 条、实际 2 份 22 条，而两边互相印证所以测试全绿"。

三条数字在客户面前就是承诺：
1. 样例的结论句（几份报文、几条信号、几条要立刻处理）；
2. 样例 PDF 的页数；
3. "N+ 条自动化测试"。

判据一律用**现算**，不读任何缓存文件。
"""

import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

INDEX = PROJECT_ROOT / "docs" / "site" / "index.html"
PDF = PROJECT_ROOT / "docs" / "site" / "样例交付件.pdf"
SAMPLE_INPUTS = ("data/real/py_github_head.raw", "data/real/py_dropbox_home.raw")


def site_text() -> str:
    return INDEX.read_text(encoding="utf-8")


def live_sample_headline() -> str:
    out = subprocess.run([sys.executable, "-m", "src.report", *SAMPLE_INPUTS,
                          "--redact", "--no-timestamp"],
                         cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert out.returncode == 0, out.stderr[-300:]
    for line in out.stdout.splitlines():
        match = re.search(r"(\d+) 份报文共 (\d+) 条信号：(\d+) 条要立刻处理、(\d+) 条尽快修", line)
        if match:
            return match.group(0)
    raise AssertionError("现跑的样例报告里找不到结论句")


def pdf_pages() -> int:
    data = PDF.read_bytes()
    return len(re.findall(rb"/Type\s*/Page[^s]", data))


def counted_tests() -> int:
    total = 0
    for path in (PROJECT_ROOT / "tests").glob("test_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                total += 1
    return total


class TestSiteNumbersAreFresh(unittest.TestCase):

    def test_sample_headline_matches_live_output(self):
        expected = live_sample_headline()
        self.assertIn(expected, site_text(),
                      f"站点首页的样例结论句过期，现算的是：{expected}")

    def test_pdf_page_count_matches_site_claim(self):
        pages = pdf_pages()
        self.assertGreater(pages, 0, "PDF 页数启发式数出 0 页（先确认样例 PDF 未压缩）")
        claims = {int(n) for n in re.findall(r"(\d+) 页", site_text())}
        self.assertIn(pages, claims,
                      f"站点页写的是 {claims} 页，实际 PDF 是 {pages} 页")

    def test_test_count_claim_bracket_is_current(self):
        """页面写 "N+ 条测试" 时，N 必须落在 [N, N+100) 之间——跨档就得改页面。"""
        match = re.search(r"(\d+)\+\s*</span>\s*条自动化测试", site_text())
        self.assertIsNotNone(match, "站点页找不到「N+ 条自动化测试」这句话")
        claimed = int(match.group(1))
        actual = counted_tests()
        self.assertGreaterEqual(actual, claimed, f"页面写 {claimed}+，实际只有 {actual}")
        self.assertLess(actual, claimed + 100,
                        f"页面写 {claimed}+，实际已有 {actual} —— 该改成 {actual // 100 * 100}+")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
