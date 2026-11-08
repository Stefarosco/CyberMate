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
    """运行时用例条数 —— 与门禁打印的 `Ran N tests` 同一口径。

    历史：这里原本用 AST 数静态 `test_` 函数（2357），而门禁跑出来是 2366——
    差的那 9 条来自 subTest/动态生成，静态计数看不见。
    **对外声明必须用运行时口径**，否则页面上的数字永远比门禁小一截。
    """
    import unittest

    suite = unittest.TestLoader().discover(str(PROJECT_ROOT / "tests"))
    return suite.countTestCases()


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

    def test_test_count_claim_is_current(self):
        """页面上的测试数必须与现算一致。

        N4 之后页面数字由 `tools/gen_doc_numbers.py` 生成（`<!-- AUTO:tests -->`），
        所以接受两种形态：精确数（必须完全相等）、取整声明 `N+`（落在 [N, N+100)）。
        精确数比取整更强，守卫不该把升级判成错。
        """
        text = site_text()
        exact = re.search(r"<!-- AUTO:tests -->\s*(\d+)\s*<!-- /AUTO:tests -->", text)
        if exact:
            self.assertEqual(int(exact.group(1)), counted_tests(),
                             "AUTO:tests 块的数字与现算不符（跑 gen_doc_numbers.py --write）")
            return
        match = re.search(r"(\d+)\+\s*</span>\s*条自动化测试", text)
        self.assertIsNotNone(match, "站点页既没有 AUTO:tests 块，也没有「N+ 条自动化测试」")
        claimed = int(match.group(1))
        actual = counted_tests()
        self.assertGreaterEqual(actual, claimed, f"页面写 {claimed}+，实际只有 {actual}")
        self.assertLess(actual, claimed + 100,
                        f"页面写 {claimed}+，实际已有 {actual} —— 该改成 {actual // 100 * 100}+")

    def test_test_count_line_does_not_repeat_a_second_number(self):
        """同一句里不许再出现第二个「测试数」。

        原来写的是「2000+ 条自动化测试（…不是对你的抓包做了 1900 项检查）」——
        tag 涨到 2000+ 之后括号里的 1900 没跟着改，同一行两个数互相打脸。
        修法不是"把 1900 改成 2000"（下次还得再改一次），而是**括号里不放数字**：
        那句话的用途是打消误解，不是提供精确数字。

        判据只锁这一句：tag 之后不许再出现三位以上的数字。
        """
        text = site_text()
        match = re.search(r"(\d+)\+\s*</span>\s*条自动化测试([^\n]*)", text)
        if match is not None:
            tail = match.group(2)
        else:
            # N4：生成器写的是精确数（AUTO:tests 块），不是 `N+`
            alt = re.search(r"<!-- /AUTO:tests -->\s*</span>\s*条自动化测试([^\n]*)", text)
            self.assertIsNotNone(alt, "站点页找不到测试数那一句")
            tail = alt.group(1)
        leftovers = re.findall(r"\d{3,}", tail)
        self.assertEqual(leftovers, [],
                         f"这句话的括号里又出现数字 {leftovers}——它会和 tag 那个数打架，"
                         f"且没有任何守卫会跟着更新它")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
