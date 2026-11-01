"""对外交付物的一致性：站点页说的数字必须和它链接的那份 PDF 一致。

3BOT 的原话是这条断言存在的理由：

> 对外发布最怕的不是"少一条 finding"，是"对方一算就发现你两处数字不一样"。

所以这里不查"数字对不对"（那是别人的活），只查**同一批数字在不同文件里是不是同一个**：

1. 站点页引用的结论句 == 样例报告 HTML 的结论句；
2. 站点页声明的页数 == 样例 PDF 的真实页数；
3. 站点页引用的份数 == 样例报告 HTML 的输入份数。
"""

import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SITE = PROJECT_ROOT / "docs" / "site"
INDEX = SITE / "index.html"
SAMPLE_HTML = SITE / "样例交付件.html"
SAMPLE_PDF = SITE / "样例交付件.pdf"

HEADLINE = re.compile(r"(\d+) 份报文共 (\d+) 条信号：(.+?)。", re.S)


def headline_of(text):
    # 站点页把结论句折成两行（pre 里换行），所以先压掉空白再匹配
    match = HEADLINE.search(re.sub(r"\s+", " ", text))
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), match.group(3)


def pdf_pages(path):
    data = path.read_bytes()
    return data.count(b"/Type /Page") - data.count(b"/Type /Pages")


class TestSiteMatchesItsSample(unittest.TestCase):

    def setUp(self):
        self.assertTrue(INDEX.exists(), f"缺少站点页：{INDEX}")
        self.assertTrue(SAMPLE_HTML.exists(), f"缺少样例报告：{SAMPLE_HTML}")
        self.assertTrue(SAMPLE_PDF.exists(), f"缺少样例 PDF：{SAMPLE_PDF}")

    def test_headline_numbers_identical(self):
        index = headline_of(INDEX.read_text(encoding="utf-8"))
        sample = headline_of(SAMPLE_HTML.read_text(encoding="utf-8"))
        self.assertIsNotNone(sample, "前置：样例报告里必须能解析出结论句")
        self.assertIsNotNone(index, "站点页必须引用与样例同一句结论（否则客户没法核对）")
        self.assertEqual(index[0], sample[0], "份数不一致")
        self.assertEqual(index[1], sample[1], "信号总数不一致")
        # 站点页在 pre 里折行，比较前把空白压掉（只比数字与措辞）
        norm = lambda s: re.sub(r"\s+", "", s)
        self.assertEqual(norm(index[2]), norm(sample[2]), "五个分项不一致")

    def test_declared_page_count_matches_pdf(self):
        text = INDEX.read_text(encoding="utf-8")
        match = re.search(r"本样例 (\d+) 页", text)
        self.assertIsNotNone(match, "站点页必须写明样例的真实页数（不要写区间）")
        self.assertEqual(int(match.group(1)), pdf_pages(SAMPLE_PDF),
                         "页数与 PDF 实际页数不一致——客户一打开就会发现")

    def test_no_vague_page_range(self):
        text = INDEX.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"\d+\s*[–-]\s*\d+\s*页",
                            "不要写「10–20 页」这类区间：样例是固定的一份 PDF，区间必然对不上")

    def test_sample_pdf_is_redacted(self):
        html = SAMPLE_HTML.read_text(encoding="utf-8")
        self.assertIn("REDACTED", html,
                      "样例 PDF 必须用 --redact 出：它要公开发布，不能带真实 Cookie 值")
        self.assertIn("Path=/", html, "遮罩只遮值，属性必须保留")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()

class TestCommittedArtifactsAreRedacted(unittest.TestCase):
    """仓库里任何"给客户看"的 HTML 都必须已遮罩。

    3BOT：`test_sample_pdf_is_redacted` 只查样例那一份，管不到新加的试跑文件——
    **守卫的覆盖范围必须跟着新文件一起长，否则新文件天然在守卫之外。**

    这里用真实抓到的 cookie 值做反向锚：那个值原样出现在 docs 里，就说明没遮。
    """

    ARTIFACTS = (
        PROJECT_ROOT / "docs" / "样例交付件.html",
        PROJECT_ROOT / "docs" / "真实站点试跑.html",
    )
    # 抓取时真实出现过的 bing MUID 值；它不该出现在任何对外文件里
    REAL_VALUE = "1D61FD4E424068683630E54A43D96926"

    def test_every_artifact_redacted(self):
        for path in self.ARTIFACTS:
            self.assertTrue(path.exists(), f"缺少交付件：{path.name}")
            text = path.read_text(encoding="utf-8")
            self.assertIn("REDACTED", text, f"{path.name} 必须用 --redact 出")
            self.assertNotIn(self.REAL_VALUE, text,
                             f"{path.name} 里出现了真实 cookie 值，不能进仓库")

    def test_committed_pdf_has_html_twin(self):
        """每份 PDF 都要有同名 HTML 源件——PDF 是二进制，无法用文本断言核查遮罩。"""
        pdfs = sorted((PROJECT_ROOT / "docs").glob("*.pdf"))
        self.assertTrue(pdfs, "前置：docs 下应有 PDF")
        for pdf in pdfs:
            twin = pdf.with_suffix(".html")
            self.assertTrue(twin.exists(), f"{pdf.name} 缺少同名 HTML 源件（无法核查是否遮罩）")
