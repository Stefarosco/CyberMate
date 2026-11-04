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
    """数 PDF 页数：`/Type /Page` 出现次数减去 `/Type /Pages`。

    **这只在"未压缩明文对象"的 PDF 上成立**（Chrome --print-to-pdf 就是这种）；
    若生成器改用对象流（/ObjStm）或写成 `/Type/Page` 无空格，计数会变 0——
    那时必须让它**响亮失败**，不能为了变绿改成 `>= 0`（那就成了永真判据）。
    """
    data = path.read_bytes()
    pages = data.count(b"/Type /Page") - data.count(b"/Type /Pages")
    assert pages > 0, (
        f"{path.name}: 按明文对象数出 0 页——PDF 可能已被压缩/换格式；"
        "此时应修正计数方式，而不是放宽判据")
    return pages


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

class TestPublishArtifactHasNoPrivateContact(unittest.TestCase):
    """3BOT：线上页曾出现真实邮箱、仓库是占位符——两边漂移，且发布件会被搜索引擎抓。

    规则：**发布件里不允许出现任何真实邮箱**。联系方式指向主页即可。
    这条守住的是"发布动作不靠手工替换"。
    """

    EMAIL = re.compile(r"[\w.\-+]+@[\w\-]+\.[\w.\-]+")

    def test_no_real_email_in_published_page(self):
        index = SITE / "index.html"
        self.assertTrue(index.exists(), "缺少 docs/site/index.html")
        found = [m for m in self.EMAIL.findall(index.read_text(encoding="utf-8"))
                 if not m.endswith("example.com")]
        self.assertEqual(found, [], f"发布件里出现真实邮箱：{found}")

    def test_publish_script_checks_before_copying(self):
        """发布脚本必须先检查再复制——检查失败就不该产生发布件。"""
        script = PROJECT_ROOT / "tools" / "publish_site.py"
        self.assertTrue(script.exists(), "缺少 tools/publish_site.py")
        text = script.read_text(encoding="utf-8")
        self.assertIn("def check", text)
        # 1.6.0：copy2 现在出现在 sync()（同步源→站点）与 --out 复制两处，
        # 所以判据改成"main() 里先 check 再动文件"——按调用点比，不按全文件首现比。
        main_body = text[text.index("def main("):]
        self.assertLess(main_body.index("problems = check()"), main_body.index("shutil.copy2"),
                        "必须先 check 再 copy，否则会把有问题的文件复制出去")
