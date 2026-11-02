"""报告必须自带"检查范围 / 不检查什么"。

客户拿到报告第一眼会问三件事：你检查了什么、没检查什么、这几个数字意味着什么。
把这三句写在文档里没用——文档不随报告走，报告会转发给老板、开发、外包。

放在「结论」下的引用块里，不新增小节：四节守恒的断言按小节标题解析，
多一个小节会被算成第五节（这条以前踩过）。
"""

import io
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp     # noqa: E402

SAMPLE = PROJECT_ROOT / "data" / "real" / "py_github_head.raw"


def render(fmt):
    out = Path(tempfile.mkdtemp()) / f"r.{fmt}"
    with redirect_stdout(io.StringIO()):
        rc = rp.main([str(SAMPLE), "--no-timestamp", "--format", fmt, "-o", str(out)])
    assert rc == 0
    return out.read_text(encoding="utf-8")


class TestScopeStatement(unittest.TestCase):

    def test_markdown_states_scope(self):
        text = render("markdown")
        for phrase in ("检查范围", "不检查", "结论性质"):
            self.assertIn(phrase, text, f"报告缺「{phrase}」这句")

    def test_html_states_scope(self):
        text = render("html")
        for phrase in ("检查范围", "不检查", "结论性质"):
            self.assertIn(phrase, text, f"HTML 报告缺「{phrase}」这句")

    def test_scope_does_not_claim_vulnerability_finding(self):
        text = render("markdown")
        scope = "\n".join(line for line in text.splitlines() if line.startswith("> "))
        self.assertNotIn("已可被利用", scope)
        self.assertIn("不等于本站已经被利用", scope)

    def test_scope_block_does_not_create_a_fifth_section(self):
        """引用块不能变成新小节——四节守恒按小节标题数格子。

        断言只看"范围声明没有变成标题"，不数总小节数：总小节里还有摘要、聚合、
        输入明细等，数总个数会因为无关改动而假红（第一版就是写死 5 被打脸的）。
        """
        text = render("markdown")
        headings = [line for line in text.splitlines() if line.startswith("## ")]
        for name in ("## 结论", "## 现在就要动手", "## 可以忽略", "## 有空再修", "## 可选加固"):
            self.assertTrue(any(h.startswith(name) for h in headings), f"缺小节 {name}")
        self.assertFalse([h for h in headings if "检查范围" in h or "不检查" in h],
                         "范围声明必须是引用块，不能是小节标题")

    def test_html_scope_is_blockquote_not_heading(self):
        text = render("html")
        self.assertIn("<blockquote>", text)
        block = text.split("<blockquote>", 1)[1].split("</blockquote>", 1)[0]
        self.assertNotIn("<h2>", block, "范围声明不许做成小节")

    def test_capability_notes_match_current_behavior(self):
        """能力边界里不许再写"gzip 不解压"——v1.5 之前就改成解压后检查了。"""
        text = render("markdown")
        self.assertNotIn("压缩时不解压，正文相关判据记 not-applicable", text,
                         "能力边界与实现不一致：gzip/deflate 现在会解压后检查")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
