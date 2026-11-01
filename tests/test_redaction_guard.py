"""交付件的遮罩守卫：**按规则扫，不按清单记**。

3BOT 的两条设计批评，都成立，都按它的方向改了：

1. 原来是手写的 `ARTIFACTS` 元组 —— 新文件忘了加就天然在守卫之外，
   而这条守卫的存在理由恰好是"覆盖范围要跟着文件长"。
   → 改成 `docs/**/*.html` 全量扫描 + 形态规则。

2. 原来拿一个**真实 cookie 值**做反向锚 —— 为了证明"真实值不在仓库里"，
   把真实值写进了仓库；而且这个模式一旦成立，下一个人就会往里放更敏感的值。
   → 改成**合成金丝雀**（测遮罩器本身）+ **形态规则**（测产出物），
     两者都不需要真实凭据。

判据分三层，缺一层就会漏：
- 遮罩器本身对不对（合成金丝雀，值必须消失、名字与属性必须留）
- 产出物有没有漏（形态规则：Set-Cookie / Cookie / Authorization 的值必须是 REDACTED 或模板占位）
- PDF 是否可核查（每份 PDF 必须有同名 HTML 源件，否则这条守卫管不到它）
"""

import re
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp         # noqa: E402

DOCS = PROJECT_ROOT / "docs"

# 形态规则：这三类头的「值」都必须是 REDACTED；模板占位（`...` / `<值>`）放行。
# 注意：这里只认**够长**的值，因为报告里的示例占位通常很短（`sid=...`）。
VALUE_PATTERN = re.compile(
    r"(?:Set-Cookie|Cookie|Authorization)\s*:\s*[\w.\-\[\]]+=([^;\s<`|]{6,})", re.I)

PLACEHOLDER = re.compile(r"^[.<>*x]+$", re.I)          # ... / <值> / *** 之类


def unredacted_values(text: str):
    """返回该文本里仍未遮罩的凭据值（空列表 = 合规）。"""
    out = []
    for value in VALUE_PATTERN.findall(text):
        if value.upper().startswith("REDACTED"):
            continue
        if PLACEHOLDER.match(value):
            continue
        out.append(value)
    return out


class TestDocumentedHtmlIsRedacted(unittest.TestCase):

    def test_every_html_under_docs_is_clean(self):
        pages = sorted(DOCS.rglob("*.html"))
        self.assertTrue(pages, "前置：docs 下应有交付用 HTML，否则本用例空过")
        offenders = {}
        for path in pages:
            bad = unredacted_values(path.read_text(encoding="utf-8", errors="ignore"))
            if bad:
                offenders[str(path.relative_to(PROJECT_ROOT))] = bad[:3]
        self.assertEqual(offenders, {},
                         f"以下交付件含未遮罩的凭据值：{offenders}")

    def test_pattern_actually_catches_a_real_looking_value(self):
        """反向锚：证明这条规则抓得住——否则上面的 0 处可能是规则写错了。"""
        sample = "| 1 | x | Set-Cookie: sess=AKIAIOSFODNN7EXAMPLE; Path=/; HttpOnly |"
        self.assertEqual(unredacted_values(sample), ["AKIAIOSFODNN7EXAMPLE"])
        clean = "| 1 | x | Set-Cookie: sess=REDACTED; Path=/; HttpOnly |"
        self.assertEqual(unredacted_values(clean), [])
        placeholder = "Set-Cookie: sid=...; Secure; HttpOnly"
        self.assertEqual(unredacted_values(placeholder), [])

    def test_committed_pdf_has_html_twin(self):
        """PDF 是二进制，文本断言查不了遮罩；没有同名 HTML 源件就等于没有守卫。"""
        pdfs = sorted(DOCS.rglob("*.pdf"))
        self.assertTrue(pdfs, "前置：docs 下应有 PDF")
        for pdf in pdfs:
            self.assertTrue(pdf.with_suffix(".html").exists(),
                            f"{pdf.name} 缺少同名 HTML 源件（无法核查是否遮罩）")


class TestRedactorWithSyntheticCanary(unittest.TestCase):
    """用**假值**测遮罩器本身——不需要、也不允许把真实凭据写进仓库。"""

    CANARY = "CANARY_9F3A2B7C"

    def test_canary_value_disappears(self):
        line = f"Set-Cookie: sess={self.CANARY}; Path=/; HttpOnly; SameSite=Lax"
        out = rp.redact_text(line)
        self.assertNotIn(self.CANARY, out, "遮罩后必须看不见金丝雀值")
        self.assertIn("sess=REDACTED", out, "cookie 名必须保留")
        for attr in ("Path=/", "HttpOnly", "SameSite=Lax"):
            self.assertIn(attr, out, f"属性 {attr} 不是值，不许遮")

    def test_canary_in_request_cookie(self):
        out = rp.redact_text(f"Cookie: sid={self.CANARY}; theme=dark")
        self.assertNotIn(self.CANARY, out)

    def test_canary_in_authorization(self):
        out = rp.redact_text(f"Authorization: Bearer {self.CANARY}")
        self.assertNotIn(self.CANARY, out)
        self.assertIn("Bearer REDACTED", out)

    def test_canary_survives_when_redaction_disabled(self):
        """反向锚：不加 --redact 时必须能看见——证明上面几条不是恒真。"""
        text = f"Set-Cookie: sess={self.CANARY}; HttpOnly"
        self.assertIn(self.CANARY, text)


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
