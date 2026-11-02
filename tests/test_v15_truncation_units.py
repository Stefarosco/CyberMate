"""『动手表只列前 N 条』的剩余量：MD 与 HTML 必须同一个数，且等于独立复算。

来自 1 BOT 白盒审查（锚 9204621）：HTML 用 `len(actionable) - len(top)` 相减，
左边是 finding 条数、右边是规则行数 → data/real 显示「其余 91 条」，
而 MD 显示「其余 24 条」，JSON 复算也是 24。

两条断言都必须能变红：
- 把 HTML 改回 len-len → 第一、二条同时红（91 ≠ 24）
"""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REAL = PROJECT_ROOT / "data" / "real"


def _run(fmt):
    proc = subprocess.run(
        [sys.executable, "-m", "src.report", str(REAL), "--format", fmt, "--no-timestamp"],
        capture_output=True, text=True, cwd=str(PROJECT_ROOT),
    )
    if proc.returncode != 0:
        raise AssertionError(f"--format {fmt} 失败：{proc.stderr[-800:]}")
    return proc.stdout


class TestTruncationUnits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = _run("html")
        cls.markdown = _run("markdown")
        payload = _run("json")
        start = payload.find("{")
        cls.json = json.JSONDecoder().raw_decode(payload[start:])[0]

    def _html_rest(self):
        found = re.findall(r"本表只列前 (\d+) 条；其余 (\d+) 条", self.html)
        self.assertEqual(len(found), 1, f"HTML 里『其余 N 条』应恰好一处，实际 {found}")
        return int(found[0][0]), int(found[0][1])

    def _md_rest(self):
        found = re.findall(r"其余 (\d+) 条分属以下 (\d+) 条规则", self.markdown)
        if not found:
            return None
        self.assertEqual(len(found), 1, f"MD 里『其余 N 条』应恰好一处，实际 {found}")
        return int(found[0][0]), int(found[0][1])

    def test_html_rest_equals_md_rest(self):
        """两个渲染器对同一份语料的剩余条数必须相同。"""
        html_rows, html_rest = self._html_rest()
        md = self._md_rest()
        self.assertIsNotNone(md, "MD 没给剩余条数，HTML 却给了——两个渲染器分叉")
        md_rest, md_rules = md
        self.assertEqual(html_rest, md_rest,
                         f"HTML 说其余 {html_rest} 条、MD 说 {md_rest} 条（表行数 {html_rows}）")
        self.assertGreater(md_rules, 0)

    def test_rest_matches_independent_recount(self):
        """剩余条数 = 动手档 finding 数 − 表内 10 行规则覆盖的 finding 数（用 JSON 独立复算）。"""
        _, html_rest = self._html_rest()
        top = self.json["top_actions"]
        computed = sum(item["count"] for item in top)
        actionable = sum(1 for f in self.json["findings"]
                         if f["verdict"] in ("must-fix", "should-fix"))
        self.assertEqual(html_rest, actionable - computed,
                         f"报告写 {html_rest} 条，独立复算 {actionable} − {computed} = {actionable - computed}")

    def test_naive_rule_row_subtraction_would_differ(self):
        """这条语料足以区分两种算法：把规则行数当 finding 数减，会得到另一个数。

        若两者恰好相等，上面两条断言就无法证明『单位没混』——那时要靠造夹具。
        """
        _, html_rest = self._html_rest()
        top = self.json["top_actions"]
        actionable = sum(1 for f in self.json["findings"]
                         if f["verdict"] in ("must-fix", "should-fix"))
        naive = actionable - len(top)
        self.assertNotEqual(naive, html_rest,
                            "本语料下两种算法同值，这条守卫失去分辨力，请换更混杂的夹具")


if __name__ == "__main__":
    unittest.main()
