"""「0 命中」必须分清「看过没中」和「根本没看」。

来自 4 BOT 红队（锚 9204621）：真实语料里 `request.*` 多条 0 命中，被当成
「规则已被真实样本验证」；实际是这批输入从没让判据前提成立。

报告因此必须显式列出「从未被评估过的规则」，且这批名单要跟独立复算一致——
不能只把 coverage 的四个数字摆在那里让人自己猜。
"""

import json
import re
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REAL = PROJECT_ROOT / "data" / "real"


def _run(fmt: str) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "src.report", str(REAL), "--format", fmt, "--no-timestamp"],
        cwd=str(PROJECT_ROOT), capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr[-500:]
    return proc.stdout


def never_evaluated_from_json(payload) -> set:
    """只看 JSON 复算：一条规则若在所有成功输入里都没有 hit/clean，就是「没被评估过」。

    刻意不复用报告层的 `_never_evaluated`——否则「实现和它自己的断言同源」，
    改坏了也照样绿（3.0 期这条被 4 BOT 拦过一次）。
    """
    stats = {}
    for item in payload["inputs"]:
        if not item.get("ok"):
            continue
        for rule_id, state in (item.get("coverage") or {}).items():
            stats.setdefault(rule_id, Counter())[state] += 1
    never = set()
    for rule_id in payload["rule_catalog"]:
        counter = stats.get(rule_id, Counter())
        if counter.get("hit", 0) == 0 and counter.get("clean", 0) == 0:
            never.add(rule_id)
    return never


class TestNeverEvaluated(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.markdown = _run("markdown")
        cls.html = _run("html")
        raw = _run("json")
        cls.payload = json.JSONDecoder().raw_decode(raw[raw.find("{"):])[0]
        cls.expected = never_evaluated_from_json(cls.payload)

    def _md_heading_count(self):
        match = re.search(r"从未被评估过的规则（(\d+) 条）", self.markdown)
        return int(match.group(1)) if match else None

    def _md_rule_ids(self):
        block = self.markdown.split("既无命中也无 clean 的规则", 1)
        if len(block) < 2:
            return set()
        tail = block[1].split("#### skipped 原因", 1)[0]
        return set(re.findall(r"\| `([a-z][a-z0-9.\-]+)` \|", tail))

    def _html_rule_ids(self):
        block = self.html.split("既无命中也无 clean 的规则", 1)
        if len(block) < 2:
            return set()
        tail = block[1].split("<h3>skipped 原因", 1)[0]
        return set(re.findall(r"<code>([a-z][a-z0-9.\-]+)</code>", tail))

    def test_markdown_lists_exactly_the_independent_set(self):
        self.assertEqual(self._md_rule_ids(), self.expected,
                         "MD 里「既无命中也无 clean」的规则名单与 JSON 独立复算不一致")

    def test_html_matches_markdown(self):
        self.assertEqual(self._html_rule_ids(), self._md_rule_ids(),
                         "HTML 与 Markdown 给出的名单必须一致")

    def test_heading_count_matches_rows(self):
        match = re.search(r"既无命中也无 clean 的规则（(\d+) 条）", self.markdown)
        self.assertIsNotNone(match, f"报告里没有这一节（期望 {len(self.expected)} 条：{sorted(self.expected)}）")
        self.assertEqual(int(match.group(1)), len(self._md_rule_ids()),
                         "标题写的条数与实际列出的行数不一致")

    def test_json_exposes_per_input_coverage(self):
        """JSON 必须逐输入给出 coverage，客户才能自己判断 0 命中属于哪一种。"""
        for item in self.payload["inputs"]:
            if item.get("ok"):
                self.assertIn("coverage", item, f"{item['label']} 缺 coverage")
                self.assertTrue(item["coverage"], f"{item['label']} 的 coverage 为空")
        self.assertIn("coverage_legend", self.payload, "JSON 必须自带状态语义，否则裸字符串会被读成'已确认无风险'")
        for state in ("clean", "not-applicable", "skipped", "hit"):
            self.assertIn(state, self.payload["coverage_legend"])

    def test_no_coverage_also_applies_to_json(self):
        """`--no-coverage` 必须对 JSON 生效——开关只对 MD/HTML 生效等于许了假诺。"""
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(REAL), "--format", "json",
             "--no-timestamp", "--no-coverage"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        off = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        self.assertNotIn("coverage_legend", off)
        for item in off["inputs"]:
            self.assertNotIn("coverage", item, f"{item['label']} 在 --no-coverage 下仍带 coverage")

    def test_zero_hit_is_explained(self):
        for text, name in ((self.markdown, "Markdown"), (self.html, "HTML")):
            self.assertIn("0 命中要分四种读法", text, f"{name} 里缺 0 命中的口径说明")
            for state in ("clean", "not-applicable", "not-triggered", "skipped"):
                self.assertIn(state, text, f"{name} 的口径没有说到 {state}")


if __name__ == "__main__":
    unittest.main()
