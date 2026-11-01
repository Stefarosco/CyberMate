"""复检差异（形态 C）：三条判据，缺一条这份差异报告就是骗人的。

1. **按条数比，不按"规则还在不在"比**：3 条降到 1 条 = 修了 2 条，
   按"还在不在"会判成"未修"。
2. **新增必须单独成一节**：客户改 A 头时顺手删了 B 头很常见，
   混进"仍差"里永远看不出来。
3. **输入集合不同必须告警**：拿 25 份报告比 1 份报告，182 条"已修"全是假的
   ——那不是修好了，是这次没抓那个站。
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import diff as df       # noqa: E402


def write_report(tmpdir, name, findings):
    path = Path(tmpdir) / name
    path.write_text(json.dumps({"findings": findings}, ensure_ascii=False), encoding="utf-8")
    return path


def f(input_name, rule_id):
    return {"input": input_name, "rule_id": rule_id, "severity": "low"}


class TestDiff(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _pair(self, old_findings, new_findings, old_name="old.json", new_name="new.json"):
        o = write_report(self.tmp.name, old_name, old_findings)
        n = write_report(self.tmp.name, new_name, new_findings)
        return df.compare(df.load_findings(o), df.load_findings(n))

    def test_counts_not_presence(self):
        """3 条降到 1 条：必须是"修了 2 条、还剩 1 条"，不是"未修"。"""
        diff = self._pair([f("a.raw", "cookie.missing-secure")] * 3,
                          [f("a.raw", "cookie.missing-secure")])
        self.assertEqual(len(diff["fixed"]), 1)
        self.assertEqual(diff["fixed"][0]["delta"], -2)
        self.assertEqual(diff["fixed"][0]["after"], 1)
        self.assertEqual(diff["remaining"], [], "同一规则还有剩余不算 remaining，算 fixed 的残余")
        text = df.render_markdown(diff)
        self.assertIn("已修：**2 条**", text)
        self.assertIn("仍差：**1 条**", text, "剩下那 1 条必须能被读出来")

    def test_added_is_its_own_section(self):
        diff = self._pair([f("a.raw", "header.missing-hsts")],
                          [f("a.raw", "header.missing-hsts"), f("a.raw", "cookie.missing-secure")])
        self.assertEqual(len(diff["added"]), 1)
        self.assertEqual(diff["added"][0]["rule_id"], "cookie.missing-secure")
        text = df.render_markdown(diff)
        self.assertIn("## 新增（条数增加）", text)
        self.assertIn("必须解释", text, "新增那节必须要求解释，否则读者默认它是坏事")

    def test_unchanged_goes_to_remaining(self):
        diff = self._pair([f("a.raw", "header.missing-nosniff")],
                          [f("a.raw", "header.missing-nosniff")])
        self.assertEqual(len(diff["remaining"]), 1)
        self.assertEqual(diff["fixed"], [])
        self.assertEqual(diff["added"], [])

    def test_different_input_sets_warns_loudly(self):
        """这条守的是最容易骗人的用法：拿 25 份报告比 1 份报告。"""
        diff = self._pair([f("a.raw", "header.missing-hsts"), f("b.raw", "header.missing-hsts")],
                          [f("a.raw", "header.missing-hsts")])
        text = df.render_markdown(diff)
        self.assertIn("输入集合不同", text)
        self.assertIn("b.raw", text, "必须点名哪些输入只在改前出现过")
        self.assertIn("不能直接当「修复」读", text)

    def test_same_input_set_has_no_warning(self):
        diff = self._pair([f("a.raw", "header.missing-hsts")],
                          [f("a.raw", "header.missing-hsts")])
        self.assertNotIn("输入集合不同", df.render_markdown(diff))

    def test_refuses_non_report_json(self):
        """聚合视图不是明细：拿它比会把"同规则多目标"的差异抹平，所以必须拒绝。"""
        bad = Path(self.tmp.name) / "bad.json"
        bad.write_text(json.dumps({"aggregates": [{"rule_id": "x", "count": 1}]}),
                       encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            rc = df.main([str(bad), str(bad)])
        self.assertEqual(rc, 2)
        self.assertIn("findings", err.getvalue())

    def test_allow_rename_maps_inputs_in_order(self):
        """复检最常见的用法：`改前.har` / `改后.har` 文件名不同但页面是同一批。"""
        o = write_report(self.tmp.name, "before.json",
                         [f("客户站.har", "header.missing-hsts")])
        n = write_report(self.tmp.name, "after.json",
                         [f("客户站-已改.har", "header.missing-hsts")])
        old, new = df.load_findings(o), df.load_findings(n)
        self.assertEqual(len(df.compare(old, new)["inputs_only_old"]), 1,
                         "前置：不改名时必然会报输入集合不同")
        diff = df.compare(df.realign(old, new), new)
        self.assertEqual(diff["inputs_only_old"], [])
        self.assertEqual(len(diff["remaining"]), 1, "同一页面改完后应落在 remaining，不是 fixed")
        self.assertEqual(diff["added"], [], "改名配对后不许把同一规则算成新增")

    def test_allow_rename_refuses_when_counts_differ(self):
        """数量不同就不猜——继续让"输入集合不同"的告警生效。"""
        old = df.load_findings(write_report(self.tmp.name, "o2.json",
                                            [f("a", "r"), f("b", "r")]))
        new = df.load_findings(write_report(self.tmp.name, "n2.json", [f("a2", "r")]))
        self.assertIs(df.realign(old, new), old, "数量不同必须原样返回，不许硬配")
