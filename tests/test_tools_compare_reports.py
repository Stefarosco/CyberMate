"""N7：`rule_id` 级 diff —— 把「总数变了」拆成「哪条规则的命中数变了」。

## 为什么有这条

2026-11-07 现场：文档上并排写着 `137（24 份口径）` 与 `190（25 份口径）`，
读者减出 +53 后会顺口说成「新规则多命中 53 条」。两处都错：分母不同，
且总数差不能定位到规则。`tools/compare_reports.py` 补后者。

## 判据

1. 同语料、只改一个开关 → 差集必须**只落在**真正受影响的那条规则上
   （实测：`--https-hint yes` 只改 `header.missing-hsts`，+7）。
2. 分母不同 → 顶部必须出现显式警告，且**不许**把差值说成可归因。
3. 相同报告自比 → 总差 0、规则变化 0（防止把噪声当差异）。
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "compare_reports.py"


def make_report(path, findings, inputs=1, version="1.7.0", ruleset="2026.14"):
    doc = {
        "meta": {"version": version, "ruleset_version": ruleset, "commit": "abc1234"},
        "summary": {"inputs": inputs, "ok": inputs, "failed": 0, "findings": len(findings)},
        "inputs": [{"label": f"in{i}", "coverage": {"r.one": "hit"}} for i in range(inputs)],
        "findings": [
            {"rule_id": rid, "severity": sev, "input": "in0"} for rid, sev in findings
        ],
    }
    p = Path(path)
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return p


def run(*args):
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), *[str(a) for a in args]],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(ROOT), timeout=120,
    )


class TestCompareReports(unittest.TestCase):
    def test_identical_reports_have_no_delta(self):
        with tempfile.TemporaryDirectory() as td:
            a = make_report(Path(td) / "a.json", [("r.x", "low"), ("r.y", "info")])
            out = run(a, a, "--json")
            self.assertEqual(out.returncode, 0, out.stderr)
            data = json.loads(out.stdout)
            self.assertEqual(data["total_delta"], 0)
            self.assertEqual(data["rules_changed"], 0)
            self.assertTrue(data["same_corpus"])

    def test_rule_level_diff_isolates_the_changed_rule(self):
        with tempfile.TemporaryDirectory() as td:
            old = make_report(Path(td) / "old.json",
                              [("header.missing-hsts", "low")] * 5 + [("cookie.x", "medium")] * 3)
            new = make_report(Path(td) / "new.json",
                              [("header.missing-hsts", "low")] * 12 + [("cookie.x", "medium")] * 3)
            out = run(old, new, "--json")
            data = json.loads(out.stdout)
            self.assertEqual(data["total_delta"], 7)
            self.assertEqual(data["rules_changed"], 1)
            self.assertEqual(data["rules"][0]["rule_id"], "header.missing-hsts")
            self.assertEqual(data["rules"][0]["delta"], 7)

    def test_severity_diff_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            old = make_report(Path(td) / "old.json", [("r.a", "low")] * 4)
            new = make_report(Path(td) / "new.json", [("r.a", "low")] * 4 + [("r.b", "high")] * 2)
            out = run(old, new, "--json")
            sev = {r["severity"]: r["delta"] for r in json.loads(out.stdout)["severity"]}
            self.assertEqual(sev["high"], 2)
            self.assertEqual(sev["low"], 0)

    def test_different_denominator_warns_explicitly(self):
        with tempfile.TemporaryDirectory() as td:
            old = make_report(Path(td) / "old.json", [("r.a", "low")], inputs=1)
            new = make_report(Path(td) / "new.json", [("r.a", "low")], inputs=25)
            out = run(old, new)
            self.assertEqual(out.returncode, 0)
            self.assertFalse(json.loads(run(old, new, "--json").stdout)["same_corpus"])
            self.assertIn("分母不同", out.stdout)
            self.assertIn("不能直接归因", out.stdout)

    def test_missing_file_errors(self):
        with tempfile.TemporaryDirectory() as td:
            a = make_report(Path(td) / "a.json", [("r.a", "low")])
            self.assertEqual(run(a, Path(td) / "nope.json").returncode, 2)

    def test_non_report_json_errors(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text('{"hello": 1}', encoding="utf-8")
            self.assertEqual(run(bad, bad).returncode, 2)


if __name__ == "__main__":
    unittest.main()
