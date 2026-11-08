"""N3：规则集「判据指纹」守卫 —— 判定结果变了就必须 bump `RULESET_VERSION`。

## 病例（真实发生过的）

`87107f9`（2026-11-06，声明 `RULESET_VERSION = "2026.13"`）到 `f2cb2f8`（1.6.0 产物锚）
之间有 **66 个提交**，`src/analyzer.py` 与 `src/actions.py` 都改过，**规则集版本一路是 2026.13**：

    实测这几份源码对同一批语料的行为差异（本文件跑过）：
      data/real      25/25 份结果不同（覆盖态 not-applicable → not-triggered 等）
      data/criteria   8/8  份结果不同，含 cookie.missing-httponly: hit → skipped

旧守卫 (`tests/ruleset_fingerprint.txt`) 只钉 `rule_id → default_level`，
这段时间它**一个字符都没变**，所以完全看不见。

## 判据

1. 基线文件里的 version / behavior / spec 三项都必须与现算一致。
2. `--check` 退出码 0。
3. **敏感性**：短路一条规则 → 行为指纹必变；改一条默认 severity → 规则表指纹必变。
4. **不加污染**：上述改动撤销后，两个指纹回到原值。
5. **边界夹具确有内容**：`data/criteria` 至少要覆盖「畸形 Cookie 属性」这一形态，
   否则真实语料抓不到 2BOT-2 那类判据变化（这是本批实测出来的盲区）。
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
BASELINE = ROOT / "tests" / "ruleset_criteria.txt"
CRITERIA = ROOT / "data" / "criteria"

sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(ROOT))

import ruleset_criteria  # noqa: E402
from src import analyzer, version  # noqa: E402


class TestBaselineMatches(unittest.TestCase):
    def setUp(self):
        self.baseline = ruleset_criteria.read_baseline()

    def test_version_matches_source(self):
        self.assertEqual(self.baseline["version"], version.RULESET_VERSION)

    def test_behavior_digest_matches(self):
        self.assertEqual(self.baseline["behavior"], ruleset_criteria.behavior_digest())

    def test_spec_digest_matches(self):
        self.assertEqual(self.baseline["spec"], ruleset_criteria.spec_digest())

    def test_cli_check_passes(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOLS / "ruleset_criteria.py"), "--check"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(ROOT), timeout=300,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestSensitivity(unittest.TestCase):
    """守卫必须真的会红 —— 否则它只是装饰。"""

    def test_short_circuiting_a_rule_changes_behavior_digest(self):
        before = ruleset_criteria.behavior_digest()
        original = analyzer._rule_hsts
        analyzer._rule_hsts = lambda ctx: None
        try:
            after = ruleset_criteria.behavior_digest()
        finally:
            analyzer._rule_hsts = original
        self.assertNotEqual(before, after, "短路一条规则却没改变行为指纹 —— 守卫是瞎的")
        self.assertEqual(before, ruleset_criteria.behavior_digest(), "撤销后必须回到原值")

    def test_changing_default_severity_changes_spec_digest(self):
        before = ruleset_criteria.spec_digest()
        spec0 = analyzer._RULE_SPECS[0]
        original = spec0.severity
        try:
            object.__setattr__(spec0, "severity", "high")
            after = ruleset_criteria.spec_digest()
        finally:
            object.__setattr__(spec0, "severity", original)
        self.assertNotEqual(before, after, "改默认档位却没改变规则表指纹 —— 守卫是瞎的")
        self.assertEqual(before, ruleset_criteria.spec_digest())


class TestCriteriaCorpus(unittest.TestCase):
    """边界夹具必须存在且有内容 —— 只靠真实抓包抓不到判据边界。"""

    def test_corpus_has_fixtures(self):
        files = [p for p in CRITERIA.iterdir() if p.is_file() and not p.name.startswith((".", "README"))]
        self.assertGreaterEqual(len(files), 6, f"边界夹具太少：{len(files)}")

    def test_malformed_cookie_is_skipped_not_hit(self):
        """2BOT-2 的行为：畸形属性记 skipped 并抑制 finding，不判 hit。"""
        signature = ruleset_criteria.behavior_signature((CRITERIA,))
        entry = signature["0:criteria/c01_cookie_malformed_attr.raw"]
        self.assertEqual(entry["coverage"]["cookie.missing-httponly"], "skipped")
        self.assertNotIn("cookie.missing-httponly", [row[0] for row in entry["hits"]])

    def test_request_only_marks_response_rules_not_triggered(self):
        signature = ruleset_criteria.behavior_signature((CRITERIA,))
        entry = signature["0:criteria/c04_request_only.raw"]
        self.assertEqual(entry["coverage"]["header.missing-hsts"], "not-triggered")
        self.assertEqual(entry["hits"], [])


if __name__ == "__main__":
    unittest.main()
