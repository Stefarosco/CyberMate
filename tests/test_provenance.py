"""可追溯性：报告必须能说清"哪一版工具、哪一版规则、哪份输入"。

商业交付时客户会问三件事：
1. 这份报告是哪一版工具出的？（改了工具、报告口径就变了）
2. 用的是哪一版规则？（规则增删会影响结论与条数）
3. 这份报告对应我发的哪份抓包？（取证链的最后一环）

对应四个字段：`tool_version` / `ruleset_version` / `commit` / `inputs[].sha256`。
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import actions          # noqa: E402
import report as rp     # noqa: E402
import version as ver   # noqa: E402

SAMPLE = PROJECT_ROOT / "data" / "real" / "py_github_head.raw"


def make_report(*args):
    out = Path(tempfile.mkdtemp()) / "r.json"
    rc = rp.main([*args, "--format", "json", "--no-timestamp", "-o", str(out)])
    assert rc == 0, f"报告生成失败 rc={rc}"
    return json.loads(out.read_text(encoding="utf-8"))


class TestProvenance(unittest.TestCase):

    def setUp(self):
        self.payload = make_report(str(SAMPLE))

    def test_tool_and_ruleset_version_are_real(self):
        meta = self.payload["meta"]
        self.assertRegex(meta["version"], r"^\d+\.\d+\.\d+$", "工具版本必须是 x.y.z")
        self.assertNotEqual(meta["version"], "unknown", "读不到版本号不许静默降级")
        self.assertRegex(meta["ruleset_version"], r"^\d{4}\.\d{2}$", "规则集版本形如 2026.11")

    def test_commit_is_recorded(self):
        commit = self.payload["meta"]["commit"]
        self.assertTrue(commit, "commit 不能为空")
        self.assertRegex(commit, r"^([0-9a-f]{7,}(\+dirty)?|not-a-git-worktree|no-commit-yet|unknown-commit)$",
                         f"commit 形态不对：{commit}")

    def test_input_digest_is_sha256_prefix(self):
        digest = self.payload["inputs"][0]["sha256"]
        self.assertRegex(digest, r"^[0-9a-f]{16}$", "输入指纹应为 sha256 前 16 位")
        expected = hashlib.sha256(SAMPLE.read_bytes()).hexdigest()[:16]
        self.assertEqual(digest, expected, "指纹必须等于该文件真实 sha256 前 16 位")

    def test_digest_is_stable_across_runs(self):
        again = make_report(str(SAMPLE))
        self.assertEqual(again["inputs"][0]["sha256"], self.payload["inputs"][0]["sha256"],
                         "同一份输入两次运行的指纹必须相同")

    def test_markdown_and_html_carry_the_same_facts(self):
        md = Path(tempfile.mkdtemp()) / "r.md"
        html = Path(tempfile.mkdtemp()) / "r.html"
        self.assertEqual(rp.main([str(SAMPLE), "--no-timestamp", "-o", str(md)]), 0)
        self.assertEqual(rp.main([str(SAMPLE), "--no-timestamp", "--format", "html",
                                  "-o", str(html)]), 0)
        md_text, html_text = md.read_text(encoding="utf-8"), html.read_text(encoding="utf-8")
        for text, label in ((md_text, "Markdown"), (html_text, "HTML")):
            self.assertIn(ver.__version__, text, f"{label} 里必须有工具版本")
            self.assertIn(ver.RULESET_VERSION, text, f"{label} 里必须有规则集版本")
        digest = hashlib.sha256(SAMPLE.read_bytes()).hexdigest()[:16]
        self.assertIn(digest, md_text, "Markdown 里必须有输入指纹")


class TestRulesetVersionIsPinned(unittest.TestCase):
    """规则集一改，版本号必须跟着变——否则报告会"用新规则、报旧版本"。"""

    def rule_fingerprint(self):
        rows = []
        for rule_id in sorted(actions.ACTIONS):
            spec = actions.ACTIONS[rule_id]
            level = spec.get("default_level") if isinstance(spec, dict) else getattr(spec, "default_level", "")
            rows.append(f"{rule_id}={level}")
        return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()[:16]

    def test_fingerprint_matches_recorded_version(self):
        recorded = PROJECT_ROOT / "tests" / "ruleset_fingerprint.txt"
        actual = self.rule_fingerprint()
        if not recorded.exists():
            recorded.write_text(f"{ver.RULESET_VERSION}\t{actual}\n", encoding="utf-8")
            self.skipTest(f"首次运行：已记录 {ver.RULESET_VERSION} / {actual}")
        version_at_record, fingerprint = recorded.read_text(encoding="utf-8").strip().split("\t")
        self.assertEqual(
            (version_at_record, fingerprint), (ver.RULESET_VERSION, actual),
            "规则集指纹或版本号变了：\n"
            f"  记录：{version_at_record} / {fingerprint}\n"
            f"  现在：{ver.RULESET_VERSION} / {actual}\n"
            "改规则就 bump RULESET_VERSION，并同步更新 tests/ruleset_fingerprint.txt")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
