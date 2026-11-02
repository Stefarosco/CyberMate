"""v1.5 模块 C：工具发现 vs 人工确认。

商业交付时要能说清"哪几条我们人看过"——这既是增值，也是免责边界。
契约：JSON 里每条 finding 自带 `confirm_key`，客户把它复制进
`{"confirmed": [...]}`，`--confirm FILE` 打回来，命中那条变成 `verified_by=human`。

四条硬要求（都有对应用例）：
1. 不发 `--confirm` 时，**任何** finding 都不得出现 `human`；
2. 命中精确到"这一条"，相邻的同类 finding 不得被一并标上；
3. 清单里有匹配不到的键 → rc=2（写错规则名 / 输入被换掉时必须红）；
4. 键格式不对 → rc=2，且不产出报告。
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp     # noqa: E402

SAMPLE = PROJECT_ROOT / "data" / "real" / "py_github_head.raw"


def run(*args):
    out = Path(tempfile.mkdtemp()) / "r.json"
    rc = rp.main([*args, "--format", "json", "--no-timestamp", "-o", str(out)])
    payload = None
    if out.exists():
        payload = json.loads(out.read_text(encoding="utf-8"))
    return rc, payload


def confirm_file(payload):
    path = Path(tempfile.mkdtemp()) / "confirm.json"
    path.write_text(json.dumps({"confirmed": payload}, ensure_ascii=False), encoding="utf-8")
    return path


class TestConfirmContract(unittest.TestCase):

    def test_every_finding_carries_a_confirm_key(self):
        rc, payload = run(str(SAMPLE))
        self.assertEqual(rc, 0)
        for finding in payload["findings"]:
            key = finding["confirm_key"]
            self.assertRegex(key, r"^[a-z][a-z0-9.\-]+@[^@]+@.+#[0-9a-f]{8}$",
                             f"确认键形态不对：{key}")

    def test_confirmed_finding_becomes_human(self):
        _, payload = run(str(SAMPLE))
        key = payload["findings"][0]["confirm_key"]
        rc, again = run(str(SAMPLE), "--confirm", str(confirm_file([key])))
        self.assertEqual(rc, 0)
        humans = [f for f in again["findings"] if f["verified_by"] == "human"]
        self.assertEqual(len(humans), 1, "只确认一条，就只能标一条")
        self.assertEqual(humans[0]["confirm_key"], key)
        self.assertEqual(again["summary"]["human_confirmed"], 1)
        self.assertEqual(again["meta"]["confirm"]["count"], 1)

    def test_siblings_are_not_marked(self):
        """确认「这一条」不能把同规则的其他命中一起标上。"""
        _, payload = run(str(SAMPLE))
        same_rule = [f for f in payload["findings"]
                     if f["rule_id"] == payload["findings"][0]["rule_id"]]
        self.assertGreater(len(same_rule), 1, "这份样本里该规则有多条命中，用例才有意义")
        rc, again = run(str(SAMPLE), "--confirm", str(confirm_file([same_rule[0]["confirm_key"]])))
        self.assertEqual(rc, 0)
        humans = [f for f in again["findings"] if f["verified_by"] == "human"]
        self.assertEqual(len(humans), 1, "同规则的其余命中不得被一并标成 human")

    def test_no_flag_means_no_human(self):
        _, payload = run(str(SAMPLE))
        self.assertFalse([f for f in payload["findings"] if f["verified_by"] != "tool"],
                         "不发 --confirm 时不允许出现 human")
        self.assertNotIn("human_confirmed", payload["summary"])
        self.assertNotIn("confirm", payload["meta"])

    def test_unknown_key_fails_loudly(self):
        """清单里的键在树上找不到 → rc=2，不写报告。写错规则名最该被抓。"""
        rc, payload = run(str(SAMPLE), "--confirm",
                          str(confirm_file(["cookie.no-such-rule@py_github_head.raw@response#deadbeef"])))
        self.assertEqual(rc, 2, "匹配不到的确认键必须报错")
        self.assertIsNone(payload, "报错时不应产出报告")

    def test_malformed_key_fails_loudly(self):
        rc, payload = run(str(SAMPLE), "--confirm", str(confirm_file(["just-a-rule-id"])))
        self.assertEqual(rc, 2)
        self.assertIsNone(payload)

    def test_markdown_announces_the_count(self):
        import io
        from contextlib import redirect_stdout
        _, payload = run(str(SAMPLE))
        key = payload["findings"][0]["confirm_key"]
        out = Path(tempfile.mkdtemp()) / "r.md"
        with redirect_stdout(io.StringIO()):
            rc = rp.main([str(SAMPLE), "--no-timestamp", "-o", str(out),
                          "--confirm", str(confirm_file([key]))])
        self.assertEqual(rc, 0)
        text = out.read_text(encoding="utf-8")
        self.assertIn("人工确认：1 条", text, "报告正文必须写出人工确认了几条")
        self.assertIn("未列入的一律为工具发现", text)

    def test_keys_are_identical_with_and_without_redact(self):
        """`--redact` 改的是输出文本，不是键。

        客户手上往往是遮罩版：如果键在遮罩后变了，他复制的 key 就永远匹配不上，
        而且报错信息只会说"匹配不到"——这是最难查的一类不匹配。实测两者完全相同。
        """
        _, plain = run(str(SAMPLE))
        _, redacted = run(str(SAMPLE), "--redact")
        self.assertEqual([f["confirm_key"] for f in plain["findings"]],
                         [f["confirm_key"] for f in redacted["findings"]],
                         "遮罩前后 confirm_key 必须一致")

    def test_body_marks_the_rule_row_in_both_renderers(self):
        """正文表格里要看得见"哪条规则含人工确认的条目"——MD 与 HTML 都必须有。

        这条是被自己的实现打脸补上的：一开始只在 Markdown 那条路径算，
        HTML 换成共用数据后才出现（`decision_blocks` 是两份渲染器共用的那份）。
        """
        import io
        from contextlib import redirect_stdout
        _, payload = run(str(SAMPLE))
        cand = [f for f in payload["findings"] if f["verdict"] in ("must-fix", "should-fix")]
        self.assertTrue(cand, "这份样本应有动手档条目，用例才有意义")
        confirm = str(confirm_file([cand[0]["confirm_key"]]))
        for fmt, assert_in in (("markdown", "（人工确认 1）"), ("html", "（人工确认 1）")):
            out = Path(tempfile.mkdtemp()) / f"r.{fmt}"
            with redirect_stdout(io.StringIO()):
                rc = rp.main([str(SAMPLE), "--no-timestamp", "--format", fmt,
                              "-o", str(out), "--confirm", confirm])
            self.assertEqual(rc, 0)
            self.assertIn(assert_in, out.read_text(encoding="utf-8"),
                          f"{fmt} 正文里没有人工确认标记")

    def test_body_has_no_mark_without_confirm(self):
        import io
        from contextlib import redirect_stdout
        out = Path(tempfile.mkdtemp()) / "r.md"
        with redirect_stdout(io.StringIO()):
            rp.main([str(SAMPLE), "--no-timestamp", "-o", str(out)])
        self.assertNotIn("人工确认 1", out.read_text(encoding="utf-8"),
                         "没传 --confirm 时正文不许出现人工确认标记")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
