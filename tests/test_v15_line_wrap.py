"""折行不许劈开标识符；门禁状态不许把"判不出"写成"干净"。

两条都来自 5 BOT 独立实测（锚 b96ff09）：

1. `bound_line_lengths` 对超长行做**定长硬折**，折点落在 `<code>` / 反引号内部，
   把规则 ID 劈成 `head\\ner.cors-wildcard-with-credentials`、`cookie.expires-too-\\nlong`
   ——与 HTML 里"规则 ID 不许断开"的注释直接矛盾。客户要按 ID 去 grep，断了就搜不到。
2. `check_all` 在 git 不可用时打印 `HEAD unknown ｜ 工作树 干净`，
   把"判不出来"说成"干净"——正是本项目反复封堵的那类假绿。
"""

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp  # noqa: E402

LIMIT = 1800
RULE_IDS = ("header.cors-wildcard-with-credentials", "cookie.expires-too-long")


class TestWrapKeepsIdentifiers(unittest.TestCase):

    def _long_line(self):
        return (("前缀 " * 400)
                + f"<code>{RULE_IDS[0]}</code>"
                + (" 中间 " * 400)
                + f"`{RULE_IDS[1]}`"
                + (" 尾巴 " * 200))

    def test_code_spans_are_not_split(self):
        out = rp.bound_line_lengths(self._long_line() + "\n")
        lines = out.splitlines()
        self.assertGreater(len(lines), 1, "这份构造行必须先被折开，否则测不到折点")
        for line in lines:
            self.assertEqual(line.count("<code>"), line.count("</code>"),
                             f"<code> 被劈开了：{line[:80]}…")
            self.assertEqual(line.count("`") % 2, 0,
                             f"反引号被劈开了：{line[:80]}…")

    def test_rule_ids_survive_wrapping(self):
        out = rp.bound_line_lengths(self._long_line() + "\n")
        for rule_id in RULE_IDS:
            self.assertIn(rule_id, out, f"折行把 {rule_id} 弄坏了，客户按它搜不到")
            for line in out.splitlines():
                self.assertNotRegex(line, re.escape(rule_id[:6]) + r"\b$",
                                    "规则 ID 的前缀不许单独落在一行末尾")

    def test_lines_stay_within_limit(self):
        out = rp.bound_line_lengths(self._long_line() + "\n")
        too_wide = [len(line) for line in out.splitlines() if len(line) > LIMIT]
        self.assertEqual(too_wide, [], f"有行超过 {LIMIT} 字符：{too_wide}")


class TestGateStateIsHonest(unittest.TestCase):

    def _gate_proc_without_git(self):
        """用一个不含 git 的 PATH 跑门禁，返回完整进程（含退出码）。"""
        env = dict(os.environ)
        env["PATH"] = str(PROJECT_ROOT / "tools")  # 只有项目目录：找不到 git
        # v1.5：git_bin 的候选里有绝对路径，清 PATH 不再等于"没有 git"，
        # 所以再显式关掉探测——否则这条用例会因为本机装了 git 而假红。
        env["CYBERMATE_NO_GIT"] = "1"
        return subprocess.run(
            [sys.executable, "tools/check_all.py", "--skip-tests", "--skip-slow"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, env=env)

    def _run_gate_without_git(self):
        return self._gate_proc_without_git().stdout

    def test_unknown_state_is_not_called_clean(self):
        out = self._run_gate_without_git()
        state = [line for line in out.splitlines() if line.startswith("[STATE]")]
        self.assertTrue(state, f"门禁没有输出 [STATE] 行：{out[:200]}")
        line = state[0]
        self.assertIn("未知", line, f"git 不可用时必须写「未知」，实际：{line}")
        self.assertNotIn("干净", line, f"git 不可用时不许声称工作树干净：{line}")

    def test_warns_when_git_missing(self):
        out = self._run_gate_without_git()
        self.assertIn("[WARN]", out)
        self.assertIn("git 不可用", out)

    def test_gate_is_not_green_when_anchor_unknown(self):
        """判不出锚点 = 判不出，不许给绿灯。

        1 BOT 白盒复核实测：旧实现在 git 不可用时只打 WARN 就继续，
        末行照样打印「全部通过（8 项）」并退出 0 —— 判不出被记成通过，
        与 m94_check 那条同源（gate 自己不讲三态）。
        """
        proc = self._gate_proc_without_git()
        self.assertIn("[FAIL] 锚可判定（git 可用）", proc.stdout,
                      "git 不可用时必须有一项 FAIL 点名锚点判不出：\n" + proc.stdout[-600:])
        self.assertNotIn("全部通过", proc.stdout,
                         "判不出锚点时不许打印「全部通过」：\n" + proc.stdout[-600:])
        self.assertNotEqual(proc.returncode, 0,
                            "判不出锚点时退出码必须非 0：\n" + proc.stdout[-600:])


if __name__ == "__main__":
    unittest.main()
