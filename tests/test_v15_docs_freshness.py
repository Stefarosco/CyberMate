"""对外文档里的数字与选项，必须与当前产物一致。

三条都是真实发生过、而且**测试全绿时也没人发现**的漂移：
1. 发布说明写「67/94 份 `scheme` 判不出来」，实测是 78/91——分母对不上当前语料；
2. 使用手册把 `coverage` 当固定字段介绍，`--no-coverage` 一次都没提；
3. 报告说 HAR「name 与 value 都能逐字搜到」，但起始行是重建的（搜不到）。

判据一律现算，不读缓存。
"""

import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

CORPORA = ("data/real", "data/wire", "data/wire-tls")


def live_unknown_fraction():
    unknown = 0
    total = 0
    parts = []
    for name in CORPORA:
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", name, "--format", "json", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        n = len(payload["inputs"])
        u = (payload.get("summary") or {}).get("scheme_unknown")
        unknown += u
        total += n
        parts.append(f"{name.split('/')[-1]} {u}/{n}")
    return unknown, total, parts


class TestDocsStayFresh(unittest.TestCase):

    def test_scheme_unknown_number_in_release_notes_is_live(self):
        unknown, total, parts = live_unknown_fraction()
        text = (PROJECT_ROOT / "docs" / "1.5-发布说明.md").read_text(encoding="utf-8")
        expected = f"{unknown}/{total}"
        self.assertIn(expected, text,
                      f"发布说明里没有现算的 {expected}（{' + '.join(parts)}）——数字已过期")
        # 旧的错误口径不许再出现
        for stale in ("67/94", "在 94 份"):
            self.assertNotIn(stale, text, f"发布说明仍写着过期口径 {stale}")

    def test_no_coverage_option_is_documented(self):
        proc = subprocess.run([sys.executable, "-m", "src.report", "--help"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertIn("--no-coverage", proc.stdout, "CLI 里没有 --no-coverage，删掉这条守卫与文档对应段落")
        manual = (PROJECT_ROOT / "docs" / "使用手册.md").read_text(encoding="utf-8")
        self.assertIn("--no-coverage", manual, "使用手册没有介绍 --no-coverage（CLI 有、文档没有）")

    def test_har_scope_note_admits_start_line_is_rebuilt(self):
        import report as rp
        scope = "".join(rp.SCOPE_LINES)
        self.assertIn("起始行", scope,
                      "报告的检查范围必须说明 HAR 的起始行是重建的（文件里搜不到），"
                      "否则「都能逐字搜到」就是过度承诺")

    def test_readme_rule_count_matches_actions(self):
        """README 第一屏就写规则条数，它与 ACTIONS 脱钩过一次（33 vs 34，8/21 vs 8/22）。

        对外文档错一个分母，客户按 33 条核对就会以为工具漏跑了一条。
        """
        import actions
        groups = {}
        for rid in actions.ACTIONS:
            groups[rid.split(".")[0]] = groups.get(rid.split(".")[0], 0) + 1
        total = len(actions.ACTIONS)
        text = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"**{total} 条规则**", text,
                      f"README 没写现算的 {total} 条规则（实际 {groups}）")
        self.assertIn(f"响应头安全项（{groups['header']}）", text,
                      f"README 的分类计数与 ACTIONS 不符：应为 {groups}")

    def test_no_git_switch_is_documented_and_works(self):
        """V2/2 BOT：`unknown-commit` 这条形态谁都造不出来（工具自带绝对路径候选），
        而 `CYBERMATE_NO_GIT=1` 这个开关一直没人写进文档 —— 文档声称了一个验不了的状态。
        """
        manual = (PROJECT_ROOT / "docs" / "使用手册.md").read_text(encoding="utf-8")
        self.assertIn("CYBERMATE_NO_GIT=1", manual,
                      "手册没写怎么复现 unknown-commit：这条形态凭据不可自证")

        env = dict(os.environ, CYBERMATE_NO_GIT="1")
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", "data/real/py_httpbin_post.raw", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr[-200:])
        self.assertIn("unknown-commit", proc.stdout,
                      "文档让用户这么跑，但跑出来不是 unknown-commit —— 文档与实现分家")


if __name__ == "__main__":
    unittest.main()
