"""报告抬头的 `提交` 字段：三种情况必须分得开。

- 树里能跑 git 且是工作树 → `<sha>`（有未提交改动时 `<sha>+dirty`）
- git 能跑但不是工作树   → `not-a-git-worktree`
- 本机根本找不到能跑的 git → `unknown-commit`

这三者分开，是因为今晚真的踩过：裸 `"git"` 命中 `/mingw64/bin/git`（间歇 Permission
denied）时，`git_commit()` 直接写了 `not-a-git-worktree` —— 把「判不出」说成「没有」，
而这份报告是给客户看的，抬头写错等于出处写错。
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def run_py(code: str, env_extra: dict):
    env = {**os.environ, **env_extra}
    return subprocess.run([sys.executable, "-c", code], cwd=str(PROJECT_ROOT),
                          capture_output=True, text=True, env=env)


class TestCommitField(unittest.TestCase):

    CODE = ("import sys; sys.path.insert(0, 'src'); import report; "
            "print(report.git_commit())")

    def test_broken_git_in_path_does_not_lie(self):
        """PATH 里第一个 git 是坏的 —— 也不许写成 not-a-git-worktree。"""
        out = run_py(self.CODE, {"PATH": "/mingw64/bin:/usr/bin:/bin"})
        value = out.stdout.strip()
        self.assertEqual(out.returncode, 0, out.stderr[-300:])
        self.assertNotEqual(value, "not-a-git-worktree",
                            "本机有能跑的 git，这里却报『不是工作树』——判不出被写成了没有")
        self.assertRegex(value, r"^[0-9a-f]{7,}",
                         f"应给出真实提交号，实际 {value!r}")

    def test_no_git_at_all_is_reported_as_unknown_commit(self):
        out = run_py(self.CODE, {"CYBERMATE_NO_GIT": "1"})
        self.assertEqual(out.stdout.strip(), "unknown-commit",
                         "找不到 git 时必须写 unknown-commit（判不出），不能写 not-a-git-worktree")

    def test_non_worktree_is_still_named_as_such(self):
        with tempfile.TemporaryDirectory() as td:
            code = (f"import sys; sys.path.insert(0, r'{PROJECT_ROOT / 'src'}'); "
                    f"import report; print(report.git_commit(r'{td}'))")
            out = run_py(code, {})
        self.assertEqual(out.stdout.strip(), "not-a-git-worktree",
                         "目录确实不是工作树时，仍要说清楚是哪种情况")


if __name__ == "__main__":
    unittest.main()
