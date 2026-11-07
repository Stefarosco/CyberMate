# -*- coding: utf-8 -*-
"""`gen_baseline.py` 的 CLI 只有两种模式：写、`--check`。别的一律拒绝。

起因（V2 踩到）：为看用法跑了 `--help`，脚本不认识这个参数，
`"--check" in argv` 为假 → 走进写分支 → **基线被无声重写**。
一个"会写文件"的工具，看不懂参数时最危险的默认动作就是"照做"。
"""
from __future__ import annotations

import hashlib
import pathlib
import subprocess
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "tools" / "gen_baseline.py"
TARGET = PROJECT_ROOT / "tools" / "baseline_2.4.txt"


def _run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args],
                          cwd=str(PROJECT_ROOT), capture_output=True, text=True)


class TestGenBaselineCliRejectsUnknownArgs(unittest.TestCase):

    def setUp(self):
        self.before = hashlib.sha256(TARGET.read_bytes()).hexdigest()

    def assert_untouched(self):
        self.assertEqual(hashlib.sha256(TARGET.read_bytes()).hexdigest(), self.before,
                         "基线文件被改写了——未知参数不许触发写操作")

    def test_help_does_not_rewrite(self):
        proc = _run("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--check", proc.stdout)
        self.assert_untouched()

    def test_unknown_flag_is_refused(self):
        proc = _run("--force")
        self.assertEqual(proc.returncode, 2, proc.stderr[-200:])
        self.assertIn("未知参数", proc.stderr)
        self.assert_untouched()

    def test_positional_arg_is_refused(self):
        proc = _run("write")
        self.assertEqual(proc.returncode, 2)
        self.assert_untouched()

    def test_check_still_works(self):
        proc = _run("--check")
        self.assertIn(proc.returncode, (0, 1), proc.stderr[-200:])
        self.assert_untouched()


if __name__ == "__main__":
    unittest.main()
