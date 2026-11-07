"""HERMES-10：门禁的红必须能被直接读懂。

第二批为此付出过代价：`run()` 在判红时只回显子进程 stdout 的**末两行**，失败用例名
被截掉。于是"红在哪"无法从门禁输出读出，我为同一件事跑了 7 次全量门禁（约 10 分钟/次），
其中 5 次归因错误。

修法：判红时从输出里提取 `FAIL:` / `ERROR:` 行，逐条打印用例名；提取不到就明说
「未从输出中提取到失败用例名」，**不许静默为空**。

成对判据（PROTOCOL 规则 14）
---------------------------
- 正向：有失败时必须出现失败用例名
- 反向：全绿时不得出现任何「失败项」行（防"总是打印一堆候选"）
"""

import contextlib
import io
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import check_all as gate  # noqa: E402


SAMPLE_FAILURE = """
......F....
======================================================================
FAIL: test_malformed_set_cookie_marks_cookie_rules_skipped (tests.test_x.TestY.test_z)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "x.py", line 1, in <module>
AssertionError: 应为 skipped
======================================================================
ERROR: test_boom (tests.test_x.TestY)
----------------------------------------------------------------------
RuntimeError: boom
"""


class TestFailureLineExtraction(unittest.TestCase):
    def test_extracts_fail_and_error_names(self):
        names = gate.failure_lines(SAMPLE_FAILURE)
        self.assertIn("test_malformed_set_cookie_marks_cookie_rules_skipped", names)
        self.assertIn("test_boom", names)

    def test_green_output_yields_nothing(self):
        green = "....\n\nRan 13 tests in 8.4s\n\nOK\n"
        self.assertEqual(gate.failure_lines(green), [])


class TestRunPrintsFailureNames(unittest.TestCase):
    """`run()` 判红时，失败用例名必须**原样出现在门禁自己的输出里**。"""

    def _capture(self, code):
        before = len(gate.RESULTS)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            gate.run("假套件", [sys.executable, "-c", code], scan_fail_lines=False)
        del gate.RESULTS[before:]
        if "假套件" in gate.PRINTED_FAILURES:
            gate.PRINTED_FAILURES.remove("假套件")
        return buf.getvalue()

    def test_failing_command_prints_its_failing_test_name(self):
        out = self._capture(
            "import sys\n"
            "print('FAIL: test_my_case (tests.test_x.TestY.test_my_case)')\n"
            "sys.exit(1)\n")
        self.assertIn("test_my_case", out,
                      "门禁判红了，却没把失败用例名打出来 —— 下一个人只能重跑一遍")

    def test_green_command_prints_no_failure_heading(self):
        out = self._capture("print('Ran 3 tests\\n\\nOK')\n")
        self.assertNotIn("失败项", out, "全绿时不该打印失败项清单（会变成噪声）")

    def test_unparseable_failure_is_stated_not_silent(self):
        """提取不到失败名时，必须明说，不许静默留空。"""
        out = self._capture("import sys\nprint('some noise')\nsys.exit(2)\n")
        self.assertIn("未从输出中提取到失败用例名", out,
                      "非标准失败输出被静默吞掉了")


if __name__ == "__main__":
    unittest.main()
