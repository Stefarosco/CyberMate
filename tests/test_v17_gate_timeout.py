"""台账 E1 / HERMES-08：门禁跑守卫必须带超时。

## 为什么有这条

门禁的职责是"证明代码没问题"。但它自己调用守卫时用的是
`subprocess.run(...)` **不带 timeout**——一旦某个守卫死循环，门禁会**永远挂着**：

- 不是红（没有失败）
- 不是绿（没有通过）
- CI 上表现为"一直没结果"，而这**恰好是最容易被忽略的状态**

护栏自己没有护栏，就是这一项。

## 判据（三条都在本文件里实测）

1. **挂死的守卫会被杀掉并判 FAIL**，而不是让门禁停在那里（反向锚，真跑 sleep）。
2. **超时是一条显式输出**（`[SEC-TIMEOUT]` + 秒数 + "这是失败，不是跳过"），
   因为"没输出"和"超时"在日志里长得一样。
3. **正常命令不受影响**：带超时的封装不能把快命令判成超时。

另外守一条**上限风险**：默认超时必须大于全量用例的真实耗时（实测约 540s），
否则门禁会把自己判超时——那比没有超时更糟。
"""
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import check_all  # noqa: E402  （tools 目录不是包，按现有用例的方式导入）


HANG = [sys.executable, "-c", "import time; time.sleep(999)"]
QUICK = [sys.executable, "-c", "print('ok')"]


class TestGateHasTimeout(unittest.TestCase):
    def setUp(self):
        check_all.RESULTS.clear()
        check_all.PRINTED_FAILURES.clear()

    # ---------------- 反向锚：真的会挂死 ----------------
    def test_hanging_guard_is_killed_and_recorded_as_fail(self):
        """反向锚：一个 sleep 999 的守卫必须被终止，且**记为 FAIL**。"""
        start = time.time()
        proc = check_all.run("假守卫·挂死", HANG, timeout=2)
        elapsed = time.time() - start

        self.assertTrue(getattr(proc, "timed_out", False),
                        "sleep 999 没被判超时——超时根本没生效")
        self.assertLess(elapsed, 30, f"超时用了 {elapsed:.1f}s，说明没在 2s 处切断")
        # 结局必须是 FAIL，且**进入** PRINTED_FAILURES（判决看打印出来的那行）
        self.assertEqual(check_all.RESULTS[-1][0], "假守卫·挂死")
        self.assertFalse(check_all.RESULTS[-1][1], "超时被记成了通过")
        self.assertIn("假守卫·挂死", check_all.PRINTED_FAILURES,
                      "超时没有进入失败清单——门禁会静默放过它")

    def test_timeout_output_is_explicit(self):
        """超时必须有明确输出：日志里"没输出"和"超时"不能长得一样。"""
        proc = check_all.run("假守卫·输出", HANG, timeout=2)
        self.assertIn("[SEC-TIMEOUT]", proc.stdout)
        self.assertIn("这是失败，不是跳过", proc.stdout)
        self.assertNotEqual(proc.returncode, 0, "超时的退出码必须是失败码")

    # ---------------- 不误伤：正常命令照旧通过 ----------------
    def test_quick_command_is_not_treated_as_timeout(self):
        proc = check_all.run("快命令", QUICK, timeout=60)
        self.assertFalse(getattr(proc, "timed_out", False))
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(check_all.RESULTS[-1][1], "快命令被误判成失败")

    def test_nonzero_exit_still_fails(self):
        """超时不是唯一的失败方式：正常结束但非零，仍要判 FAIL。"""
        proc = check_all.run("非零退出", [sys.executable, "-c", "raise SystemExit(3)"],
                             timeout=60)
        self.assertFalse(proc.timed_out)
        self.assertFalse(check_all.RESULTS[-1][1])

    # ---------------- 默认值必须够大 ----------------
    def test_default_timeout_exceeds_real_suite_time(self):
        """默认超时必须大于全量用例实测耗时（约 540s），否则门禁会把自己判死。"""
        self.assertGreaterEqual(check_all.DEFAULT_ITEM_TIMEOUT, 900,
                                "默认超时太短：全量用例实测约 540s，会误杀自己")

    def test_env_override_and_invalid_value(self):
        """环境变量可覆盖；非法值必须回落而不是崩掉门禁。"""
        old = os.environ.get(check_all.TIMEOUT_ENV)
        try:
            os.environ[check_all.TIMEOUT_ENV] = "3"
            self.assertEqual(check_all.item_timeout(), 3)
            os.environ[check_all.TIMEOUT_ENV] = "abc"
            self.assertEqual(check_all.item_timeout(), check_all.DEFAULT_ITEM_TIMEOUT,
                             "非法环境变量没有回落——门禁会因配置手误崩掉")
            os.environ[check_all.TIMEOUT_ENV] = "0"
            self.assertEqual(check_all.item_timeout(), 1, "上限应当至少 1 秒")
        finally:
            if old is None:
                os.environ.pop(check_all.TIMEOUT_ENV, None)
            else:
                os.environ[check_all.TIMEOUT_ENV] = old

    # ---------------- 覆盖检查：别再新增无超时的调用 ----------------
    def test_no_bare_subprocess_run_left_in_gate(self):
        """门禁里不得再有裸 `subprocess.run`（应统一走 subprocess_capture）。"""
        source = (PROJECT_ROOT / "tools" / "check_all.py").read_text(encoding="utf-8")
        # 允许 subprocess_capture 内部那一处
        occurrences = source.count("subprocess.run(")
        self.assertEqual(occurrences, 1,
                         f"check_all.py 里有 {occurrences} 处 subprocess.run，"
                         "应只剩 subprocess_capture 内部那一处（其余都要带超时）")

    def test_every_subprocess_run_in_run_tests_has_timeout(self):
        """E10：`tools/run_tests.py` 每处 subprocess.run 都必须在邻近几行内给出 timeout。"""
        path = PROJECT_ROOT / "tools" / "run_tests.py"
        lines = path.read_text(encoding="utf-8").splitlines()
        missing = []
        for i, line in enumerate(lines):
            if "subprocess.run(" not in line:
                continue
            # 调用可能跨行：往后看 6 行
            window = "\n".join(lines[i:i + 6])
            if "timeout=" not in window:
                missing.append((i + 1, line.strip()[:70]))
        self.assertEqual(missing, [],
                         "run_tests.py 里这些 subprocess.run 没有 timeout：\n"
                         + "\n".join(f"  :{n} {s}" for n, s in missing))

    def test_git_calls_fail_safe_when_status_times_out(self):
        """清理函数在「判不了状态」时必须不清（否则会删掉未提交的改动）。"""
        src = (PROJECT_ROOT / "tools" / "run_tests.py").read_text(encoding="utf-8")
        body = src[src.index("def clean_writes"):]
        body = body[:body.index("\ndef ", 10)] if "\ndef " in body[10:] else body
        self.assertIn("except subprocess.TimeoutExpired", body,
                      "clean_writes 没有处理 git status 超时")
        self.assertIn("return False", body, "clean_writes 超时后没有按「可能脏」返回 False")


if __name__ == "__main__":
    unittest.main()
