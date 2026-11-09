"""门禁自证（HERMES-01，P0）：**期望集不能由被测对象自己提供**。

缺陷是什么
----------
1.6 的登记自检是：

    declared = INLINE_LABELS ∪ {gate["label"] for gate in discover_gates()}
    missing  = declared - executed

`declared` 来自**自动发现**。于是把「登记项」和「执行项」**一起删掉**（删掉一个
gate 脚本、或抹掉它的 `GATE_LABEL`）时，`declared` 与 `executed` **同时缩水**，
差集为空 → **全绿**，只是项数悄悄从 11 变成 10。

实测（1.6）：
    正常                  → 全部通过（12 项）
    只删执行块            → [FAIL] 门禁登记自检（有牙）
    登记+执行一起删        → **全部通过（10 项），零红**   ← 这就是 P0

修法（本文件钉的三条）
----------------------
1. **项数下限** `MIN_ITEMS`：少跑就一定红，不依赖任何发现机制。
2. **标签指纹**：对**静态字面表**排序取 sha256，与本文件里的常量比对。
3. **指纹不能自证**：期望集是人维护的字面表；被测对象（`tools/*.py` 的
   `GATE_LABEL`）**不能**证明它。改期望表必须同时改指纹常量——一处改动变两处，
   评审看得见。

三条破坏性验证（不许只验正常路径）
--------------------------------
① 只删执行项 → 红（`verify_registry` 直接验，`executed ⊂ expected`）
② 登记+执行一起删 → **仍红**（端到端：真删一个 gate 脚本文件）
③ 正常 → 绿（端到端：占位 gate 目录完整）
"""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import check_all as gate  # noqa: E402

# 端到端用占位 gate：只做「声明 + 立刻成功」，不产生任何副作用。
# **六项全建**（含慢项）：`--skip-slow` 只是"不跑"，慢项的文件仍必须在盘上——
# 否则"删掉慢项脚本"就能在该 flag 下逃逸。
ALL_GATES = tuple(
    (label, label in gate.EXPECTED_SLOW) for label in gate.EXPECTED_GATES)


def _write_stub(directory: pathlib.Path, label: str, order: int, slow: bool):
    body = (
        "import sys\n"
        f"GATE_LABEL = {label!r}\n"
        f"GATE_ORDER = {order}\n"
        f"GATE_SLOW = {slow!r}\n"
        "sys.exit(0)\n"
    )
    (directory / f"stub_{order}.py").write_text(body, encoding="utf-8")


class TestRegistryLogic(unittest.TestCase):
    """判据本身：缺 / 多 / 指纹 / 下限，四条各自能红。"""

    def _expected(self, **kwargs):
        return gate.expected_labels(**kwargs)

    def test_normal_passes(self):
        expected = self._expected()
        self.assertEqual(len(expected), 12, "无 flag 应为 12 项")
        ok, problems = gate.verify_registry(sorted(expected))
        self.assertTrue(ok, problems)

    def test_skip_flags_shrink_expectation(self):
        self.assertEqual(len(self._expected(skip_tests=True)), 11)
        self.assertEqual(len(self._expected(skip_slow=True)), 10)
        self.assertEqual(len(self._expected(skip_slow=True, skip_tests=True)), 10)

    def test_missing_execution_fails(self):
        """① 只删执行项：期望还在，执行没了 → 必须红。"""
        expected = self._expected()
        victim = "结论与聚合探针"
        executed = sorted(expected - {victim})
        ok, problems = gate.verify_registry(executed)
        self.assertFalse(ok, "只删执行项却判绿 —— 门禁没牙")
        self.assertTrue(any(victim in p for p in problems), problems)

    def test_unregistered_gate_fails(self):
        """新增门禁必须登记：执行了但不在静态表里 → 红。"""
        executed = sorted(self._expected()) + ["某个新门禁"]
        ok, problems = gate.verify_registry(executed)
        self.assertFalse(ok)
        self.assertTrue(any("没登记" in p for p in problems), problems)

    def test_fingerprint_mismatch_fails(self):
        """改了期望表却没同步指纹 → 红（指纹不是从发现结果算出来的）。"""
        with mock.patch.object(gate, "EXPECTED_FINGERPRINT", "0" * 64):
            ok, problems = gate.verify_registry(sorted(self._expected()))
        self.assertFalse(ok)
        self.assertTrue(any("指纹" in p for p in problems), problems)

    def test_count_floor_fails(self):
        """项数下限是第二意见：即使逐个标签都"对得上"，数量少了也红。"""
        executed = sorted(self._expected())[:gate.MIN_ITEMS_BY_FLAGS[(False, False)] - 1]
        ok, problems = gate.verify_registry(executed)
        self.assertFalse(ok)
        self.assertTrue(any("下限" in p for p in problems), problems)

    def test_duplicate_label_fails(self):
        executed = sorted(self._expected())
        ok, problems = gate.verify_registry(executed + [executed[0]])
        self.assertFalse(ok)
        self.assertTrue(any("同名" in p for p in problems), problems)


class TestDestructiveEndToEnd(unittest.TestCase):
    """②③ 真的动文件：删掉一个 gate 脚本，门禁必须红；目录完整，必须绿。

    用 `CYBERMATE_TOOLS_DIR` 指向占位目录，`--skip-slow` 只跑 4 个 inline 检查。
    占位 gate 立即退出，**不碰 docs/**（真 gate 会写产物，测试里绝不能跑）。
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tools = pathlib.Path(self._tmp.name) / "tools"
        self.tools.mkdir()
        for idx, (label, slow) in enumerate(ALL_GATES, start=1):
            _write_stub(self.tools, label, idx, slow)
        self.addCleanup(self._tmp.cleanup)

    def _run(self, extra=("--allow-stub-tools",)):
        env = dict(os.environ)
        env["CYBERMATE_TOOLS_DIR"] = str(self.tools)
        env["CYBERMATE_REGISTRY_ONLY"] = "1"   # 只验登记判据，不跑真实检查（零副作用）
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, str(ROOT / "tools" / "check_all.py"), "--skip-slow", *extra],
            cwd=str(ROOT), env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=600)

    def test_complete_stub_dir_passes(self):
        """③ 正常状态：门禁必须通过（否则下面那条红就没有意义）。"""
        proc = self._run()
        self.assertEqual(proc.returncode, 0,
                         f"占位目录完整却红了：{proc.stdout[-1500:]}{proc.stderr[-800:]}")
        self.assertIn("全部通过", proc.stdout)

    def test_deleted_gate_script_fails(self):
        """② 登记项与执行项**一起**删掉（真删文件）→ 仍必须红。

        这是 1.6 的 P0 复现路径：删掉 `check_totals.py` 后，自动发现与执行同时
        少一项，旧实现的全绿、项数从 9 变 8。新实现靠静态表抓住它。
        """
        victim = "结论与聚合探针"
        self.assertIn(victim, gate.EXPECTED_GATES, "占位集合里必须包含用来删的那一项")
        for path in self.tools.glob("stub_*.py"):
            if victim in path.read_text(encoding="utf-8"):
                path.unlink()
                break
        else:
            self.fail("没有找到对应的占位脚本")

        proc = self._run()
        self.assertNotEqual(proc.returncode, 0,
                            "登记项与执行项一起删掉却仍然全绿 —— P0 未修好")
        combined = proc.stdout + proc.stderr
        self.assertIn("找不到", combined)
        self.assertIn(victim, combined)

    def test_deleted_slow_gate_still_fails_under_skip_slow(self):
        """慢项 gate 的文件被删，`--skip-slow` 下也必须红。

        "这一项本轮不跑" ≠ "这一项的文件没了"。原实现把慢项从期望集里剔掉，
        等于给了一条逃逸路径：只要 CI 一直带 `--skip-slow`，删掉慢项脚本永不被发现。
        """
        victim = next(label for label in gate.EXPECTED_GATES
                      if label in gate.EXPECTED_SLOW and label != "全量用例")
        for path in self.tools.glob("stub_*.py"):
            if victim in path.read_text(encoding="utf-8"):
                path.unlink()
                break
        else:
            self.fail(f"没有找到 {victim} 的占位脚本")

        proc = self._run()
        self.assertNotEqual(proc.returncode, 0,
                            f"--skip-slow 下删掉慢项 {victim} 仍全绿 —— 存在逃逸路径")
        self.assertIn(victim, proc.stdout + proc.stderr)


    def test_redirected_tools_without_flag_is_red(self):
        """重定向门禁目录但没给 `--allow-stub-tools` → 必须红（4-bot E1，P1）。

        修前一个环境变量就能把 6 个门禁全换成空壳，输出照样写「全部通过」。
        """
        proc = self._run(extra=())
        self.assertNotEqual(proc.returncode, 0,
                            "重定向门禁目录却没有显式授权，仍全绿 —— 整套门禁可被静音")
        self.assertIn("--allow-stub-tools", proc.stdout + proc.stderr)


class TestGateFailureDetection(unittest.TestCase):
    """守卫怎么表达"我失败了"——这是 2-bot 打穿的逃逸，必须钉死。

    修前：`run()` 只看 `returncode`。一个只 `print("[FAIL]")` 却 `exit 0` 的守卫
    会被记成 PASS，于是"检查明明报了红"和"全绿结论"同时存在。
    """

    def _run_and_restore(self, name, code, scan=False):
        before = len(gate.RESULTS)
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            gate.run(name, [sys.executable, "-c", code], scan_fail_lines=scan)
            added = gate.RESULTS[before:]
        del gate.RESULTS[before:]
        if name in gate.PRINTED_FAILURES:
            gate.PRINTED_FAILURES.remove(name)
        return added

    def test_prints_fail_but_exits_zero_is_failure(self):
        """gate 只 print [FAIL] 却 exit 0 → 必须判失败（2-bot 打穿的逃逸）。"""
        added = self._run_and_restore("假门禁-只print", "print('[FAIL] 我故意失败')", scan=True)
        self.assertEqual(len(added), 1)
        self.assertFalse(added[0][1],
                         "只 print [FAIL] 却 exit 0 被记成 PASS —— 逃逸未堵")

    def test_test_suite_output_is_not_scanned_for_fail_lines(self):
        """**反向锚**：测试套件回显门禁的 `[FAIL]` 行时，不得把套件本身判红。

        实测踩过：全量用例单跑 `Ran 2223 tests — OK`（exit 0），
        但门禁把它判红——因为套件的 stdout 里带着我们用例回显的 `[FAIL] 门禁登记自检`。
        所以扫描必须按用途开关，不能无条件开。
        """
        added = self._run_and_restore("假套件-回显FAIL", "print('[FAIL] 门禁登记自检')", scan=False)
        self.assertTrue(added[0][1],
                        "套件只是回显了 [FAIL] 文本就被判红 —— 会造出假红")

    def test_exit_nonzero_is_failure(self):
        added = self._run_and_restore("假门禁-退出码", "raise SystemExit(1)", scan=True)
        self.assertFalse(added[0][1])

    def test_normal_gate_is_pass(self):
        added = self._run_and_restore("假门禁-正常", "print('ok')", scan=True)
        self.assertTrue(added[0][1], "正常守卫被判红 —— 误报")

    def test_fail_line_must_start_the_line(self):
        """正文里提到 `[FAIL]` 不算失败，只认行首——否则会误伤输出示例。"""
        added = self._run_and_restore("假门禁-正文提及", "print('规则说明：[FAIL] 表示失败')", scan=True)
        self.assertTrue(added[0][1], "正文提及 [FAIL] 被误判为失败")


if __name__ == "__main__":
    unittest.main()
