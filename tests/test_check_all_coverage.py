"""门禁本身也要被门禁管——而且不许出现"清单"。

历史（3BOT 报过三次同类）：`check_all.py` 原来是手工 `run("标签", ...)` 逐条登记，
于是"新加的守卫忘了接进门禁"是一个**结构性**漏洞：加的人不记得，就永远不跑。

现在改成**自注册**：`tools/*.py` 只要模块级写 `GATE_LABEL`，`check_all.py` 就自动发现并执行。
所以这里验的三件事，全部来自**事实**（实际输出 / 文件系统），不来自任何手写清单：

1. 实际跑起来的项 == 登记过的项（含 `--skip-slow` 的分支语义）；
2. 新放一个带 `GATE_LABEL` 的脚本进去、**不改 check_all**，它也必须被跑到；
3. `--skip-slow` 只能跳过标了 `GATE_SLOW` 的项，发布件检查不许被跳过。
"""

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLS = PROJECT_ROOT / "tools"

PROBE = (
    "import json, sys\n"
    "sys.path.insert(0, 'tools')\n"
    "import check_all\n"
    "print(json.dumps({'gates': check_all.discover_gates(),\n"
    "                  'inline': list(check_all.INLINE_LABELS),\n"
    "                  'inline_slow': list(check_all.INLINE_SLOW)}))\n"
)


def run_gate(*args, env=None):
    merged = dict(os.environ)
    if env:
        merged.update(env)
    proc = subprocess.run([sys.executable, "tools/check_all.py", *args],
                          cwd=str(PROJECT_ROOT), capture_output=True, text=True, env=merged)
    return proc.returncode, proc.stdout + proc.stderr


def executed_labels(output):
    return re.findall(r"^\[(?:PASS|FAIL)\] (.+)$", output, re.M)


def declared_gate_labels():
    """直接从 check_all 的发现函数取（与生产同一份代码，不复制逻辑）。"""
    proc = subprocess.run([sys.executable, "-c", PROBE], cwd=str(PROJECT_ROOT),
                          capture_output=True, text=True)
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    return payload["gates"], payload["inline"], payload["inline_slow"]


def module_level_gate_labels():
    """独立复算一遍：tools/*.py 里模块级 `GATE_LABEL = "..."` 的全集。"""
    labels = {}
    for path in sorted(TOOLS.glob("*.py")):
        if path.name == "check_all.py":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in tree.body:
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and getattr(node.targets[0], "id", "") == "GATE_LABEL"):
                labels[ast.literal_eval(node.value)] = path.name
    return labels


class TestGateSelfRegistration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # 上次运行被中断时可能留下探针脚本：它会被自动发现成门禁项，污染这一轮的口径。
        for stale in TOOLS.glob("zz_*probe*.py"):
            stale.unlink()
        cls.rc, cls.output = run_gate("--skip-slow")
        cls.executed = executed_labels(cls.output)
        cls.gates, cls.inline, cls.inline_slow = declared_gate_labels()

    def test_gate_passes(self):
        self.assertEqual(self.rc, 0, f"门禁没通过：{self.output[-500:]}")
        self.assertIn("全部通过", self.output)

    def test_discovery_matches_filesystem(self):
        """发现结果必须等于文件系统事实——多一个少一个都红，且不靠手写清单。"""
        on_disk = module_level_gate_labels()
        self.assertTrue(on_disk, "前置：tools/ 下应存在带 GATE_LABEL 的守卫脚本")
        discovered = {gate["label"] for gate in self.gates}
        self.assertEqual(discovered, set(on_disk),
                         f"发现 {discovered} != 磁盘上 {set(on_disk)}")

    def test_every_declared_item_actually_ran(self):
        """登记过 = 必须真的跑过。项目里少跑一项（被注释/改名/吞掉）立刻红。"""
        declared = set(self.inline) - set(self.inline_slow)
        declared |= {gate["label"] for gate in self.gates if not gate["slow"]}
        self.assertEqual(sorted(declared - set(self.executed)), [],
                         f"登记了但没执行：{sorted(declared - set(self.executed))}")

    def test_skip_slow_only_skips_marked_items(self):
        slow = {gate["label"] for gate in self.gates if gate["slow"]}
        for label in slow:
            self.assertNotIn(label, self.executed,
                             f"「{label}」标了 GATE_SLOW 却在 --skip-slow 下跑了")
        fast = {gate["label"] for gate in self.gates if not gate["slow"]}
        self.assertEqual(sorted(fast - set(self.executed)), [],
                         f"没标 GATE_SLOW 的项被跳过了：{sorted(fast - set(self.executed))}")

    def test_publish_check_is_never_skipped(self):
        """发布件检查是发布前唯一闸门，`--skip-slow` 不许跳过它。"""
        publish = [gate for gate in self.gates if gate["script"] == "publish_site.py"]
        self.assertEqual(len(publish), 1, "发布件检查必须是一个自注册门禁项")
        self.assertFalse(publish[0]["slow"], "publish_site 不能标 GATE_SLOW")
        self.assertIn(publish[0]["label"], self.executed)

    def test_no_duplicate_labels(self):
        duplicates = sorted({name for name in self.executed if self.executed.count(name) > 1})
        self.assertEqual(duplicates, [], f"同名检查出现两次（会掩盖其中一项失败）：{duplicates}")

    def test_item_count_matches_discovery(self):
        """项数必须等于"发现面 + 内联项 − 应跳过"，不用魔法数。

        原来写 `>= 7`：当时正好 7 项，少一个会掉到 6 才红；再加第 8 个守卫后
        少一个仍是 7 ≥ 7 → 彻底静默。下界魔法数只在你记得改它时才有效。
        """
        expected = {gate["label"] for gate in self.gates if not gate["slow"]}
        expected |= set(self.inline) - set(self.inline_slow)
        # 集合相等，不是只比长度：求和相等只证明总数没丢，集合相等才证明没有重复/错位。
        self.assertEqual(set(self.executed), expected,
                         f"执行项 {sorted(set(self.executed))} ≠ 发现面 {sorted(expected)}")
        self.assertGreaterEqual(len(expected), 1, "前置：发现面不该为空")

    def test_zap_layers_both_really_ran(self):
        """三层语义证据：ZAP 两个视角各跑一次（只有真跑才会各印一行 reconciled=）。

        这条不看标签表——**删掉 ZAP 那一层的 tuple 条目，这里会从 2 变 1**。
        """
        # 只数次数不够：还要确认两层各自身份与关键内容（wire 那层必须给出跨视角端口）
        self.assertIn("[PASS] ZAP 跨视角（data/wire）", self.output)
        self.assertIn("[PASS] ZAP 无交集（data/real）", self.output)
        wire_line = next(line for line in self.output.splitlines()
                         if "cross=" in line and "cross=None" not in line)
        self.assertIn("cross=[", wire_line, "wire 那层必须给出 cross_viewpoint_ports 列表，而不是空")
        self.assertIn("inputs=data/wire", self.output, "必须能看到 data/wire 那一层真的跑了")
        self.assertIn("inputs=data/real", self.output, "必须能看到 data/real 那一层真的跑了")
        wire = next(l for l in self.output.splitlines() if "inputs=data/wire" in l)
        real = next(l for l in self.output.splitlines() if "inputs=data/real" in l)
        self.assertNotEqual(wire.strip(), real.strip(), "两层的详情一模一样＝其中一层跑错了目录")
        occurrences = len(re.findall(r"reconciled=", self.output))
        self.assertEqual(occurrences, 2,
                         f"ZAP 只跑了 {occurrences} 层（应为 data/wire + data/real 各一次）")

    def test_corpus_summary_line_present(self):
        """真实语料那一项必须真的产出 inputs/ok/failed 统计，而不是只印个 PASS。"""
        self.assertIsNotNone(
            re.search(r"inputs \d+ / ok \d+ / failed \d+", self.output),
            "门禁输出里没有真实的 inputs/ok/failed 统计行")
        # 只验形状 → "永远通过"的改动不可检测。独立复算一遍再比对。
        import json as _json
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "real.json"
            subprocess.run([sys.executable, "-m", "src.report", "data/real",
                            "--format", "json", "--no-timestamp", "-o", str(out)],
                           cwd=str(PROJECT_ROOT), capture_output=True, text=True)
            summary = _json.loads(out.read_text(encoding="utf-8"))["summary"]
        expected = (f"inputs {summary['inputs']} / ok {summary['ok']} / "
                    f"failed {summary['failed']}")
        self.assertIn(expected, self.output,
                      f"门禁印出的统计与独立复算不一致（应为 {expected}）")

    def test_output_carries_state_fingerprint(self):
        """门禁输出必须自带"这是哪棵树"——HEAD + 工作树状态。

        评审方拿到一段输出就能确认它验的是哪棵树；否则"我看的是旧锚"这种事会反复发生。
        """
        match = re.search(
            r"^\[STATE\] HEAD ([0-9a-f]{7,}) ｜ 工作树 (干净|有未提交改动|有未跟踪文件) ｜ 门禁目录 (.+)$",
            self.output, re.M)
        if match is None:
            # v1.5：git 不可用时门禁必须写「HEAD unknown ｜ 工作树 未知（git 不可用）」
            # 并出 [WARN]，这是诚实降级，不是缺指纹。**不许**再退化成「HEAD unknown ｜ 干净」。
            degraded = re.search(
                r"^\[STATE\] HEAD unknown ｜ 工作树 未知（git 不可用） ｜ 门禁目录 (.+)$",
                self.output, re.M)
            self.assertIsNotNone(
                degraded, f"输出里既没有状态指纹、也不是诚实的降级形态：{self.output.splitlines()[:3]}")
            self.assertIn("[WARN] git 不可用", self.output,
                          "降级时必须出 [WARN]，否则读者不知道这条结果对不上任何提交")
            self.assertNotIn("工作树 干净", self.output,
                             "git 不可用时不许声称工作树干净")
            self.skipTest("本机 git 不可用：已确认门禁诚实降级为「未知」")
        # 只验形状不够：写死一个 sha 也会绿。必须等于真实的 HEAD。
        # 取 HEAD 也走 tools/git_bin.py：PATH 上的 git 可能正好是坏的那个，
        # 那会让"真实 HEAD"取空、断言变成拿空串比空串。
        from tools.git_bin import git as _git
        head_run = _git(["rev-parse", "--short", "HEAD"], cwd=str(PROJECT_ROOT))
        self.assertIsNotNone(head_run, "本机没有任何能跑的 git：这条用例已在上面的降级分支处理，不该走到这里")
        real = head_run.stdout.strip()
        self.assertTrue(real, "取到的真实 HEAD 为空，比较无意义")
        self.assertEqual(match.group(1), real, "指纹里的 HEAD 与真实 HEAD 不一致（写死或没取到）")
        self.assertIn("门禁目录", match.group(0), "指纹必须带本次扫描的门禁目录")
        self.assertIn("默认", match.group(3), "正常运行时门禁目录应为默认的 tools/")

    def test_failure_has_a_second_independent_source(self):
        """判决不许只依赖 RESULTS：`record()` 记失败时必须同时进 PRINTED_FAILURES。

        评审方的变异：删掉 record() 里的 RESULTS.append →
        告警照打、判决却是绿的。第二来源就是为这一刻存在的。
        """
        sys.path.insert(0, str(TOOLS))
        import check_all
        check_all.RESULTS.clear()
        check_all.PRINTED_FAILURES.clear()
        check_all.record("假失败探针", False, "detail")
        self.assertIn("假失败探针", check_all.PRINTED_FAILURES,
                      "record() 失败时必须进 PRINTED_FAILURES（否则判决仍会绿）")
        check_all.PRINTED_FAILURES.clear()
        check_all.RESULTS.clear()

    def test_alarm_and_verdict_share_one_source(self):
        """告警与判决必须同源：打印了 [FAIL] 就必须 rc!=0，反之亦然。

        这是评审方那处变异的正解——它把 record() 改成"打印 FAIL 但仍记 True"，
        于是告警响了、判决却是绿的，而所有断言都在看标签。
        """
        has_fail = "[FAIL]" in self.output
        self.assertEqual(has_fail, self.rc != 0,
                         f"告警与判决不同源：输出含 [FAIL]={has_fail}，rc={self.rc}")

    def test_reported_count_matches_printed_lines(self):
        """打印的 [PASS] 行数必须等于门禁自报的项数——"半删"变异的正解。

        评审方那处变异：删掉 RESULTS.append、留下 print →
        输出 7 行 [PASS]，自报"全部通过（6 项）"，两条冗余互相掩护，没人发现。
        """
        total = re.search(r"全部通过（(\d+) 项）", self.output)
        if total:
            self.assertEqual(len(re.findall(r"^\[PASS\] ", self.output, re.M)),
                             int(total.group(1)),
                             "打印的 [PASS] 行数与自报项数不一致（有项打印了但没计入）")
        failed = re.search(r"未通过 (\d+) 项", self.output)
        if failed:
            self.assertEqual(len(re.findall(r"^\[FAIL\] ", self.output, re.M)),
                             int(failed.group(1)),
                             "打印的 [FAIL] 行数与自报失败项数不一致")

    def test_meta_file_has_no_hardcoded_checklist(self):
        """本文件不许回退成"手写清单"——判据是**递归找真标签**，不是挑某种字面形态。

        只认"字符串元组"会被 `[("a","b","c")]` 这类结构绕过（实测过），
        所以这里递归 ast.walk 收集所有字符串常量，与 tools/ 里实际发现的标签求交。
        """
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        gate_labels = {gate["label"] for gate in self.gates}
        strings = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                strings.add(node.value)
        hits = sorted(strings & gate_labels)
        self.assertEqual(hits, [], f"本文件里出现了门禁标签的字面量（等于手写清单）：{hits}")

    def test_corpus_item_is_registered_for_recount(self):
        """语料项必须在**登记表**里登记独立复算。

        为什么不再查 `verify=` keyword：3BOT 变异证明 keyword 能被静默删掉，
        而删掉之后正常数据下没有任何东西会红。改成登记表后：
        删登记条目 → "复核 N 项" 归零 → 门禁末尾自检红。
        """
        sys.path.insert(0, str(TOOLS))
        import check_all
        self.assertTrue(callable(check_all.RECOUNT_MAP.get("真实语料 failed==0")),
                        "登记表里没有语料项的复核函数（被删或被置空）")

    def test_inline_self_check_is_visible_when_healthy(self):
        """守卫必须以"通过"的形态出现在输出里，不能只在坏的时候说话。

        3BOT：原来 `if inline_problems: record(...)` —— 健康树上一个字都不打印，
        于是整段可以删掉而无人察觉，删掉后 --skip-slow 又失去兜底。
        """
        self.assertIn("[PASS] 内联项形态自检", self.output,
                      "健康树上必须能看到这项自检（否则它可被静默删除）")

    def test_recount_count_is_printed(self):
        """门禁输出必须出现 "复核 N 项（独立复算）"，且 N >= 1。

        `--skip-slow` 时测试不跑，这行是读输出的人唯一能看到的"复核发生过"。
        """
        match = re.search(r"复核 (\d+) 项（独立复算）", self.output)
        self.assertIsNotNone(match, "门禁输出里没有复核计数")
        self.assertGreaterEqual(int(match.group(1)), 1, "本轮没有发生任何独立复核")

    def test_verify_hook_actually_executes(self):
        """反向锚：钩子返回不一致时必须产生 [FAIL]·复核；一致时不许误报。

        直接 import check_all 调 record()，证明钩子没有因为 `if verify is not None and ok`
        或别的短路而形同虚设。
        """
        sys.path.insert(0, str(TOOLS))
        import check_all
        check_all.RESULTS.clear()
        check_all.PRINTED_FAILURES.clear()
        check_all.record("探针项", True, "x=1", verify=lambda declared: "x=2")
        failed = [name for name, ok, _ in check_all.RESULTS if not ok]
        self.assertIn("探针项·复核", failed, "钩子没有真的跑（不一致却没人红）")

        check_all.RESULTS.clear()
        check_all.PRINTED_FAILURES.clear()
        check_all.record("探针项", True, "x=1", verify=lambda declared: "x=1")
        failed = [name for name, ok, _ in check_all.RESULTS if not ok]
        self.assertEqual(failed, [], "钩子一致时不该误报")
        check_all.RESULTS.clear()
        check_all.PRINTED_FAILURES.clear()

    def test_recount_agrees_with_what_gate_printed(self):
        """正例：recount_corpus() 在正常树上必须与门禁印出来的数字一致，否则钩子永远红。"""
        sys.path.insert(0, str(TOOLS))
        import check_all
        recounted = check_all.recount_corpus()
        self.assertIn(recounted, self.output,
                      f"复算结果「{recounted}」没出现在门禁输出里——钩子会误报")

    def _sandbox_with_all_gates(self):
        """沙盒里**先放齐期望表中的全部 gate**。

        新契约下"缺一个脚本"就会红，若沙盒只有探针，测到的永远是"找不到"，
        测不出我们真正要验的那件事。
        """
        sys.path.insert(0, str(TOOLS))
        import check_all as gate_mod
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        root = Path(sandbox.name)
        for idx, label in enumerate(gate_mod.EXPECTED_GATES, start=1):
            slow = label in gate_mod.EXPECTED_SLOW
            (root / f"g{idx}.py").write_text(
                "import sys\n"
                f"GATE_LABEL = {label!r}\nGATE_ORDER = {idx}\nGATE_SLOW = {slow!r}\n"
                "sys.exit(0)\n", encoding="utf-8")
        return root

    @staticmethod
    def _gate_env(root):
        return {"CYBERMATE_TOOLS_DIR": str(root),
                "CYBERMATE_REGISTRY_ONLY": "1",   # 零副作用：只验登记判据
                "PYTHONDONTWRITEBYTECODE": "1"}

    @staticmethod
    def _planned_labels(output):
        """`[EXEC]` 行 = 本轮按计划会跑的项（**不是** PASS，那些项根本没跑）。"""
        return re.findall(r"^\[EXEC\] (.+)$", output, re.M)

    def test_new_guard_must_be_registered_even_though_it_is_discovered(self):
        """1.7-批次02 契约变更：守卫仍会被自动发现，但**必须显式登记**。

        旧契约是"放进 `tools/` 就生效"。那等于把**期望集交给被测对象自己提供**——
        删掉登记项与执行项会同时缩水、差集恒空，于是"少跑一项"永远发现不了
        （HERMES-01，P0）。新契约：发现归发现，未登记就红，并点名要改哪张表。
        """
        root = self._sandbox_with_all_gates()
        probe = root / "zz_selfreg_probe.py"
        probe.write_text(
            "import sys\n"
            'GATE_LABEL = "自注册探针（测试用）"\n'
            "GATE_ORDER = 99\n"
            "sys.exit(0)\n", encoding="utf-8")

        rc, out = run_gate("--skip-slow", "--allow-stub-tools", env=self._gate_env(root))
        self.assertNotEqual(rc, 0, "未登记的新守卫被直接接受 —— 期望集又交回给被测对象了")
        self.assertIn("自注册探针（测试用）", out, "新守卫根本没被发现（自注册退化成了清单）")
        self.assertIn("没登记", out)
        self.assertIn("EXPECTED_GATES", out, "报错必须告诉人该改哪张表")

    def test_gate_slow_semantics_with_a_probe(self):
        """`--skip-slow` 的语义：标了 `GATE_SLOW` 的项不执行，其余照跑。"""
        root = self._sandbox_with_all_gates()
        (root / "zz_slow_probe.py").write_text(
            "GATE_LABEL = '慢探针（测试用）'\nGATE_ORDER = 98\nGATE_SLOW = True\n",
            encoding="utf-8")
        env = self._gate_env(root)

        _, out_skip = run_gate("--skip-slow", "--allow-stub-tools", env=env)
        _, out_full = run_gate("--skip-tests", "--allow-stub-tools", env=env)
        self.assertNotIn("慢探针（测试用）", self._planned_labels(out_skip),
                         "标了 GATE_SLOW 的项在 --skip-slow 下不许执行")
        self.assertIn("慢探针（测试用）", self._planned_labels(out_full),
                      "不带 --skip-slow 时必须执行")
        # 两轮都会因"登记"判据红——这条只验 skip 语义，所以断言红在对的地方
        # （两种文案都存在：「发现到未登记的门禁」与「执行了但没登记」，故用共同子串）
        self.assertIn("登记", out_skip)
        self.assertIn("登记", out_full)

    def test_failing_guard_turns_gate_red(self):
        """变异验证：守卫失败时门禁必须红，且**红在它自己身上**。

        注意：只断言 `rc != 0` 是不够的——新契约下"未登记"也会让门禁红，
        那样这条会因错误的原因通过。所以必须跑真模式并断言该守卫被判 `[FAIL]`。
        """
        root = self._sandbox_with_all_gates()
        probe = root / "zz_failing_probe.py"
        probe.write_text(
            "import sys\n"
            'GATE_LABEL = "故意失败的探针（测试用）"\n'
            "GATE_ORDER = 97\n"
            "sys.exit(3)\n",
            encoding="utf-8")
        # 真模式（不设 REGISTRY_ONLY）：要让守卫真的被执行
        rc, out = run_gate("--skip-slow", "--allow-stub-tools",
                           env={"CYBERMATE_TOOLS_DIR": str(root),
                                "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertNotEqual(rc, 0, "守卫退出码 3 却全绿")
        self.assertIn("[FAIL] 故意失败的探针（测试用）", out,
                      "门禁红是红了，但不是红在这个守卫上")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
