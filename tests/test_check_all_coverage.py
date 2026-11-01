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
import re
import subprocess
import sys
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


def run_gate(*args):
    proc = subprocess.run([sys.executable, "tools/check_all.py", *args],
                          cwd=str(PROJECT_ROOT), capture_output=True, text=True)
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

    def test_at_least_seven_items(self):
        """独立于登记表的数量下限：连 INLINE 表一起被删也会被这条兜住。"""
        self.assertGreaterEqual(len(self.executed), 7,
                                f"门禁只跑了 {len(self.executed)} 项：{self.executed}")

    def test_zap_layers_both_really_ran(self):
        """三层语义证据：ZAP 两个视角各跑一次（只有真跑才会各印一行 reconciled=）。

        这条不看标签表——**删掉 ZAP 那一层的 tuple 条目，这里会从 2 变 1**。
        """
        occurrences = len(re.findall(r"reconciled=", self.output))
        self.assertEqual(occurrences, 2,
                         f"ZAP 只跑了 {occurrences} 层（应为 data/wire + data/real 各一次）")

    def test_corpus_summary_line_present(self):
        """真实语料那一项必须真的产出 inputs/ok/failed 统计，而不是只印个 PASS。"""
        self.assertIsNotNone(
            re.search(r"inputs \d+ / ok \d+ / failed \d+", self.output),
            "门禁输出里没有真实的 inputs/ok/failed 统计行")

    def test_new_guard_is_picked_up_without_editing_check_all(self):
        """变异验证：放一个只写 GATE_LABEL 的脚本进去，不改 check_all 也必须被跑到。"""
        probe = TOOLS / "zz_selfreg_probe.py"
        probe.write_text(
            "import sys\n"
            'GATE_LABEL = "自注册探针（测试用）"\n'
            "GATE_ORDER = 9\n"
            "sys.exit(0)\n",
            encoding="utf-8")
        try:
            rc, output = run_gate("--skip-slow")
            labels = executed_labels(output)
            self.assertEqual(rc, 0, f"探针脚本让门禁变红了：{output[-400:]}")
            self.assertIn("自注册探针（测试用）", labels,
                          "新守卫没被自动发现——自注册又退化成清单了")
        finally:
            probe.unlink()

    def test_failing_guard_turns_gate_red(self):
        """变异验证：自注册项失败时门禁必须红（不能"调用了但忽略退出码"）。"""
        probe = TOOLS / "zz_failing_probe.py"
        probe.write_text(
            "import sys\n"
            'GATE_LABEL = "故意失败的探针（测试用）"\n'
            "GATE_ORDER = 9\n"
            "sys.exit(3)\n",
            encoding="utf-8")
        try:
            rc, output = run_gate("--skip-slow")
            self.assertEqual(rc, 1, "守卫返回非 0 时门禁必须失败")
            self.assertIn("[FAIL] 故意失败的探针（测试用）", output)
            self.assertIn("未通过", output)
        finally:
            probe.unlink()


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
