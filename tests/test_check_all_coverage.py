"""门禁本身也要被门禁管：每个已有守卫都必须出现在 `tools/check_all.py` 里。

3BOT 的原话：

> 它和新加的遮罩守卫、站点一致性守卫是三兄弟：**都能抓错，但只有进了 `check_all` 的才会每次都被跑。**

所以这里不查"守卫对不对"（那是各自主文件的事），只查**它有没有被调用**。
这把"记得跑"变成"每次都会跑"，并且防止下次有人加了守卫却忘了接进流水线。
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CHECK_ALL = PROJECT_ROOT / "tools" / "check_all.py"

# 语义上不能没有的检查（不是全部清单——全部清单来自**实际输出**）
MUST_HAVE = (
    "渲染基线 --check",
    "四节守恒探针",
    "结论与聚合探针",
    "发布件一致性",
    "真实语料 failed==0",
)


def run_gate() -> str:
    proc = subprocess.run([sys.executable, "tools/check_all.py", "--skip-slow"],
                          cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    return proc.stdout + proc.stderr


def executed_labels(output: str):
    return re.findall(r"^\[(?:PASS|FAIL)\] (.+)$", output, re.M)


def declared_run_labels():
    """源码里通过 `run("标签", ...)` 声明的检查名。"""
    return re.findall(r"run\(\s*\"([^\"]+)\"", CHECK_ALL.read_text(encoding="utf-8"))


def skipped_labels():
    """解析 `if not args.skip_slow:` 分支里声明的检查名（这些在 --skip-slow 下应被跳过）。"""
    lines = CHECK_ALL.read_text(encoding="utf-8").splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip().startswith("if not args.skip_slow"))
    except StopIteration:
        return set()
    base_indent = len(lines[start]) - len(lines[start].lstrip())
    labels = set()
    for line in lines[start + 1:]:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= base_indent:
            break
        labels.update(re.findall(r"run\(\s*\"([^\"]+)\"", line))
    return labels


class TestCheckAllCoversEveryGuard(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.output = run_gate()
        cls.labels = executed_labels(cls.output)

    def test_gate_actually_passes(self):
        self.assertIn("全部通过", self.output,
                      f"门禁没通过，输出尾部：{self.output[-400:]}")

    def test_executed_labels_at_least_seven(self):
        """项数来自**实际输出**，不是手写清单——加第 9 项而忘了登记，这里会红。"""
        self.assertGreaterEqual(len(self.labels), 7,
                                f"门禁只跑了 {len(self.labels)} 项：{self.labels}")

    def test_must_have_checks_present(self):
        missing = [name for name in MUST_HAVE if name not in self.labels]
        self.assertEqual(missing, [], f"这些检查没在门禁输出里出现：{missing}")

    def test_declared_checks_are_really_executed(self):
        """`run("X")` 声明过的标签必须真的出现在输出里——注释里写一句不算。

        例外：`--skip-slow` 分支里的检查本来就该被跳过（目前只有「全量用例」），
        它们的标签必须**恰好**来自那个分支，不能是别处声明却没跑。
        """
        declared = set(declared_run_labels())
        self.assertTrue(declared, "前置：源码里应有 run(...) 调用")
        skippable = skipped_labels()
        self.assertTrue(skippable, "前置：应能解析出 --skip-slow 分支里的标签")
        not_executed = sorted(declared - set(self.labels) - skippable)
        self.assertEqual(not_executed, [],
                         f"这些检查在源码里声明了但没真的跑起来：{not_executed}")
        for label in skippable:
            self.assertNotIn(label, self.labels,
                             f"「{label}」应在 --skip-slow 时被跳过，但它跑了——分支写错了")

    def test_no_duplicate_labels(self):
        duplicates = [name for name in set(self.labels) if self.labels.count(name) > 1]
        self.assertEqual(duplicates, [], f"同名检查出现两次（会掩盖其中一项失败）：{duplicates}")

    def test_skip_slow_still_runs_publish_check(self):
        """`--skip-slow` 只能跳过全量用例，发布件检查不许跟着跳。"""
        text = CHECK_ALL.read_text(encoding="utf-8")
        skip_index = text.index("if not args.skip_slow:")
        publish_index = text.index("publish_site.py")
        self.assertGreater(publish_index, skip_index,
                           "发布件检查不能落在 --skip-slow 分支里")
        self.assertIn("发布件一致性", self.labels, "跳过后仍必须真的跑它")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
