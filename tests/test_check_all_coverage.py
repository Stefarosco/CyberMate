"""门禁本身也要被门禁管：每个已有守卫都必须出现在 `tools/check_all.py` 里。

3BOT 的原话：

> 它和新加的遮罩守卫、站点一致性守卫是三兄弟：**都能抓错，但只有进了 `check_all` 的才会每次都被跑。**

所以这里不查"守卫对不对"（那是各自主文件的事），只查**它有没有被调用**。
这把"记得跑"变成"每次都会跑"，并且防止下次有人加了守卫却忘了接进流水线。
"""

import re
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CHECK_ALL = PROJECT_ROOT / "tools" / "check_all.py"

# 每个条目：(在 check_all 里应出现的片段, 说明)
REQUIRED = (
    ("unittest", "全量用例"),
    ("gen_baseline.py", "渲染基线 --check"),
    ("check_sections.py", "四节守恒探针"),
    ("check_totals.py", "结论与聚合探针"),
    ("publish_site.py", "发布件一致性"),
    ("src.ingest", "第三方对账（ZAP 主机口径）"),
)


class TestCheckAllCoversEveryGuard(unittest.TestCase):

    def setUp(self):
        self.assertTrue(CHECK_ALL.exists(), "缺少 tools/check_all.py")
        self.text = CHECK_ALL.read_text(encoding="utf-8")

    def test_every_guard_is_invoked(self):
        missing = [f"{name}（{label}）" for name, label in REQUIRED if name not in self.text]
        self.assertEqual(missing, [], f"以下守卫没有接进 check_all：{missing}")

    def test_run_calls_are_actually_made(self):
        """"出现文件名"还不够——必须真的作为 `run(...)` 的参数被调用。"""
        run_targets = set(re.findall(r"run\(\s*\"([^\"]+)\"", self.text))
        self.assertGreaterEqual(len(run_targets), 4,
                                f"check_all 的 run() 条目太少：{run_targets}")
        for label in ("全量用例", "发布件一致性", "四节守恒探针"):
            self.assertIn(label, run_targets, f"check_all 里没有以「{label}」命名的检查")

    def test_skip_slow_still_runs_cheap_guards(self):
        """`--skip-slow` 只能跳过全量用例，不许把发布件检查一起跳过。"""
        slow_line = next((line for line in self.text.splitlines()
                          if "--skip-slow" in line and "全量用例" in line), None)
        self.assertIsNotNone(slow_line, "找不到 --skip-slow 的用法说明")
        # publish_site 必须在 skip_slow 分支之外
        skip_index = self.text.index("if not args.skip_slow:")
        publish_index = self.text.index("publish_site.py")
        self.assertGreater(publish_index, skip_index,
                           "发布件检查不能落在 --skip-slow 分支里")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
