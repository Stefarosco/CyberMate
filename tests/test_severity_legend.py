"""severity 语义必须与"只报信号、不判漏洞"的红线一致。

原口径写 `high = 已可被利用`——一份纯配置报告没有资格说"已经能被利用"：
我们不做验证、不发请求、不证明利用链。这句话会和同页的能力边界互相矛盾，
客户读到的却是"你们说我的站能被利用"。

守护两条：
1. 口径里**不许**出现"已可被利用"；
2. 必须显式否定该读法（"不等于本站已被利用"），否则下一轮改文案时容易被改回去。
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp     # noqa: E402

SAMPLE = PROJECT_ROOT / "data" / "real" / "py_github_head.raw"


def legend_text():
    out = subprocess.run([sys.executable, "-m", "src.report", str(SAMPLE), "--no-timestamp"],
                         cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    for line in out.stdout.splitlines():
        if line.startswith("severity 口径："):
            return line
    raise AssertionError("报告里找不到 severity 口径那一行")


class TestSeverityLegend(unittest.TestCase):

    def test_high_does_not_claim_exploitability(self):
        line = legend_text()
        self.assertNotIn("已可被利用", line,
                         "不能替客户下'已经能被利用'的结论——我们没做任何验证")

    def test_high_still_says_act_now(self):
        line = legend_text()
        self.assertIn("high = ", line)
        high = line.split("high = ", 1)[1].split("；", 1)[0]
        self.assertIn("立刻处理", high, "high 仍要表达'现在就得处理'")
        self.assertIn("不等于本站已被利用", high,
                      "必须显式否定'本站已被利用'这一读法，否则读者会自己补上")

    def test_all_four_levels_are_defined(self):
        line = legend_text()
        for level in ("high", "medium", "low", "info"):
            self.assertIn(f"{level} = ", line, f"{level} 的口径没写")

    def test_static_samples_use_the_same_wording(self):
        for name in ("docs/样例报告.md", "docs/样例报告-含第三方.md"):
            text = (PROJECT_ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("已可被利用", text, f"{name} 里还留着旧口径")
            self.assertIn("不等于本站已被利用", text, f"{name} 没有同步新口径")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
