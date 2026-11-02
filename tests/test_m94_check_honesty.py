"""m94_check.py 的两条诚实性守卫（2.4.x 门禁自检）。

来源：4 BOT 红队 + 主管复核。原实现有两个洞，都属于「门禁自己不讲三态」：

① 硬编码别处的树：``sys.path.insert(0, r"D:/CyberMate-Project/CyberMate")`` 会让**任何** worktree /
   CI / 别的克隆在跑这条判据时 import **主树**的 ``actions``——两棵树同一天就可能
   已经不同，于是「用 A 树的答案验 B 树的报告」，而报告上写着 PASS。
② 拿不到 verdict 当成通过：``only_ms = None`` 配 ``only_ms is not False`` →
   ``None is not False`` 为真 → 判据通过。这是「判不出说成干净」长在门禁自己身上。
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "m94_check.py"

# 只要清单里出现规则 ID，③ 就必须真的拿 actions 去比对；
# 拿不到 actions 时不许"通过"。
REPORT_MD = """# 报告

## 结论

1 份报文共 1 条信号：1 条要立刻处理、0 条尽快修。

## 现在就要动手

| # | 规则 | 谁 | 怎么改 | 怎么验 | 不改会怎样 | 条数 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `header.weak-csp` | 后端 | 换成 nonce | 看响应头 | 注入脚本无拦截 | 1 |

## 摘要

占位。
"""


class TestM94CheckHonesty(unittest.TestCase):

    def test_tools_have_no_hardcoded_drive_path_in_sys_path(self):
        """规则化守卫：tools/ 下任何脚本都不许把盘符绝对路径塞进 sys.path。"""
        offenders = []
        for py in sorted((ROOT / "tools").glob("*.py")):
            body = py.read_text(encoding="utf-8")
            for line in body.splitlines():
                if "sys.path" in line and ':\\\\' in line or (
                        "sys.path" in line and "D:/" in line):
                    offenders.append("%s: %s" % (py.name, line.strip()))
        self.assertEqual(offenders, [],
                         "tools/ 里仍有硬编码盘符路径（会让别的树用主树的模块）：\n  "
                         + "\n  ".join(offenders))

    def test_unknown_verdict_is_fail_not_pass(self):
        """拿不到 actions 时，③ 必须 FAIL 并写明判不出，不许静默通过。"""
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = Path(tmp)
            (sandbox / "tools").mkdir()
            shutil.copy2(SCRIPT, sandbox / "tools" / "m94_check.py")
            report = sandbox / "report.md"
            report.write_text(REPORT_MD, encoding="utf-8")
            env = dict(os.environ)
            env.pop("PYTHONPATH", None)   # 别让沙箱顺着 PYTHONPATH 摸回真仓库
            proc = subprocess.run(
                [sys.executable, str(sandbox / "tools" / "m94_check.py"), str(report)],
                cwd=str(sandbox), capture_output=True, text=True, encoding="utf-8",
                env=env,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            line3 = [ln for ln in out.splitlines() if "③" in ln]
            self.assertTrue(line3, "输出里找不到第 ③ 项，实际输出：\n" + out)
            self.assertIn("[FAIL]", line3[0],
                          "拿不到 verdict 时 ③ 竟然不是 FAIL（判不出被当成通过）：\n" + out)
            self.assertIn("判不出", out, "FAIL 了但没写清原因：\n" + out)
            self.assertNotEqual(proc.returncode, 0,
                                "有 FAIL 项时退出码必须非 0：\n" + out)

    def test_verdict_reachable_in_own_tree(self):
        """正面：在真仓库里跑，③ 应能拿到 verdict（只在这棵树里找，不跨树）。"""
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(REPORT_MD, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(report)],
                capture_output=True, text=True, encoding="utf-8",
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            line3 = [ln for ln in out.splitlines() if "③" in ln]
            self.assertTrue(line3, "输出里找不到第 ③ 项：\n" + out)
            self.assertNotIn("判不出", out,
                             "在本树里也拿不到 verdict —— 说明根路径推导错了：\n" + out)
            self.assertIn("仅must/should=True", out,
                          "header.weak-csp 是 should-fix，应小写成 True：\n" + out)


if __name__ == "__main__":
    unittest.main()
