"""`python -m src.report --version` 必须能报出真实的版本号，且不需要输入文件。

## 为什么加这个

2026-11-06 用户问"我们目前的项目版本号是？"——这个问题**工具本身答不出来**：
只有报告出处行里才有版本，`--version` 不存在，`src/version.py` 要人去翻。
更麻烦的是项目同时存在两套编号：

* **工具版本** `1.6.0`（`src/version.py`，出现在报告出处行与 JSON `meta.version`）
* **阶段文档编号** `2.2 → 3.1`（`docs/` 里各期的规格与结项记录）

两者不是一回事，但都能被叫成"版本"。不给 `--version` 就等于把"哪个才是版本号"
留给每个人自己猜——所以输出里除了版本号，还直接写明后半句。

## 判据

1. `--version` 退出码 0，且输出同时包含 `version.py` 里的 `__version__` 与 `RULESET_VERSION`
2. 不带任何输入文件也能用（`action="version"` 在 argparse 解析阶段就退出）
3. 没有把 `inputs` 变成可选：不给参数、不给 `--version` 时仍然报参数错（rc 3）
"""

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _version_py():
    """读 version.py 的两个值（不 import，避免测试自己造第二份真值）。"""
    ns = {}
    exec(compile((ROOT / "src" / "version.py").read_text(encoding="utf-8"),
                 "version.py", "exec"), ns)
    return ns["__version__"], ns["RULESET_VERSION"]


def _run(args):
    return subprocess.run([sys.executable, "-m", "src.report", *args],
                          cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


class TestCliVersion(unittest.TestCase):
    def test_version_flag_reports_real_numbers(self):
        ver, ruleset = _version_py()
        proc = _run(["--version"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout + proc.stderr
        self.assertIn(ver, out, f"输出里缺工具版本 {ver}：{out!r}")
        self.assertIn(ruleset, out, f"输出里缺规则集版本 {ruleset}：{out!r}")

    def test_version_flag_needs_no_input_files(self):
        """不给输入文件也必须能问出版本（否则等于没有这个入口）。"""
        proc = _run(["--version"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("error:", (proc.stdout + proc.stderr).lower())

    def test_version_flag_explains_the_two_numbering_schemes(self):
        """输出必须点明另一套编号不是版本号——这是本次被问住的原因。"""
        out = _run(["--version"]).stdout + _run(["--version"]).stderr
        self.assertIn("不是版本号", out, out)

    def test_inputs_still_required(self):
        """反向锚：别为了加 --version 把 inputs 变成可选（那会让空跑变成正常退出）。"""
        proc = _run([])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error", (proc.stdout + proc.stderr).lower())


if __name__ == "__main__":
    unittest.main()
