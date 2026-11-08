"""N2：`coverage` 从四态变五态后，消费方脚本的兜底分支会把「没机会判」当成「没问题」。

## 为什么有这条

1.7.0 新增 `not-triggered`。老消费方的典型写法是函数末尾一个裸 `return "全部安全"`，
没有任何 `else` —— 复现（2026-11-08，只有请求没有响应的报文）：

    态分布 not-applicable 9 / not-triggered 22 / clean 3 / hit 0
    老写法结论「全部安全」；真相是 22 格从没被判过，真正看过 3/34

`tools/check_coverage_consumer.py` 用来把这种写法挑出来。**它是提示器不是证明器**，
所以本文件只钉三件事：能认出 RISK、不冤枉正确写法、退出码可用于 CI。

## 判据

1. 缺态 + 裸 `return "…"` 兜底 → `RISK`，`--strict` 退出码 1。
2. 显式处理全部五态 → `OK`，退出码 0。
3. 状态集合**现取** `src.analyzer.COVERAGE_STATES`（不写死）：把状态集合改小再跑，
   同一份"正确"脚本不应再被判 RISK（证明它真的在读代码，不是在读常量表）。
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "check_coverage_consumer.py"

BAD = '''\
def advise(coverage):
    hits = [r for r, s in coverage.items() if s == "hit"]
    if hits:
        return f"{len(hits)} 条要修"
    return "全部安全"
'''

GOOD = '''\
def advise(coverage):
    for rule, state in coverage.items():
        if state == "hit":
            yield rule, "要修"
        elif state in ("clean", "not-applicable"):
            continue
        elif state == "skipped":
            yield rule, "证据不足"
        elif state == "not-triggered":
            yield rule, "没机会判"
        else:
            raise ValueError(state)
'''


def run(paths, *extra):
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), *[str(p) for p in paths], *extra],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(ROOT), timeout=120,
    )


class TestCoverageConsumer(unittest.TestCase):
    def test_bare_return_is_risk(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.py"
            p.write_text(BAD, encoding="utf-8")
            out = run([p])
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("RISK", out.stdout)
            self.assertIn("not-triggered", out.stdout)

    def test_strict_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.py"
            p.write_text(BAD, encoding="utf-8")
            self.assertEqual(run([p], "--strict").returncode, 1)

    def test_explicit_handling_is_ok(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "good.py"
            p.write_text(GOOD, encoding="utf-8")
            out = run([p], "--strict")
            self.assertEqual(out.returncode, 0, out.stdout)
            self.assertIn("OK 1", out.stdout)

    def test_states_are_read_from_source_not_hardcoded(self):
        """把 not-triggered 从状态集合里拿掉后，BAD 不该再因为缺它被判 RISK。"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.py"
            p.write_text(BAD, encoding="utf-8")
            code = (
                "import sys, json; sys.path.insert(0, '.');\n"
                "from src import analyzer;\n"
                "analyzer.COVERAGE_STATES = ('hit','clean','skipped','not-applicable');\n"
                f"sys.argv = ['x', r'{p}', '--json'];\n"
                "import runpy; runpy.run_path(r'%s', run_name='__main__')\n" % str(TOOL)
            )
            out = subprocess.run([sys.executable, "-B", "-c", code],
                                 capture_output=True, text=True, encoding="utf-8",
                                 cwd=str(ROOT), timeout=120)
            # 退出码 0（runpy 里 SystemExit(0)），且不应再出现 not-triggered 这个词
            payload = out.stdout[out.stdout.find("{"):]
            data = json.loads(payload)
            self.assertEqual(data["states"], ["hit", "clean", "skipped", "not-applicable"])
            self.assertNotIn("not-triggered", data["results"][0]["missing"])

    def test_clean_file_is_skipped(self):
        """不读 coverage 的普通源文件不该被评价。"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "plain.py"
            p.write_text("print('hello')\n", encoding="utf-8")
            out = run([p])
            self.assertEqual(out.returncode, 0)
            self.assertIn("提到 coverage", out.stdout)
            self.assertNotIn("RISK 1", out.stdout)

    def test_missing_path_errors(self):
        self.assertEqual(run(["nope/does-not-exist"]).returncode, 2)

    def test_js_with_cov_variable_is_still_scanned(self):
        """反向测试抓到的假阴性：JS 里变量叫 `cov` 不叫 coverage，曾被整份跳过。

        判定"是不是消费方"不能只认变量名 —— 出现 2 个以上状态字面量也算。
        """
        js = """\
function advise(cov) {
  const hits = Object.entries(cov).filter(([, s]) => s === "hit").map(([r]) => r);
  if (hits.length) return { status: "issues", hits };
  return { status: "safe" };
}
"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "consumer.js"
            p.write_text(js, encoding="utf-8")
            out = run([p], "--strict")
            self.assertEqual(out.returncode, 1, out.stdout)
            self.assertIn("RISK", out.stdout)
            self.assertIn("return", out.stdout)


    def test_docstring_mentions_are_not_code(self):
        """状态名只出现在文档字符串里 → 不算"按状态分支"，整份跳过。

        这条是被工具自己的自查逼出来的：本文件的 docstring 里写着 `s == "hit"`，
        曾把自己判成 RISK。
        """
        src = '''\
"""说明：本模块会读 coverage，可能是 "hit" 或 "clean"。"""
def unrelated():
    return 1
'''
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "docsonly.py"
            p.write_text(src, encoding="utf-8")
            out = run([p])
            self.assertEqual(out.returncode, 0)
            self.assertIn("其中 0 个提到 coverage", out.stdout)

    def test_probe_scripts_do_not_block(self):
        """探针/测试脚本只断言确定值，缺态不阻断（--strict 仍返回 0）。"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "probe_thing.py"
            p.write_text(BAD, encoding="utf-8")
            out = run([p], "--strict")
            self.assertEqual(out.returncode, 0, out.stdout)
            self.assertIn("不阻断", out.stdout)


if __name__ == "__main__":
    unittest.main()
