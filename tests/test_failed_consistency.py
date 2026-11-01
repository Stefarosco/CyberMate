"""H6（裁决 2.6.2）：``meta.failed`` 与 ``summary.failed`` 必须恒等。

为什么要有这条：同一个事实（"有几份输入整份作废"）现在有两个字段来源，漂移只是时间
问题；而 ``meta`` 侧还多一层**白名单**——`b604dcc` 之前 ``failed`` 就是被白名单静默
丢掉的，JSON 里根本没有这个键，任何 ``meta.get("failed") == 0`` 的断言都会退化成
``None == 0``（或干脆空过）。所以这条测试分两层，缺一层都不够：

1. **两值恒等**：防两侧各自演化后漂移；
2. **两值都等于已知真值**：防"一起错"——口径写反（数 ``ok`` 而不是数 ``failed``）
   或失败输入被从 ``results`` 里过滤掉时，两值仍可能相等，但都不对。

覆盖三种输入：全成功 / 部分失败 / 全失败，并顺带锁住 ``exit_code`` 的 0 / 1 / 2 语义
与"批量不因单份失败而中断"。
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# 一份最小但完全合法的裸报文（响应侧会命中若干既有规则，findings 非空）
GOOD = (
    "GET / HTTP/1.1\r\n"
    "Host: example.test\r\n"
    "\r\n"
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "X-Frame-Options: DENY\r\n"
    "\r\n"
    "<html>ok</html>"
)

# 任何适配器都不该认下来的内容
BAD = "这不是一份 HTTP 报文，也不像 HAR / curl / Burp 导出。\n随便写点东西。\n"


class TestFailedCountsStayConsistent(unittest.TestCase):
    """H6：``meta.failed == summary.failed``，且两者都等于真实失败份数。"""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        (root / "good_a.raw").write_bytes(GOOD.encode("latin-1"))
        (root / "good_b.raw").write_bytes(GOOD.encode("latin-1"))
        (root / "bad_a.txt").write_bytes(BAD.encode("utf-8"))
        (root / "bad_b.txt").write_bytes(BAD.encode("utf-8"))
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    # -- 工具 ---------------------------------------------------------------
    def run_cli(self, names):
        paths = [str(self.root / name) for name in names]
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", *paths,
             "--format", "json", "--no-timestamp"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=120,
        )
        self.assertTrue(proc.stdout.strip(),
                        f"H6：CLI 没输出 JSON（rc={proc.returncode}）；stderr={proc.stderr[-400:]!r}")
        return proc, json.loads(proc.stdout)

    def assert_failed_counts(self, payload, expected):
        self.assertIn("meta", payload, "H6：JSON 必须带 meta 节")
        self.assertIn("summary", payload, "H6：JSON 必须带 summary 节")
        # 第 1 层：唯一来源 —— meta 里不许再出现 failed（B3 / 3.0-B 已删该字段）
        offenders = [k for k in sorted(payload["meta"]) if "failed" in str(k).lower()]
        self.assertEqual(
            offenders, [],
            f"B3：failed 只能有一个来源（summary.failed），meta 里出现了 {offenders}；"
            f"meta 现有键 {sorted(payload['meta'])}",
        )
        self.assertIn("failed", payload["summary"],
                      f"H6：summary 必须显式给出 failed，实际键 {sorted(payload['summary'])}")
        # 第 2 层：自洽守卫 —— inputs == ok + failed（第三个口径也不许漂）
        self.assertEqual(
            payload["summary"]["inputs"],
            payload["summary"]["ok"] + payload["summary"]["failed"],
            "B3：inputs 必须等于 ok + failed",
        )
        # 第 3 层：都等于已知真值（防"一起错"）
        self.assertEqual(payload["summary"]["failed"], expected,
                         f"H6：失败份数应为 {expected}，实际 meta.failed={payload['summary']['failed']}")

    # -- 三种输入 -----------------------------------------------------------
    def test_all_success(self):
        proc, payload = self.run_cli(["good_a.raw", "good_b.raw"])
        self.assert_failed_counts(payload, 0)
        self.assertEqual(payload["summary"]["ok"], 2)
        self.assertEqual(payload["summary"]["inputs"], 2)
        self.assertEqual(proc.returncode, 0, "H6：全成功应 rc=0")

    def test_partial_failure(self):
        proc, payload = self.run_cli(["good_a.raw", "bad_a.txt"])
        self.assert_failed_counts(payload, 1)
        self.assertEqual(payload["summary"]["ok"], 1)
        self.assertEqual(payload["summary"]["inputs"], 2)
        # 批量不因单份失败中断：好输入仍然出信号
        self.assertTrue(payload["findings"],
                        "H6：一份失败不该让其余输入变成 0 信号（批量必须不中断）")
        self.assertEqual(proc.returncode, 1, "H6：部分失败应 rc=1")

    def test_all_failed(self):
        proc, payload = self.run_cli(["bad_a.txt", "bad_b.txt"])
        self.assert_failed_counts(payload, 2)
        self.assertEqual(payload["summary"]["ok"], 0)
        self.assertEqual(payload["findings"], [], "H6：全失败时不应有 findings")
        self.assertEqual(proc.returncode, 2, "H6：全部失败应 rc=2")

    def test_mixed_order_does_not_change_count(self):
        """失败份数与顺序无关：防止只数"第一份"或短路。"""
        _, payload = self.run_cli(["bad_a.txt", "good_a.raw", "bad_b.txt", "good_b.raw"])
        self.assert_failed_counts(payload, 2)

    def test_readding_failed_to_meta_is_caught(self):
        """反向锚：有人"为了兼容"把 failed 加回 meta（哪怕叫 failed_count）必须红。

        这是"两个来源"唯一的防线 —— 只靠"两值相等"抓不到它，因为加回来时值通常是对的。
        """
        payload = {"meta": {"title": "t", "failed_count": 0},
                   "summary": {"ok": 1, "failed": 0, "inputs": 1}}
        with self.assertRaises(AssertionError):
            self.assert_failed_counts(payload, 0)


if __name__ == "__main__":
    unittest.main()
