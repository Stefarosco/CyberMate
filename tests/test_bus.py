"""文件信箱的行为约定。

这不是"能跑就行"的小工具：它是两个主管之间**唯一的可靠通道**——
DM 会排队、会截断，信箱不许。
所以这里钉的是它最容易烂掉的几处：并发追加、重复读、ack 之后不再出现、半行容忍。
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import bus  # noqa: E402


class TestBus(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_send_then_read(self):
        bus.send(self.dir, "b", "a", "第一条")
        rows = bus.pending(self.dir, "b")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["body"], "第一条")
        self.assertEqual(rows[0]["from"], "a")

    def test_ack_removes_from_pending(self):
        msg_id = bus.send(self.dir, "b", "a", "要 ack 的")
        bus.ack(self.dir, "b", msg_id)
        self.assertEqual(bus.pending(self.dir, "b"), [], "ack 过还出现 = 重复提醒，比不提醒更糟")
        self.assertEqual(len(list(bus._inbox_dir(self.dir, "b").glob("*.json"))), 1,
                         "ack 不该删原始消息：历史要留着可追溯")

    def test_read_twice_without_ack_still_shows(self):
        bus.send(self.dir, "b", "a", "没人 ack")
        self.assertEqual(len(bus.pending(self.dir, "b")), 1)
        self.assertEqual(len(bus.pending(self.dir, "b")), 1,
                         "没 ack 就该一直出现——不许静默当成已读")

    def test_other_profile_does_not_see_it(self):
        bus.send(self.dir, "b", "a", "只给 b")
        self.assertEqual(bus.pending(self.dir, "c"), [])

    def test_ids_are_unique_for_identical_bodies(self):
        ids = {bus.send(self.dir, "b", "a", "同一句话") for _ in range(20)}
        self.assertEqual(len(ids), 20, "同一句话连续发，id 也不能撞")

    def test_concurrent_appends_do_not_lose_rows(self):
        """两个进程同时写同一个人：一行都不能丢、不能交错。"""
        script = (
            "import sys; sys.path.insert(0, r'%s'); import bus; from pathlib import Path\n"
            "[bus.send(Path(r'%s'), 'b', 'x', 'msg-%%d' %% i) for i in range(40)]\n"
            % (str(PROJECT_ROOT / "tools"), str(self.dir))
        )
        procs = [subprocess.Popen([sys.executable, "-c", script]) for _ in range(3)]
        for p in procs:
            self.assertEqual(p.wait(timeout=120), 0)
        rows = bus.pending(self.dir, "b")
        self.assertEqual(len(rows), 120, f"3 进程 × 40 条应得 120 条，实际 {len(rows)}")
        # 3 个进程各发同样的 40 句话 → 每句应恰好出现 3 次；出现 1 次说明丢了，>3 说明重了
        counts = {}
        for r in rows:
            counts[r["body"]] = counts.get(r["body"], 0) + 1
        self.assertEqual(len(counts), 40, f"应只有 40 种正文，实际 {len(counts)}")
        self.assertEqual(set(counts.values()), {3}, f"每种正文应各 3 条，实际 {sorted(set(counts.values()))}")

    def test_half_written_line_is_skipped_not_fatal(self):
        bus.send(self.dir, "b", "a", "完整的一条")
        inbox = bus._inbox_dir(self.dir, "b")
        inbox.mkdir(parents=True, exist_ok=True)
        (inbox / "broken.json").write_text('{"id": "broken", "body": "被截', encoding="utf-8")  # 模拟进程中途被杀
        rows = bus.pending(self.dir, "b")
        self.assertEqual([r["body"] for r in rows], ["完整的一条"],
                         "一行坏掉不该让整箱读不出来")

    def test_cli_roundtrip(self):
        out = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "tools" / "bus.py"), "--bus-dir", str(self.dir),
             "send", "--to", "b", "--from", "a", "--body", "走 CLI"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        read = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "tools" / "bus.py"), "--bus-dir", str(self.dir),
             "read", "--me", "b", "--ack-all"],
            capture_output=True, text=True)
        self.assertIn("走 CLI", read.stdout)
        again = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "tools" / "bus.py"), "--bus-dir", str(self.dir),
             "read", "--me", "b"],
            capture_output=True, text=True)
        self.assertIn("信箱空", again.stdout, "--ack-all 之后不该再出现")

    def test_empty_body_is_refused(self):
        out = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "tools" / "bus.py"), "--bus-dir", str(self.dir),
             "send", "--to", "b", "--from", "a", "--body", "   "],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 2, "空消息应拒绝，不许往信箱里塞噪声")


if __name__ == "__main__":
    unittest.main()
