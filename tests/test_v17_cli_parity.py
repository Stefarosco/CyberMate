"""1.7 批次05：CLI 一致性（4BOT-1 / 4BOT-2 / 4BOT-4）—— 复现与验收用例。

根因组 G5「可见集合无单一来源」：`_visible_findings()` 只被 md / html 调用，
JSON 直接吐全量；结论句用 counters 而不是可见数；`--fail-on` 判过滤前集合
而报告里看不到那些条目。

验收判据来自 4bot v2（`judge_min_severity_parity.py`）：
    ① json findings == 0  ② md finding 段 == 0  ③ html <h4> == 0
    ④ 结论句含「共 0 条信号」⑤ 反向锚：min_severity=None 时必须非 0
    ⑥ 三格式一致

② 按**位置**判：`#### ` 只数位于 `### <序号>. <文件名>` 块内的那些。
附录里也有 `#### 规则清单` / `#### 已知局限` —— 按标题黑名单排除会在
「某条 finding 标题恰好含已知局限」时假绿（4bot v2 的复核意见）。
"""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

from src import report as rp

# 一份最小 HTML 事务：会产生若干 medium/low 信号，high 为 0。
FIXTURE = (
    "GET / HTTP/1.1\n"
    "Host: example.test\n"
    "\n"
    "HTTP/1.1 200 OK\n"
    "Content-Type: text/html\n"
    "\n"
    "<html><body>hi</body></html>\n"
)


def count_finding_sections(text: str) -> int:
    """只数**输入明细的文件块内**的 `#### ` 段（按位置判，不认标题名字）。"""
    inside = False
    n = 0
    for line in text.splitlines():
        if line.startswith("### ") and not line.startswith("#### "):
            inside = line[4:5].isdigit()
            continue
        if line.startswith("## "):
            inside = False
            continue
        if inside and line.startswith("#### "):
            n += 1
    return n


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.raw = self.dir / "one.raw"
        self.raw.write_text(FIXTURE, encoding="utf-8", newline="\r\n")

    def tearDown(self):
        self._tmp.cleanup()

    def _md(self, min_severity=None, fail_on=None):
        return rp.build_report(
            [self.raw], fmt="markdown", min_severity=min_severity,
            https_hint="http", fail_on=fail_on,
        )

    def _html(self, min_severity=None):
        return rp.build_report(
            [self.raw], fmt="html", min_severity=min_severity, https_hint="http",
        )

    def _json(self, min_severity=None, fail_on=None):
        """JSON 走 CLI 的真实路径：collect_results → meta → build_json_text。"""
        results, _ = rp.collect_results([self.raw], https_hint="http")
        meta = {
            "title": "t", "time": "t", "version": "1", "ruleset_version": "1",
            "commit": "x", "https_hint": "http", "min_severity": min_severity,
            "fail_on": fail_on, "include_coverage": True, "aggregate": True,
            "summary": rp.summarize(results),
        }
        return json.loads(rp.build_json_text(results, meta))


class TestMinSeverityParity(_Base):
    """4BOT-1：`--min-severity` 必须在 JSON 与 md/html 上给出同一份视图。"""

    def test_json_respects_min_severity(self):
        self.assertEqual(len(self._json("high")["findings"]), 0,
                         "JSON 仍吐全量 → 4BOT-1 未修")

    def test_json_keeps_everything_without_threshold(self):
        self.assertGreater(len(self._json(None)["findings"]), 0,
                           "反向锚：不设阈值时必须全量")

    def test_markdown_respects_min_severity(self):
        self.assertEqual(count_finding_sections(self._md("high")), 0,
                         "md 仍有 finding 段 → 4BOT-1 未修")

    def test_html_respects_min_severity(self):
        self.assertEqual(self._html("high").count("<h4>"), 0, "html 仍有 <h4>")

    def test_headline_says_zero_signals_when_filtered_out(self):
        self.assertIn("共 0 条信号", self._md("high"), "结论句仍写全量 → 4BOT-2 未修")

    def test_headline_discloses_hidden_count(self):
        """过滤掉多少条必须写出来，否则「共 0 条」让人以为报告坏了。"""
        hidden = len(self._json(None)["findings"])
        self.assertGreater(hidden, 0)
        text = self._md("high")
        self.assertIn(str(hidden), text, f"报告应披露被隐藏的 {hidden} 条")
        self.assertRegex(text, r"未展示|已隐藏|低于")

    def test_three_formats_agree(self):
        n_json = len(self._json("high")["findings"])
        n_md = count_finding_sections(self._md("high"))
        n_html = self._html("high").count("<h4>")
        self.assertEqual((n_json, n_md, n_html), (0, 0, 0))

    def test_action_table_also_filtered(self):
        """动手表属于可见集合：--min-severity high 时不能仍列 medium 条目。"""
        head = self._md("high").split("## 摘要")[0]
        self.assertNotIn("`header.csp-missing`", head,
                         "动手表仍显示被过滤掉的 medium 条目")


class TestFailOnSemantics(_Base):
    """4BOT-4：`--fail-on` 判过滤前集合，报告必须把这件事说清。"""

    def test_fail_on_medium_reds_while_report_shows_nothing(self):
        results, _ = rp.collect_results([self.raw], https_hint="http")
        self.assertEqual(rp.exit_code(results, fail_on="medium"), 1)
        payload = self._json("high", fail_on="medium")
        self.assertEqual(len(payload["findings"]), 0)
        # 判定集合与展示集合不同 —— 必须显式披露，否则 CI 红了找不到原因
        gate = payload.get("exit_gate")
        self.assertIsNotNone(gate, "JSON 必须披露门禁判定口径（exit_gate）")
        self.assertEqual(gate.get("basis"), "pre-filter")
        self.assertGreaterEqual(gate.get("hits", 0), 1)
        self.assertEqual(gate.get("visible_hits"), 0)

    def test_fail_on_high_is_green(self):
        results, _ = rp.collect_results([self.raw], https_hint="http")
        self.assertEqual(rp.exit_code(results, fail_on="high"), 0)

    def test_markdown_discloses_gate_basis(self):
        self.assertRegex(self._md("high", fail_on="medium"), r"门禁|--fail-on")

    def test_no_exit_gate_without_fail_on(self):
        self.assertNotIn("exit_gate", self._json("high"))


class TestSectionHeadingAgreesWithBody(_Base):
    """vibec-1 4b5/4b6：节头按全量算、正文按可见算 → 同一节自相矛盾。

    `## 现在就要动手（12 条）` 配「（没有必须立刻处理的项）」，
    是因为 `len(actionable)` 取自全量 `gathered_all`。
    """

    def test_markdown_heading_matches_visible(self):
        text = self._md("high")
        head = re.search(r"## 现在就要动手（(\d+) 条）", text)
        self.assertIsNotNone(head, "找不到节头")
        self.assertEqual(int(head.group(1)), 0,
                         "节头仍按全量计数，正文却是 0 条 → 同节矛盾")

    def test_html_heading_matches_visible(self):
        text = self._html("high")
        head = re.search(r"<h2>现在就要动手（(\d+) 条）</h2>", text)
        self.assertIsNotNone(head, "找不到 html 节头")
        self.assertEqual(int(head.group(1)), 0, "html 节头仍按全量计数")

    def test_heading_unchanged_without_threshold(self):
        """反向锚：不设阈值时行为必须与改前一致（非 0，且与正文不矛盾）。"""
        text = self._md(None)
        head = re.search(r"## 现在就要动手（(\d+) 条）", text)
        self.assertIsNotNone(head)
        self.assertGreater(int(head.group(1)), 0)


class TestCliPathDisclosure(_Base):
    """R1（4-bot 打穿）：库 API 的 meta 有 fail_on、CLI 的 meta 原先没有。

    `build_report()` 走了 `"fail_on": fail_on`，`main()` 却没写这个键 →
    `if meta.get("fail_on")` 永假 → 产物里既无 exit_gate 也无门禁说明。
    **必须从真实 CLI 验**：只测库 API 会把这个洞漏过去。
    """

    def _cli(self, fmt, *flags):
        cmd = [sys.executable, "-m", "src.report", str(self.raw),
               "--format", fmt, "--no-timestamp", "--https-hint", "no", *flags]
        proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                              capture_output=True, text=True, encoding="utf-8")
        return proc.stdout, proc.returncode

    def test_cli_json_has_exit_gate(self):
        out, rc = self._cli("json", "--min-severity", "high", "--fail-on", "medium")
        payload = json.loads(out)
        self.assertEqual(rc, 1, "rc 应仍为 1（--fail-on 判过滤前集合，语义未改）")
        gate = payload.get("exit_gate")
        self.assertIsNotNone(gate, "CLI 路径必须产出 exit_gate → R1 未修")
        self.assertEqual(gate["basis"], "pre-filter")
        self.assertGreaterEqual(gate["hits"], 1)
        self.assertEqual(gate["visible_hits"], 0)

    def test_cli_markdown_mentions_gate(self):
        out, rc = self._cli("markdown", "--min-severity", "high", "--fail-on", "medium")
        self.assertEqual(rc, 1)
        self.assertRegex(out, r"门禁|--fail-on")

    def test_cli_no_fail_on_no_gate(self):
        out, _ = self._cli("json", "--min-severity", "high")
        self.assertNotIn("exit_gate", json.loads(out))


class TestEmptyInputGateIsNotPass(unittest.TestCase):
    """4-bot 建议 ②：空输入 / 全失败时 rc=2 表示「没有结论」，

    但 `hits=0` 会被 CI 看板读成「评估过、没触发」。必须用 applicable 标出来。
    """

    def test_empty_dir_gate_not_applicable(self):
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [sys.executable, "-m", "src.report", tmp, "--format", "json",
                   "--no-timestamp", "--fail-on", "medium"]
            proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(proc.returncode, 2, "空输入必须 rc=2（没有结论）")
            gate = json.loads(proc.stdout)["exit_gate"]
            self.assertFalse(gate["applicable"], "空输入时门禁不应声称已评估")
            self.assertEqual(gate["hits"], 0)
            self.assertIn("没有可判定", gate["note"])

    def test_empty_dir_headline_says_not_evaluated(self):
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [sys.executable, "-m", "src.report", tmp, "--format", "markdown",
                   "--no-timestamp", "--fail-on", "medium"]
            proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertIn("门禁未评估", proc.stdout,
                          "结论句不得暗示门禁已评估通过")


class TestLibAndCliAgree(_Base):
    """4-bot 建议 ①：同一语义两条入口（库 API vs 真实 CLI）必须给出同一结论。

    R1 的根因不是"忘了写一个键"，而是 `meta` 被 main() 与 build_report() 各自
    构造一次。盯"某个键"只能抓这一次，盯"两条路径是否一致"才能抓下一次。
    """

    def _cli(self, fmt, *flags):
        cmd = [sys.executable, "-m", "src.report", str(self.raw),
               "--format", fmt, "--no-timestamp", "--https-hint", "no", *flags]
        proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                              capture_output=True, text=True, encoding="utf-8")
        return proc.stdout, proc.returncode

    def test_markdown_gate_line_identical_both_paths(self):
        lib = self._md("high", fail_on="medium")
        cli, rc = self._cli("markdown", "--min-severity", "high",
                            "--fail-on", "medium")
        self.assertEqual(rc, 1)

        def gate_line(text):
            return [ln for ln in text.splitlines() if "门禁" in ln]

        self.assertEqual(gate_line(lib), gate_line(cli),
                         "库 API 与 CLI 的门禁披露不一致 → 两条路径又分叉了")

    def test_json_gate_block_identical_both_paths(self):
        lib = self._json("high", fail_on="medium")["exit_gate"]
        out, _ = self._cli("json", "--min-severity", "high", "--fail-on", "medium")
        cli = json.loads(out)["exit_gate"]
        self.assertEqual(lib["basis"], cli["basis"])
        self.assertEqual(lib["hits"], cli["hits"])
        self.assertEqual(lib["visible_hits"], cli["visible_hits"])
        self.assertEqual(lib["applicable"], cli["applicable"])

    def test_findings_count_identical_both_paths(self):
        lib = len(self._json("high", fail_on="medium")["findings"])
        out, _ = self._cli("json", "--min-severity", "high", "--fail-on", "medium")
        self.assertEqual(lib, len(json.loads(out)["findings"]))


class TestActionSectionsOnlyShowVisible(_Base):
    """2-bot 6：「可选加固」等动手小节不得出现 json findings[] 之外的 rule_id。

    原来 `optional_items` 取自全量 `gathered_all`，于是 --min-severity high 下
    「可选加固（3 条）」仍列 info 条目，与结论句「已隐藏 8 条」直接打架；
    而同档位的 cache-on-sensitive 却消失了 —— 同档位两节待遇不同。
    """

    def _rule_ids_in_head(self, text):
        head = text.split("## 摘要")[0]
        return set(re.findall(r"\| `([a-z0-9.\-]+)` \|", head))

    def test_no_hidden_rule_in_action_sections(self):
        visible = {f["rule_id"] for f in self._json("high")["findings"]}
        shown = self._rule_ids_in_head(self._md("high"))
        self.assertTrue(shown <= visible,
                        f"动手类小节出现被过滤的规则：{sorted(shown - visible)}")

    def test_hardening_section_zero_when_filtered(self):
        text = self._md("high")
        head = re.search(r"## 可选加固（(\d+) 条）", text)
        self.assertIsNotNone(head)
        self.assertEqual(int(head.group(1)), 0)

    def test_hardening_section_unchanged_without_threshold(self):
        head = re.search(r"## 可选加固（(\d+) 条）", self._md(None))
        self.assertGreater(int(head.group(1)), 0, "不设阈值时可选加固必须仍有内容")


class TestPartialFailureWithZeroVisible(unittest.TestCase):
    """2-bot P1：部分失败 + 可见集合归零时 md 渲染断言崩溃，产物 0 字节。

    有失败份数时 `summary_line` 说的是「1 份**可判定的**报文共 N 条信号」，
    而守卫写死了「1 份报文共 N 条信号」→ 断言必然失败。json/html 不经过这条守卫，
    所以**只跑 json 的断言会漏掉整个崩溃**。
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        (self.dir / "good.raw").write_bytes(
            b"GET / HTTP/1.1\r\nHost: t.test\r\n\r\nHTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n\r\n<html><body>x</body></html>\r\n")
        (self.dir / "bad.raw").write_text("hello world\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def _cli(self, fmt, *flags):
        cmd = [sys.executable, "-m", "src.report", str(self.dir),
               "--format", fmt, "--no-timestamp", "--https-hint", "no", *flags]
        proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                              capture_output=True, text=True, encoding="utf-8")
        return proc.stdout, proc.stderr, proc.returncode

    def test_markdown_not_empty_when_partial_failure_and_zero_visible(self):
        out, err, rc = self._cli("markdown", "--min-severity", "high")
        self.assertEqual(rc, 1, "部分失败应 rc=1")
        self.assertNotIn("AssertionError", err, f"md 渲染崩溃：{err[-300:]}")
        self.assertTrue(out.strip(), "stdout 为空 → 客户拿不到文件")

    def test_all_tiers_produce_output(self):
        for flags in (("--min-severity", "high"), ("--min-severity", "medium"),
                      ("--min-severity", "low"), ()):
            with self.subTest(flags=flags):
                out, err, _ = self._cli("markdown", *flags)
                self.assertNotIn("AssertionError", err)
                self.assertTrue(out.strip(), f"{flags} 下 md 为空")

    def test_output_file_is_not_zero_bytes(self):
        """CI 场景：崩溃若发生在写盘前，会留下 0 字节文件覆盖旧产物。"""
        target = self.dir / "out.md"
        cmd = [sys.executable, "-m", "src.report", str(self.dir), "--format",
               "markdown", "--no-timestamp", "--https-hint", "no",
               "--min-severity", "high", "-o", str(target)]
        subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True)
        self.assertTrue(target.exists())
        self.assertGreater(target.stat().st_size, 1000)


class TestNoAggregateHasExit(unittest.TestCase):
    """P2 裁定③：--no-aggregate 必须在三格式都有出口（本类只管 JSON 侧）。"""

    def test_no_aggregate_has_exit_in_json(self):
        """P2 裁定③：`--no-aggregate` 对 JSON 也必须有出口。

        三条必须同时成立：
          ① 不带 flag：aggregates 非空、meta.aggregate 为 True；
          ② 带 flag  ：aggregates 为 []、meta.aggregate 为 False（键恒在，契约不破）；
          ③ 明细不受影响：findings 条数两次相同 —— 关聚合不许顺带吞明细。
        修复前 ② 完全无出口（两产物逐字节相同），属 4BOT-1 同族的死参数。
        """
        corpus = PROJECT_ROOT / "data" / "real"
        def run(extra):
            with tempfile.TemporaryDirectory() as td:
                out = Path(td) / "r.json"
                cmd = [sys.executable, "-m", "src.report", str(corpus), "--format", "json",
                       "--no-timestamp", "--https-hint", "no", "-o", str(out), *extra]
                subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True, check=True)
                return json.loads(out.read_text(encoding="utf-8"))

        off, on = run([]), run(["--no-aggregate"])
        self.assertTrue(off.get("aggregates"), "前置：不带 flag 时 aggregates 应非空")
        self.assertIs(off["meta"].get("aggregate"), True, "不带 flag 时 meta.aggregate 应为 true")
        self.assertEqual(on.get("aggregates"), [], "--no-aggregate 时 JSON aggregates 必须置空")
        self.assertIs(on["meta"].get("aggregate"), False,
                      "--no-aggregate 时 meta.aggregate 必须显式为 false（键要在，值要可断言）")
        self.assertIn("aggregates", on, "键必须恒在：契约「findings 与 aggregates 都必须有」不破")
        self.assertEqual(len(off.get("findings") or []), len(on.get("findings") or []),
                         "关聚合不许改变明细条数")
        self.assertGreater(len(on.get("findings") or []), 0, "前置：明细非空，否则这条断言是空的")


if __name__ == "__main__":
    unittest.main()
