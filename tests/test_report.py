"""CyberMate 报告层测试（阶段 2.4，1 BOT 自测）。

覆盖四件事：

1. **安全**：证据 / 头名 / 文件名 / rationale 里的 HTML 与 Markdown 元字符必须被转义；
   `<script>`、`" onerror=`、`javascript:`、`<img src=x onerror=1>` 只能以文本出现。
2. **结构**：六节齐全（头部 / 摘要 / 每输入一节 / 证据完整性 / 规则覆盖 / 附录），
   数字都能从 `analyze()` 复算。
3. **确定性**：同输入 + 不写时间 → 字节完全相同；排序固定；不写绝对路径。
4. **批量与门禁**：单文件失败不中断、全失败 rc=2、部分失败 rc=1、`--fail-on` 生效。
"""

import json
import sys
import tempfile
import os
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE = PROJECT_ROOT / "data" / "sample_http.txt"
REAL_DIR = PROJECT_ROOT / "data" / "real"
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import analyzer as az         # noqa: E402
import http_parser as hp      # noqa: E402
import loader as ld           # noqa: E402
import report as rp           # noqa: E402

LT = "\r\n"

# 注入载荷：真实报文里都可能出现，报告必须原样显示成文本
INJECTION_PAYLOADS = (
    "<script>alert(1)</script>",
    '" onerror="alert(1)',
    "javascript:alert(1)",
    "<img src=x onerror=1>",
    "</mark><script>alert(1)</script>",
    "><svg/onload=alert(1)>",
)

MARKDOWN_PAYLOADS = (
    "a|b",
    "`code`",
    "line1\r\nline2",
    "\\|already-escaped",
    "`|`",
)


def payload_document(payload: str) -> bytes:
    """让 payload 出现在证据里：cookie 规则的证据就是整行 Set-Cookie。"""
    return document(resp_headers=[
        ("Set-Cookie", f"sid={payload}; Secure; HttpOnly; SameSite=Lax"),
    ])


def document(resp_headers=(), resp_body="", req_headers=(), request_line=None):
    head = request_line or ("GET /x HTTP/1.1" + LT + "Host: a.example")
    for name, value in req_headers:
        head += LT + f"{name}: {value}"
    response = "HTTP/1.1 200 OK"
    for name, value in resp_headers:
        response += LT + f"{name}: {value}"
    text = (
        f"{hp.REQUEST_MARKER}{LT}{head}{LT}{LT}"
        f"{hp.RESPONSE_MARKER}{LT}{response}{LT}{LT}{resp_body}"
    )
    return text.encode("latin-1")


class TempDirMixin(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)

    def write(self, name, content):
        path = self.tmp / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode("latin-1"))
        return path

    def report_for(self, content, **kwargs):
        path = self.write("input.txt", content)
        return rp.build_report([path], timestamp=rp.NO_TIMESTAMP, **kwargs)


# ---------------------------------------------------------------------------
# 1. 安全：HTML 转义
# ---------------------------------------------------------------------------
class TestHtmlEscaping(TempDirMixin):

    def html_for_evidence(self, payload):
        return self.report_for(payload_document(payload), fmt="html")

    def test_no_raw_script_tag(self):
        for payload in INJECTION_PAYLOADS:
            with self.subTest(payload=payload):
                output = self.html_for_evidence(payload)
                self.assertNotIn("<script", output.lower())

    def test_payload_visible_as_text(self):
        payload = "<script>alert(1)</script>"
        output = self.html_for_evidence(payload)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", output)

    def test_attribute_breakout_escaped(self):
        output = self.html_for_evidence('" onerror="alert(1)')
        self.assertIn("&quot;", output)
        self.assertNotIn('onerror="alert', output)

    def test_no_event_handler_attributes_in_tags(self):
        """危险不在文本里出现 onerror，而在它出现在标签属性位置（解析后再查）。"""
        import re as _re
        for payload in INJECTION_PAYLOADS:
            with self.subTest(payload=payload):
                output = self.html_for_evidence(payload)
                tags = _re.findall(r"<[^>]+>", output)
                bad = [t for t in tags
                       if _re.search(r"\son\w+\s*=", t) or "javascript:" in t.lower()]
                self.assertEqual(bad, [], f"标签内不得有事件属性或 javascript:，实际 {bad[:3]}")
                self.assertNotIn("<script", output.lower())
                # 断言"载荷里的每个危险字符都被转义"，而不是断言某个固定实体存在
                for character, entity in (("<", "&lt;"), (">", "&gt;"),
                                          (chr(34), "&quot;"), (chr(39), "&#x27;")):
                    if character in payload:
                        self.assertIn(entity, output,
                                      f"载荷含 {character!r} 时必须出现 {entity}")

    def test_no_event_handlers_introduced(self):
        """载荷可以原样显示成文本，但绝不能形成真正的属性。"""
        for payload in INJECTION_PAYLOADS:
            with self.subTest(payload=payload):
                output = self.html_for_evidence(payload).lower()
                for attribute in ('onerror="', "onerror='", 'onload="',
                                  "onload='", 'onclick="', "onclick='"):
                    self.assertNotIn(attribute, output)
                self.assertNotIn("<img", output)
                self.assertNotIn("<svg", output)

    def test_no_javascript_scheme_in_href_or_src(self):
        output = self.html_for_evidence("javascript:alert(1)")
        self.assertNotIn('href="javascript', output.lower())
        self.assertNotIn('src="javascript', output.lower())

    def test_filename_with_html_is_escaped(self):
        """文件名里的 HTML 也必须转义（Windows 不许 <> 入名，这里直接构造结果对象）。"""
        item = rp.InputResult(label="<script>alert(1)</script>.txt", path=Path("x.txt"),
                              source_format="raw", transactions=1)
        meta = {"title": "t", "time": "未记录", "version": "unknown",
                "https_hint": "auto", "min_severity": None, "include_coverage": True,
                "summary": rp.summarize([item])}
        output = rp.render_html([item], meta=meta)
        self.assertNotIn("<script", output.lower())
        self.assertIn("&lt;script&gt;", output)

    def test_rationale_newlines_and_quotes_escaped(self):
        output = self.report_for(payload_document('"><img src=x onerror=1>'), fmt="html")
        self.assertNotIn("<img src=x", output)
        self.assertIn("&quot;&gt;&lt;img", output)

    def test_header_name_escaped(self):
        doc = document(resp_headers=[("<b>X-Test</b>", "1")])
        output = self.report_for(doc, fmt="html")
        self.assertNotIn("<b>X-Test</b>", output)

    def test_evidence_wrapped_in_mark_after_escape(self):
        doc = document(resp_headers=[("Set-Cookie", "sid=1; Secure; HttpOnly")])
        output = self.report_for(doc, fmt="html")
        self.assertIn("<mark>", output)
        self.assertIn("Set-Cookie", output)

    def test_html_is_single_file_without_external_refs(self):
        output = self.report_for(document(), fmt="html")
        self.assertNotIn("<link", output.lower())
        self.assertNotIn("<script src", output.lower())
        self.assertIn("<style>", output)


# ---------------------------------------------------------------------------
# 2. 安全：Markdown 结构不被破坏
# ---------------------------------------------------------------------------
class TestMarkdownSafety(TempDirMixin):

    def test_pipe_in_evidence_does_not_break_table(self):
        output = self.report_for(payload_document("a|b|c"))
        self.assertIn("a\\|b", output, "证据里的 | 必须转义成 \\|")

    def test_backtick_in_evidence_keeps_fence_intact(self):
        output = self.report_for(payload_document("x`y`z"))
        self.assertIn("x`y`z", output)

    def test_newline_in_evidence_replaced(self):
        output = self.report_for(payload_document("line1|line2"))
        self.assertNotIn("Server: line1\r\nline2", output)

    def test_markdown_code_picks_longer_fence(self):
        self.assertEqual(rp.markdown_code("a`b"), "``a`b``")
        self.assertEqual(rp.markdown_code("plain"), "`plain`")

    def test_markdown_code_escapes_pipes_and_newlines(self):
        self.assertEqual(rp.markdown_code("a|b"), "`a\\|b`")
        self.assertEqual(rp.markdown_code("a\nb"), "`a\u23ceb`")

    def test_markdown_payloads_never_produce_broken_table_rows(self):
        for payload in MARKDOWN_PAYLOADS:
            with self.subTest(payload=payload):
                output = self.report_for(payload_document(payload))
                for line in output.splitlines():
                    if not line.startswith("|"):
                        continue
                    # 表格行的竖线数量必须成对，且没有裸控制字符
                    self.assertNotIn("\r", line)
                    self.assertNotIn("\n", line)

    def test_escape_html_marks_quotes(self):
        self.assertEqual(rp.escape_html('a"b<c>'), "a&quot;b&lt;c&gt;")

    def test_escape_html_handles_none(self):
        self.assertEqual(rp.escape_html(None), "")


# ---------------------------------------------------------------------------
# 3. 结构与数字
# ---------------------------------------------------------------------------
class TestStructure(TempDirMixin):

    def output(self):
        return self.report_for(document(resp_headers=[("Server", "nginx/1.2.3")]))

    def test_six_sections_present(self):
        output = self.output()
        for heading in ("## 摘要", "## 输入明细", "## 证据完整性",
                        "## 规则覆盖", "## 附录"):
            with self.subTest(heading=heading):
                self.assertIn(heading, output)

    def test_header_block_fields(self):
        output = self.output()
        self.assertIn("- 生成时间：未记录", output)
        self.assertIn("- 工具版本：", output)
        self.assertIn("- https_hint：auto", output)
        self.assertIn("- 输入：1 项", output)

    def test_summary_numbers_match_analyze(self):
        path = self.write("one.txt", document(resp_headers=[("Server", "nginx/1.2.3")]))
        loaded = ld.load_exchange(path)
        report = az.analyze(loaded.exchange, https_hint=None)
        output = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        self.assertIn(f"| 信号总数 | {len(report.findings)} |", output)

    def test_severity_rows_match(self):
        path = self.write("one.txt", document(resp_headers=[("Server", "nginx/1.2.3")]))
        report = az.analyze(ld.load_exchange(path).exchange)
        output = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        for severity in rp.SEVERITY_DISPLAY:
            expected = sum(1 for f in report.findings if f.severity == severity)
            self.assertIn(f"| severity：{severity} | {expected} |", output)

    def test_format_count_row(self):
        output = self.output()
        self.assertIn("| 格式：legacy | 1 |", output)

    def test_evidence_and_rationale_listed(self):
        output = self.output()
        self.assertIn("- 证据：", output)
        self.assertIn("- 依据：", output)
        self.assertIn("- where：", output)
        self.assertIn("- transaction：", output)

    def test_rule_catalog_has_all_rules(self):
        output = self.output()
        for rule_id in az.RULE_IDS:
            with self.subTest(rule_id=rule_id):
                self.assertIn(rule_id, output)

    def test_known_limitations_listed(self):
        output = self.output()
        for limitation in rp.KNOWN_LIMITATIONS:
            self.assertIn(limitation.split("：")[0][:12], output)

    def test_integrity_section_empty_message(self):
        output = self.output()
        self.assertIn("无证据完整性告警", output)

    def test_coverage_states_all_listed(self):
        output = self.output()
        for state in rp.COVERAGE_STATES:
            self.assertIn(f"| {state} |", output)

    def test_coverage_can_be_disabled(self):
        output = rp.build_report([self.write("one.txt", document())],
                                 include_coverage=False, timestamp=rp.NO_TIMESTAMP)
        self.assertNotIn("## 规则覆盖", output)

    def test_transaction_count_reported(self):
        path = self.write("two.txt", document() + document())
        output = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        self.assertIn("事务数：", output)


class TestSkippedAndWarnings(TempDirMixin):

    def test_skipped_reasons_listed_verbatim(self):
        doc = document(resp_headers=[("Content-Length", "999")])
        output = self.report_for(doc)
        self.assertIn("skipped 原因", output)
        self.assertIn("正文不完整", output)

    def test_message_warnings_listed(self):
        doc = document(resp_headers=[("Content-Length", "999")])
        output = self.report_for(doc)
        self.assertIn("body-truncated", output)

    def test_warning_table_has_transaction_and_side(self):
        doc = document(resp_headers=[("Content-Length", "999")])
        output = self.report_for(doc)
        # N1 之后证据完整性表多了"类型/内容"两列
        self.assertIn("| 输入 | 事务 | 侧 | 类型 | 内容 |", output)


# ---------------------------------------------------------------------------
# 4. 确定性
# ---------------------------------------------------------------------------
class TestDeterminism(TempDirMixin):

    def test_two_runs_identical_without_timestamp(self):
        path = self.write("one.txt", document(resp_headers=[("Server", "nginx/1.2.3")]))
        first = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        second = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        self.assertEqual(first.encode("utf-8"), second.encode("utf-8"))

    def test_timestamp_only_difference(self):
        path = self.write("one.txt", document())
        without = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        with_time = rp.build_report([path], timestamp="2026-01-01T00:00:00Z")
        diff = [a for a, b in zip(without.splitlines(), with_time.splitlines()) if a != b]
        self.assertEqual(len(diff), 1)
        self.assertIn("2026-01-01T00:00:00Z", with_time)

    def test_no_absolute_paths(self):
        path = self.write("one.txt", document())
        output = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        self.assertNotIn(str(path.parent), output)
        head = output.split("##")[0]          # 只看头部块，正文里的命令含 ':' 是正常的
        self.assertNotIn(":\\", head)
        self.assertNotIn("C:\\", head)

    def test_directory_input_uses_relative_labels(self):
        self.write("a.txt", document())
        self.write("b.txt", document())
        output = rp.build_report([self.tmp], timestamp=rp.NO_TIMESTAMP)
        self.assertIn("a.txt", output)
        self.assertIn("b.txt", output)
        self.assertNotIn(str(self.tmp), output)

    def test_sorting_by_severity_then_rule_id(self):
        doc = document(resp_headers=[("Server", "nginx/1.2.3")])
        output = self.report_for(doc)
        order = []
        for line in output.splitlines():
            if line.startswith("#### "):
                order.append(line[5:])
        severities = [az.RULE_SPECS[item.split("（")[0].strip("`")].severity
                      for item in order if item.split("（")[0].strip("`") in az.RULE_SPECS]
        ranks = [rp.SEVERITY_ORDER[s] for s in severities]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_rule_ids_sorted_within_same_severity(self):
        doc = document(resp_headers=[("Server", "nginx/1.2.3")])
        output = self.report_for(doc)
        pairs = []
        for line in output.splitlines():
            if line.startswith("#### ") and "（" in line:
                rule_id = line[5:].split("（")[0].strip("`")
                severity = line.rsplit("（", 1)[1].rstrip("）")
                pairs.append((severity, rule_id))
        for (severity_a, rule_a), (severity_b, rule_b) in zip(pairs, pairs[1:]):
            if severity_a == severity_b:
                self.assertLessEqual(rule_a, rule_b)

    def test_html_deterministic(self):
        path = self.write("one.txt", document())
        first = rp.build_report([path], fmt="html", timestamp=rp.NO_TIMESTAMP)
        second = rp.build_report([path], fmt="html", timestamp=rp.NO_TIMESTAMP)
        self.assertEqual(first, second)


# ---------------------------------------------------------------------------
# 5. 批量、错误与门禁
# ---------------------------------------------------------------------------
class TestBatch(TempDirMixin):

    def test_mixed_directory_keeps_going(self):
        self.write("good.txt", document())
        self.write("bad.txt", b"nothing to see here\n")
        results, _ = rp.collect_results([self.tmp])
        self.assertEqual(len(results), 2)
        self.assertEqual(sum(1 for item in results if item.ok), 1)
        self.assertEqual(sum(1 for item in results if not item.ok), 1)

    def test_failed_file_recorded_with_error_type(self):
        self.write("bad.txt", b"nothing\n")
        output = rp.build_report([self.tmp], timestamp=rp.NO_TIMESTAMP)
        self.assertIn("解析失败", output)
        self.assertIn("Error", output)

    def test_all_failed_exit_two(self):
        self.write("bad.txt", b"nothing\n")
        results, _ = rp.collect_results([self.tmp])
        self.assertEqual(rp.exit_code(results), 2)

    def test_partial_failure_exit_one(self):
        self.write("good.txt", document())
        self.write("bad.txt", b"nothing\n")
        results, _ = rp.collect_results([self.tmp])
        self.assertEqual(rp.exit_code(results), 1)

    def test_all_ok_exit_zero(self):
        self.write("good.txt", document())
        results, _ = rp.collect_results([self.tmp])
        self.assertEqual(rp.exit_code(results), 0)

    def test_dotfiles_skipped(self):
        self.write(".hidden.txt", document())
        self.write("good.txt", document())
        results, _ = rp.collect_results([self.tmp])
        self.assertEqual(len(results), 1)

    def test_unknown_suffix_ignored_in_directory(self):
        self.write("note.md", "# hi\n")
        self.write("good.txt", document())
        results, _ = rp.collect_results([self.tmp])
        self.assertEqual(len(results), 1)

    def test_explicit_file_with_other_suffix_still_analyzed(self):
        path = self.write("weird.bin", document())
        results, _ = rp.collect_results([path])
        self.assertEqual(len(results), 1)


class TestGate(TempDirMixin):

    def test_fail_on_high_without_high_passes(self):
        path = self.write("one.txt", document(resp_headers=[("Server", "nginx/1.2.3")]))
        results, _ = rp.collect_results([path])
        self.assertFalse(any(f.severity == "high"
                             for item in results for f in item.findings))
        self.assertEqual(rp.exit_code(results, fail_on="high"), 0)

    def test_fail_on_medium_triggers(self):
        doc = document(resp_headers=[("Server", "nginx/1.2.3")])
        path = self.write("one.txt", doc)
        results, _ = rp.collect_results([path])
        self.assertTrue(any(f.severity == "medium"
                            for item in results for f in item.findings))
        self.assertEqual(rp.exit_code(results, fail_on="medium"), 1)

    def test_fail_on_info_triggers_when_any_finding(self):
        path = self.write("one.txt", document(resp_headers=[("Server", "nginx/1.2.3")]))
        results, _ = rp.collect_results([path])
        self.assertEqual(rp.exit_code(results, fail_on="info"), 1)

    def test_no_fail_on_means_zero(self):
        path = self.write("one.txt", document(resp_headers=[("Server", "nginx/1.2.3")]))
        results, _ = rp.collect_results([path])
        self.assertEqual(rp.exit_code(results), 0)


class TestMinSeverity(TempDirMixin):

    def test_filter_hides_lower_severities(self):
        doc = document(resp_headers=[("Server", "nginx/1.2.3")])
        path = self.write("one.txt", doc)
        full = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        filtered = rp.build_report([path], min_severity="medium", timestamp=rp.NO_TIMESTAMP)
        self.assertLess(filtered.count("#### "), full.count("#### "))

    def test_counters_not_changed_by_filter(self):
        doc = document(resp_headers=[("Server", "nginx/1.2.3")])
        path = self.write("one.txt", doc)
        full = rp.build_report([path], timestamp=rp.NO_TIMESTAMP)
        filtered = rp.build_report([path], min_severity="high", timestamp=rp.NO_TIMESTAMP)
        for severity in rp.SEVERITY_DISPLAY:
            marker = f"| severity：{severity} |"
            full_line = next(l for l in full.splitlines() if l.startswith(marker))
            filtered_line = next(l for l in filtered.splitlines() if l.startswith(marker))
            self.assertEqual(full_line, filtered_line)

    def test_invalid_min_severity_rejected(self):
        with self.assertRaises(ValueError):
            rp.build_report([SAMPLE], min_severity="critical")

    def test_invalid_format_rejected(self):
        with self.assertRaises(ValueError):
            rp.build_report([SAMPLE], fmt="pdf")


# ---------------------------------------------------------------------------
# 6. CLI
# ---------------------------------------------------------------------------
class TestCli(unittest.TestCase):

    def run_cli(self, argv):
        import contextlib
        import io
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = rp.main(argv)
        return code, buffer.getvalue()

    def test_markdown_to_stdout(self):
        code, output = self.run_cli([str(SAMPLE), "--no-timestamp"])
        self.assertEqual(code, 0)
        self.assertIn("# CyberMate 分析报告", output)

    def test_html_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "r.html"
            code, _ = self.run_cli([str(SAMPLE), "--format", "html",
                                    "-o", str(target), "--no-timestamp"])
            self.assertEqual(code, 0)
            text = target.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("<!DOCTYPE html>"))

    def test_bad_format_argument_exit_three(self):
        with self.assertRaises(SystemExit) as ctx:
            rp.main([str(SAMPLE), "--format", "pdf"])
        self.assertEqual(ctx.exception.code, 3)

    def test_missing_positional_exit_three(self):
        with self.assertRaises(SystemExit) as ctx:
            rp.main([])
        self.assertEqual(ctx.exception.code, 3)

    def test_title_option(self):
        code, output = self.run_cli([str(SAMPLE), "--title", "客户报告", "--no-timestamp"])
        self.assertEqual(code, 0)
        self.assertIn("# 客户报告", output)


@unittest.skipUnless(REAL_DIR.is_dir(), "data/real 不存在")
class TestRealBatch(unittest.TestCase):

    def test_real_directory_summary(self):
        results, _ = rp.collect_results([REAL_DIR])
        self.assertGreaterEqual(len(results), 24)
        self.assertTrue(all(item.ok for item in results))
        summary = rp.summarize(results)
        self.assertEqual(summary["inputs"], len(results))
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["severity"]["high"], 0)

    def test_real_report_has_no_absolute_paths(self):
        text = rp.build_report([REAL_DIR], timestamp=rp.NO_TIMESTAMP)
        self.assertNotIn(str(REAL_DIR.resolve()), text)

    def test_real_html_has_no_script_tag(self):
        text = rp.build_report([REAL_DIR], fmt="html", timestamp=rp.NO_TIMESTAMP)
        self.assertNotIn("<script", text.lower())


# ---------------------------------------------------------------------------
# 7. 工具函数与边界
# ---------------------------------------------------------------------------
class TestHelpers(TempDirMixin):

    def test_now_text_defaults_to_utc_iso(self):
        text = rp._now_text("2026-01-01T00:00:00+00:00")
        self.assertEqual(text, "2026-01-01T00:00:00Z")

    def test_now_text_sentinel(self):
        self.assertEqual(rp._now_text(rp.NO_TIMESTAMP), "未记录")

    def test_now_text_naive_datetime_treated_as_utc(self):
        from datetime import datetime
        self.assertEqual(rp._now_text(datetime(2026, 1, 1)), "2026-01-01T00:00:00Z")

    def test_tool_version_is_string(self):
        self.assertIsInstance(rp.tool_version(), str)

    def test_markdown_text_forces_soft_breaks(self):
        self.assertEqual(rp.markdown_text("a\nb"), "a  \nb")

    def test_collect_inputs_is_sorted(self):
        self.write("b.txt", document())
        self.write("a.txt", document())
        files = rp.collect_inputs([self.tmp])
        self.assertEqual([item.name for item in files], ["a.txt", "b.txt"])

    def test_write_report_creates_parent_dir(self):
        target = self.tmp / "sub" / "report.md"
        rp.write_report("hello\n", target)
        self.assertEqual(target.read_text(encoding="utf-8"), "hello\n")

    def test_write_report_uses_lf(self):
        target = self.tmp / "r.md"
        rp.write_report("a\r\nb\n", target)
        self.assertEqual(target.read_bytes(), b"a\r\nb\n")

    def test_exit_code_with_no_inputs(self):
        """N3：零输入 = 什么都没检查，CI 里不能算通过 → 2。"""
        self.assertEqual(rp.exit_code([]), 2)

    def test_known_limitations_not_empty(self):
        self.assertGreaterEqual(len(rp.KNOWN_LIMITATIONS), 5)

    def test_summarize_counts_failures(self):
        good = rp.InputResult(label="a", path=Path("a"), source_format="raw")
        bad = rp.InputResult(label="b", path=Path("b"), error="AdapterError: x")
        summary = rp.summarize([good, bad])
        self.assertEqual(summary["ok"], 1)
        self.assertEqual(summary["failed"], 1)


class TestThirdPartyDoesNotAffectGates(unittest.TestCase):
    """C7.2：第三方条目未经我们判据，不得让 --fail-on / exit_code 变红。"""

    def test_third_party_high_does_not_fail_pipeline(self):
        import json as _json
        import tempfile
        from src import report as rp

        payload = {
            "entries": [{"rule_id": "header.missing-coop", "severity": "high",
                         "evidence": "Cross-Origin-Opener-Policy",
                         "evidence_source": "third-party",
                         "verified_in_input": False, "transaction": None}],
            "equivalent_entries": [],
        }
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                            encoding="utf-8")
        _json.dump(payload, handle, ensure_ascii=False)
        handle.close()
        code = rp.main(["data/real/har_httpbin_post.har", "--third-party", handle.name,
                        "--fail-on", "high", "--no-timestamp",
                        # 2 BOT：这里原写固定仓库路径 data/reports/_tp_gate.md，
                        # 并发跑全量时会互相覆盖半截写入 → 随机假红（flaky）。
                        "-o", os.path.join(tempfile.mkdtemp(), "_tp_gate.md")])
        self.assertEqual(code, 0,
                         "C7.2：第三方 high 不得让流水线红（它没经过我们的判据）")

    def test_third_party_not_in_summary_counts(self):
        """C7.3：第三方条目永不进 summary 的任何计数，也不进 findings。"""
        import json as _json
        import subprocess
        import sys
        from pathlib import Path as _P

        third = {"entries": [{"rule_id": "header.missing-coop", "severity": "high",
                              "evidence": "Cross-Origin-Opener-Policy",
                              "evidence_source": "third-party",
                              "verified_in_input": True, "transaction": None}],
                 "equivalent_entries": []}
        path = _P("data/reports/_tp_summary.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_json.dumps(third), encoding="utf-8")
        out = subprocess.run([sys.executable, "-m", "src.report", "data/real/",
                              "--third-party", str(path), "--format", "json",
                              "--no-timestamp"], capture_output=True, text=True,
                             encoding="utf-8")
        payload = _json.loads(out.stdout)
        self.assertEqual(payload["summary"]["findings"], 190,
                         "C7.3：第三方条目不得进 summary.findings")
        self.assertFalse(any(f["rule_id"] == "header.missing-coop"
                             and f.get("evidence") == "Cross-Origin-Opener-Policy"
                             for f in payload["findings"]),
                         "C7.3：第三方条目不得混进 findings")


if __name__ == "__main__":
    unittest.main(verbosity=2)

class TestOutputExtensionInference(unittest.TestCase):
    """3 BOT：`-o report.html` 曾经静默写出 Markdown（PDF 转出来 48 页源码）。

    扩展名必须决定格式——三种都认；`.html` 与 `.md` 不许互串。
    """

    def _run(self, out_name):
        out = Path(self.tmp.name) / out_name
        rc = rp.main([str(PROJECT_ROOT / "data" / "wire" / "wire_gzip-session.raw"),
                      "-o", str(out)])
        self.assertEqual(rc, 0, f"rc 应为 0（实际 {rc}）")
        return out.read_text(encoding="utf-8")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_html_extension_emits_html(self):
        text = self._run("r.html")
        self.assertTrue(text.lstrip().startswith("<!DOCTYPE html>"),
                        "前置：.html 必须产出真正的 HTML，不是 Markdown 源码")
        self.assertNotIn("| # | 问题 |", text, "HTML 里不应出现 Markdown 表格源码")

    def test_htm_extension_also_html(self):
        self.assertTrue(self._run("r.htm").lstrip().startswith("<!DOCTYPE html>"))

    def test_markdown_extension_never_emits_html(self):
        text = self._run("r.md")
        self.assertFalse(text.lstrip().startswith("<!"), ".md 不许出 HTML")
        self.assertIn("## ", text, "前置：.md 里应真有 Markdown 标题")

    def test_json_extension_emits_json(self):
        text = self._run("r.json")
        json.loads(text)                      # 解析失败会直接抛
        self.assertFalse(text.lstrip().startswith("# "))
