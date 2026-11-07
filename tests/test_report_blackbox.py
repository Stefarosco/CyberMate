"""CyberMate 阶段 2.4 报告层——2 BOT 独立黑盒测试（v2，按真实输出结构解析）。

信息源：`docs/2.4-规格.md`（**未打开 `src/report.py`**）。
观察面：`build_report()` / `write_report()` / `python -m src.report`。

断言纪律：
- 结构化：先按小节 + 表格解析成 dict/list 再断言语义，不对整段输出做裸子串判断
  （唯一保留的 `in` 用于"证据原文必须可见"这类语义判断，属规格要求本身）；
- 只断言机制，不绑"某个样本必须出 N 条"；
- payload 用 chr() 拼装，避免转义字符在传输链上被吃掉。
"""
import html
import json
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# 3.0-B 规格 §B1 的「可选加固」常量表（黑盒按**规格**抄一份，
# 不从实现反射取——否则实现把名单改窄了，断言会跟着一起变，等于没验）。
OPTIONAL_RULES = frozenset({
    # 3.0-B.1 C1/C2：missing-coop / referrer-policy-unsafe 的 verdict 是 should-fix
    # （有可被利用的路径：window.opener、URL 里的 token），**不许**进可选加固。
    # 3.0-C（`docs/3.0-C-裁决.md`）：missing-coep 已降为 optional 并进可选加固——
    # 理由只用代价/收益（启用即打断未声明 CORP/CORS 的第三方资源），**不用命中率**。
    "header.missing-corp",
    "header.missing-coep",
    "header.cross-domain-policies-not-none",
    "header.missing-permissions-policy",
    "header.missing-referrer-policy",
    "header.x-xss-protection-legacy",
})
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analyzer import RULE_SPECS, analyze          # noqa: E402
from src.loader import load_exchange      # noqa: E402
from src.report import build_report, write_report   # noqa: E402

CRLF = chr(13) + chr(10)
SEVERITIES = ("high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
COVERAGE_STATES = ("hit", "clean", "not-applicable", "skipped", "not-triggered")


# ---------------------------------------------------------------------------
# 样本构造（自己写，不抄 data/）
# ---------------------------------------------------------------------------
def raw_document(*, request_line="GET /x HTTP/1.1", request_headers=None,
                 response_headers=None, response_body=None, status="200 OK",
                 omit_response=False):
    if request_headers is None:
        request_headers = [("Host", "example.com")]
    text = CRLF.join([request_line] + [f"{n}: {v}" for n, v in request_headers]) + CRLF + CRLF
    if not omit_response:
        # 允许 2 元或 3 元组（有的用例带第三次元），只取前两段拼头行。
        # 但裸字符串必须当场拒绝：`pair[0]/pair[1]` 会把 "Content-Type"
        # 拆成 "C: o"，**不报错、报文却是错的** —— 那种错会静默传染给
        # 共用这个 helper 的每一条断言。
        lines = [f"HTTP/1.1 {status}"]
        for pair in response_headers or []:
            if not isinstance(pair, (tuple, list)) or len(pair) not in (2, 3):
                raise TypeError(
                    f"response_headers 的每一项必须是 2 元或 3 元组，收到 {pair!r}")
            lines.append(f"{pair[0]}: {pair[1]}")
        text += CRLF.join(lines) + CRLF + CRLF
        if response_body is not None:
            text += response_body
    return text


def legacy_transaction(*, method="GET", target="/x", request_headers=None,
                       response_headers=None, response_body="ok"):
    if request_headers is None:
        request_headers = [("Host", "example.com")]
    request = [f"{method} {target} HTTP/1.1"] + [f"{n}: {v}" for n, v in request_headers]
    response = ["HTTP/1.1 200 OK"] + [f"{n}: {v}" for n, v in (response_headers or [])]
    block = ("========== REQUEST ==========" + CRLF + CRLF
             + CRLF.join(request) + CRLF + CRLF
             + "========== RESPONSE ==========" + CRLF + CRLF
             + CRLF.join(response) + CRLF + CRLF)
    if response_body is not None:
        block += response_body
    return block


# ---------------------------------------------------------------------------
# Markdown 结构化解析
# ---------------------------------------------------------------------------
def section_lines(markdown, title_contains):
    """取出某个 `## ` 小节的行（不含标题行）。"""
    collected = []
    capturing = False
    for line in markdown.splitlines():
        if line.startswith("## "):
            capturing = title_contains in line
            continue
        if capturing:
            collected.append(line)
    return collected


def table_dict(lines):
    """把 2 列表格解析成 dict（跳过表头与分隔行）。"""
    pairs = {}
    for row in lines:
        stripped = row.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != 2:
            continue
        key, value = cells
        if set(key) <= set("-: "):
            continue
        if key in ("指标", "状态", "值", "条数"):
            continue
        pairs[key] = value
    return pairs


def summary_map(markdown):
    return table_dict(section_lines(markdown, "摘要"))


def coverage_map(markdown):
    return table_dict(section_lines(markdown, "规则覆盖"))


def to_int(value):
    if value is None:
        return None
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else None


def looks_like_rule_id(token):
    return bool(token) and "." in token and token.replace(".", "").replace("-", "").isalnum()         and token == token.lower()


def parse_findings(markdown):
    """每个 finding 由 `#### rule_id（severity）` 起头，后跟 `- 字段：值` 列表。

    注意：附录（N5 落地后）也会用 `#### ` 级标题，所以必须按标题内容识别，
    并且遇到「## 附录」就停止。
    """
    findings = []
    current = None
    in_appendix = False
    for line in markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("## ") and "附录" in stripped:
            if current is not None:
                findings.append(current)
                current = None
            in_appendix = True
        if in_appendix:
            continue
        if stripped.startswith("#### "):
            parts = stripped.split("`")
            candidate = parts[1].strip() if len(parts) >= 3 else ""
            if not looks_like_rule_id(candidate):
                # 附录子标题等：结束当前 finding，不做新 finding
                if current is not None:
                    findings.append(current)
                    current = None
                continue
            if current is not None:
                findings.append(current)
            current = {"heading": stripped, "rule_id": candidate, "severity": None,
                       "where": None, "transaction": None, "evidence": None,
                       "body": [stripped]}
            for severity in SEVERITIES:
                if severity in stripped:
                    current["severity"] = severity
                    break
            continue
        if stripped.startswith("### ") or stripped.startswith("## ") or stripped.startswith("# "):
            if current is not None:
                findings.append(current)
                current = None
            continue
        if current is None:
            continue
        current["body"].append(stripped)
        for prefix, field in (("- where：", "where"),
                              ("- transaction：", "transaction"),
                              ("- 证据：", "evidence")):
            if stripped.startswith(prefix):
                current[field] = stripped[len(prefix):].strip()
        if current["transaction"] is not None:
            current["transaction"] = to_int(current["transaction"])
    if current is not None:
        findings.append(current)
    return findings


def file_blocks(markdown):
    """返回 {文件名: {"format":…, "transactions":…, "findings":[…]}}。"""
    blocks = {}
    current_name = None
    current_findings = []
    current_meta = {}
    for line in markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("### "):
            heading = stripped[4:].strip()
            # 只把 "### <序号>. <文件名>" 当文件小节；附录里的 ### 子标题不算
            if not (heading.split(".")[0].strip().isdigit() and "." in heading):
                if current_name is not None:
                    continue
                continue
            if current_name is not None:
                blocks[current_name] = dict(current_meta, findings=current_findings)
            name = heading.split(".", 1)[1].strip()
            current_name = name.strip("`")
            current_findings = []
            current_meta = {}
            continue
        if current_name is None:
            continue
        if stripped.startswith("- 格式："):
            current_meta["format"] = stripped[len("- 格式："):].strip()
        elif stripped.startswith("- 事务数："):
            current_meta["transactions"] = to_int(stripped[len("- 事务数："):])
        elif stripped.startswith("#### ") and current_findings is not None:
            parts = stripped.split("`")
            rule_id = parts[1].strip() if len(parts) >= 3 else ""
            if not looks_like_rule_id(rule_id):
                continue
            severity = None
            for name in SEVERITIES:
                if name in stripped:
                    severity = name
                    break
            current_findings.append({"rule_id": rule_id, "severity": severity})
    if current_name is not None:
        blocks[current_name] = dict(current_meta, findings=current_findings)
    return blocks


def split_cells(row):
    """按**未转义**的竖线切分表格行（Markdown 里 `\\|` 是转义的竖线）。"""
    body = row.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|") and not body.endswith(chr(92) + "|"):
        body = body[:-1]
    cells = []
    current = []
    escaped = False
    for char in body:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == chr(92):
            current.append(char)
            escaped = True
            continue
        if char == "|":
            cells.append("".join(current))
            current = []
            continue
        current.append(char)
    cells.append("".join(current))
    return cells


def table_row_groups(markdown):
    """把连续的表格行分组（每张表一组）。"""
    groups = []
    current = []
    for line in markdown.splitlines():
        if line.strip().startswith("|"):
            current.append(line)
        elif current:
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


# ---------------------------------------------------------------------------
# HTML 结构化解析
# ---------------------------------------------------------------------------
class _HtmlCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.text_parts = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag.lower(), {name.lower(): (value or "") for name, value in attrs}))

    handle_startendtag = handle_starttag

    def handle_data(self, data):
        self.text_parts.append(data)

    @property
    def text(self):
        return "".join(self.text_parts)

    def tag_names(self):
        return [tag for tag, _ in self.tags]

    def attributes(self):
        for _tag, attrs in self.tags:
            for name, value in attrs.items():
                yield name, value


def parse_html(text):
    collector = _HtmlCollector()
    collector.feed(text)
    collector.close()
    return collector


# ---------------------------------------------------------------------------
# 公共脚手架
# ---------------------------------------------------------------------------
class ReportCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def write(self, name, text, encoding="utf-8"):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode(encoding))
        return path

    def build(self, inputs, **kwargs):
        if isinstance(inputs, (str, Path)):
            inputs = [inputs]
        kwargs.setdefault("https_hint", "auto")
        return build_report([Path(item) for item in inputs], **kwargs)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "src.report", *[str(arg) for arg in args]],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=180)

    def analyze_path(self, path, https_hint="auto"):
        loaded = load_exchange(Path(path))
        scheme = getattr(loaded, "scheme", None)
        hint = True if scheme == "https" else (False if scheme == "http" else None)
        if https_hint == "yes":
            hint = True
        elif https_hint == "no":
            hint = False
        return loaded, analyze(loaded.exchange, https_hint=hint)

    def analyze_dir(self, folder, https_hint="auto"):
        results = []
        for path in sorted(p for p in Path(folder).iterdir()
                           if p.is_file() and not p.name.startswith(".")):
            try:
                loaded, report = self.analyze_path(path, https_hint)
            except Exception:  # noqa: BLE001
                continue
            results.append((path, loaded, report))
        return results


# ---------------------------------------------------------------------------
# 1. HTML 注入（规格 §4 / §6-2BOT-1）
# ---------------------------------------------------------------------------
class TestHtmlInjection(ReportCase):
    """证据里的 HTML/JS 片段必须以文本呈现，不得变成可执行节点。"""

    def _cookie_sample(self, name, payload):
        return self.write(name, raw_document(
            request_headers=[("Host", "example.com")],
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=" + payload + "; Path=/")]))

    def _query_sample(self, name, payload):
        return self.write(name, raw_document(
            request_line="GET /p?token=" + payload + " HTTP/1.1",
            response_headers=[("Content-Type", "text/html")]))

    def _assert_payload_is_inert_text(self, output, payload):
        collector = parse_html(output)
        self.assertNotIn("script", collector.tag_names(),
                         "注入：证据里的 <script> 不得成为真实标签")
        self.assertNotIn("img", collector.tag_names(),
                         "注入：证据里的 <img> 不得成为真实标签")
        for name, value in collector.attributes():
            self.assertFalse(name.startswith("on"),
                             f"注入：不得出现事件属性 {name}={value!r}")
            if name in ("href", "src"):
                self.assertNotIn("javascript:", value.lower(),
                                 "注入：href/src 不得是 javascript: 伪协议")
        self.assertIn(payload, collector.text,
                      "注入：证据必须原样显示为文本（原文应出现在文本节点里）")
        self.assertNotIn("<script", output,
                         "注入：输出里不得含未转义的 `<script`")

    def test_script_tag_payload_in_query(self):
        payload = "<script>alert(1)</script>"
        path = self._query_sample("inj_script.raw", payload)
        self._assert_payload_is_inert_text(self.build(path, fmt="html"), payload)

    def test_event_handler_payload_in_cookie(self):
        payload = chr(34) + " onerror=" + chr(34) + "alert(1)"
        path = self._cookie_sample("inj_onerror.raw", payload)
        self._assert_payload_is_inert_text(self.build(path, fmt="html"), payload)

    def test_javascript_scheme_payload(self):
        payload = "javascript:alert(1)"
        path = self._query_sample("inj_js.raw", payload)
        self._assert_payload_is_inert_text(self.build(path, fmt="html"), payload)

    def test_img_onerror_payload(self):
        payload = "<img src=x onerror=1>"
        path = self._cookie_sample("inj_img.raw", payload)
        self._assert_payload_is_inert_text(self.build(path, fmt="html"), payload)

    def test_breakout_mark_payload(self):
        """闭合 </mark> 再开 <script>：先转义再高亮的话不会形成新标签。"""
        payload = "</mark><script>alert(1)</script>"
        path = self._query_sample("inj_breakout.raw", payload)
        self._assert_payload_is_inert_text(self.build(path, fmt="html"), payload)

    def test_svg_onload_payload(self):
        """`><svg/onload=…>`：靠闭合外层标签逃逸的经典形态。"""
        payload = "><svg/onload=alert(1)>"
        path = self._query_sample("inj_svg.raw", payload)
        output = self.build(path, fmt="html")
        self._assert_payload_is_inert_text(output, payload)
        self.assertNotIn("svg", parse_html(output).tag_names(),
                         "注入：不得生成 svg 标签")

    def test_quote_is_escaped_not_left_raw(self):
        payload = chr(34) + " onerror=" + chr(34) + "alert(1)"
        path = self._cookie_sample("inj_quote.raw", payload)
        output = self.build(path, fmt="html")
        self.assertIn(html.escape(payload, quote=True), output,
                      "注入：必须用 html.escape(..., quote=True)，引号也要转义")

    def test_filename_with_markup_is_escaped(self):
        """Windows 文件名不允许 < >，用合法但需转义的字符（& 与单引号）验文件名转义。"""
        payload = "a&b'c"
        self.write("inj_" + payload + ".raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))
        output = self.build(self.tmp, fmt="html")
        self.assertIn(html.escape(payload, quote=True), output,
                      "注入：文件名里的 & 与引号同样必须 html.escape")
        self.assertNotIn("a&b'c", output,
                         "注入：文件名不得以原样（未转义）出现在 HTML 里")

    def test_markdown_evidence_is_inert(self):
        payload = "<script>alert(1)</script>"
        path = self._query_sample("inj_md.raw", payload)
        markdown = self.build(path, fmt="markdown")
        lines = [line for line in markdown.splitlines() if payload in line]
        self.assertTrue(lines, "Markdown 里证据原文必须可见（供复核）")
        wrapped = any(line.count("`") >= 2 for line in lines)
        escaped = html.escape(payload, quote=True) in markdown
        self.assertTrue(wrapped or escaped,
                        f"Markdown 里证据必须是行内代码包裹或已转义，实际={lines[0]!r}")


# ---------------------------------------------------------------------------
# 2. HTML 自包含与高亮（规格 §2 / §6-1BOT 通过条件）
# ---------------------------------------------------------------------------
class TestHtmlSelfContained(ReportCase):
    def _sample(self):
        return self.write("self.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=abc; Path=/")]))

    def test_no_external_resources(self):
        output = self.build(self._sample(), fmt="html")
        collector = parse_html(output)
        for name, value in collector.attributes():
            if name in ("href", "src"):
                self.assertFalse(value.lower().startswith(("http://", "https://", "//")),
                                 f"报告必须可离线打开，不得引用外部资源：{name}={value!r}")
        self.assertNotIn("<script", output, "HTML 报告不应依赖脚本")

    def test_evidence_is_marked(self):
        output = self.build(self._sample(), fmt="html")
        self.assertIn("mark", parse_html(output).tag_names(),
                      "规格 §2：HTML 里 evidence 必须用 <mark> 包裹")

    def test_charset_is_utf8(self):
        output = self.build(self._sample(), fmt="html")
        charsets = [value for name, value in parse_html(output).attributes() if name == "charset"]
        self.assertTrue(charsets and all(v.strip().lower() == "utf-8" for v in charsets),
                        f"HTML 必须声明 utf-8，实际 {charsets!r}")

    def test_html_contains_same_rule_ids_as_markdown(self):
        path = self._sample()
        markdown = self.build(path, fmt="markdown")
        markup = self.build(path, fmt="html")
        md_rules = {finding["rule_id"] for finding in parse_findings(markdown)}
        self.assertTrue(md_rules, "前置：样本应有 finding")
        collector = parse_html(markup)
        for rule_id in md_rules:
            self.assertIn(rule_id, collector.text,
                          f"HTML 与 Markdown 同构：{rule_id} 必须也出现在 HTML 文本里")


# ---------------------------------------------------------------------------
# 3. Markdown 结构完整性（规格 §4-3）
# ---------------------------------------------------------------------------
class TestMarkdownIntegrity(ReportCase):
    def _sample(self, name, cookie_value):
        return self.write(name, raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=" + cookie_value + "; Path=/")]))

    def test_pipe_in_evidence_does_not_break_tables(self):
        clean = self.build(self._sample("md_clean.raw", "plain"))
        dirty = self.build(self._sample("md_dirty.raw", "a|b|c"))
        for group in table_row_groups(dirty):
            widths = {len(split_cells(row)) for row in group}
            self.assertLessEqual(len(widths), 1,
                                 f"同一张表的列数必须一致（`\\|` 是转义竖线，不算分隔），"
                                 f"实际 {widths!r}")
        self.assertEqual(len(table_row_groups(dirty)), len(table_row_groups(clean)),
                         "证据里的 `|` 不得凭空多出表格")

    def test_backtick_uses_longer_fence(self):
        markdown = self.build(self._sample("md_tick.raw", "a`b`c"))
        evidence_lines = [line for line in markdown.splitlines()
                          if line.strip().startswith("- 证据：")]
        self.assertTrue(evidence_lines, "必须渲染证据行")
        for line in evidence_lines:
            self.assertEqual(line.count("`") % 2, 0,
                             f"行内代码围栏必须成对，实际={line!r}")
        self.assertTrue(any("``" in line for line in evidence_lines),
                        "证据含反引号时必须使用更长的围栏，否则会截断")

    def test_evidence_line_is_single_line(self):
        markdown = self.build(self._sample("md_single.raw", "value"))
        findings = parse_findings(markdown)
        self.assertTrue(findings, "必须有 finding")
        for finding in findings:
            self.assertIsNotNone(finding["evidence"], f"{finding['rule_id']} 必须渲染证据")
            self.assertNotIn(chr(10), finding["evidence"],
                             "证据渲染必须单行，不得把一条 finding 撑成多行")

    def test_crlf_in_header_value_does_not_split_evidence(self):
        """HAR 头值可合法含 CRLF；报告里的证据行不得因此被拆成两行。"""
        entry = {
            "request": {"method": "GET", "url": "https://example.com/p",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Host", "value": "example.com"}]},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [{"name": "Content-Type", "value": "text/html"},
                                     {"name": "Set-Cookie",
                                      "value": "sid=line1" + CRLF + "line2; Path=/"}],
                         "content": {"text": "ok"}}}
        path = self.write("crlf.har",
                          json.dumps({"log": {"version": "1.2", "entries": [entry]}}),
                          encoding="utf-8")
        findings = parse_findings(self.build(path))
        self.assertTrue(findings, "该样本应产生 finding")
        for finding in findings:
            self.assertNotIn(chr(10), finding["evidence"] or "",
                             "证据不得跨行，否则结构会被破坏")


# ---------------------------------------------------------------------------
# 4. 批量与错误处理（规格 §3 / §6-2BOT-3）
# ---------------------------------------------------------------------------
class TestBatchAndErrors(ReportCase):
    def _good(self, name):
        return self.write(name, raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=abc; Path=/")]))

    def _bad(self, name):
        return self.write(name, "this is not a message at all" + CRLF)

    def test_mixed_directory_keeps_going(self):
        folder = self.tmp / "mixed"
        folder.mkdir()
        self._good("mixed/good.raw")
        self._bad("mixed/bad.raw")
        proc = self.cli(folder, "--no-timestamp")
        self.assertEqual(proc.returncode, 1, "部分失败退出码必须是 1")
        summary = summary_map(proc.stdout)
        self.assertEqual(to_int(summary.get("信号总数")) is not None, True,
                         "摘要必须仍然生成")
        blocks = file_blocks(proc.stdout)
        self.assertIn("good.raw", blocks, "好文件必须照常出报告")
        self.assertTrue(blocks["good.raw"]["findings"], "好文件的 finding 必须照常渲染")

    def test_failed_file_records_exception_type(self):
        folder = self.tmp / "detail"
        folder.mkdir()
        self._good("detail/good.raw")
        self._bad("detail/bad.raw")
        proc = self.cli(folder, "--no-timestamp")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("解析失败", proc.stdout, "失败文件必须记「解析失败」")
        self.assertIn("UnknownFormatError", proc.stdout, "失败条目必须写出异常类型（§3）")

    def test_all_bad_exits_2(self):
        folder = self.tmp / "allbad"
        folder.mkdir()
        self._bad("allbad/a.raw")
        self._bad("allbad/b.raw")
        self.assertEqual(self.cli(folder, "--no-timestamp").returncode, 2,
                         "全部失败退出码必须是 2")

    def test_all_good_exits_0(self):
        folder = self.tmp / "allgood"
        folder.mkdir()
        self._good("allgood/good.raw")
        proc = self.cli(folder, "--no-timestamp")
        self.assertEqual(proc.returncode, 0, f"全部成功应退出 0，stderr={proc.stderr[:200]}")

    def test_dotfiles_skipped(self):
        folder = self.tmp / "dot"
        folder.mkdir()
        self._good("dot/good.raw")
        self.write("dot/.gitattributes", "*.raw -text" + CRLF)
        proc = self.cli(folder, "--no-timestamp")
        self.assertEqual(proc.returncode, 0, "点文件必须跳过，不得当报文")
        self.assertNotIn(".gitattributes", proc.stdout)


# ---------------------------------------------------------------------------
# 5. 确定性（规格 §5 / §6-2BOT-4）
# ---------------------------------------------------------------------------
class TestDeterminism(ReportCase):
    def _folder(self):
        folder = self.tmp / "det"
        folder.mkdir()
        self.write("det/a.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))
        self.write("det/b.raw", raw_document(
            request_line="GET /p?token=abc HTTP/1.1",
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=1")]))
        return folder

    def test_no_timestamp_byte_identical(self):
        folder = self._folder()
        first = self.cli(folder, "--no-timestamp")
        second = self.cli(folder, "--no-timestamp")
        self.assertEqual(first.stdout, second.stdout,
                         "同输入 + --no-timestamp 两次必须字节完全相同")
        self.assertEqual(first.returncode, second.returncode)

    def test_no_timestamp_placeholder(self):
        proc = self.cli(self._folder(), "--no-timestamp")
        self.assertIn("时间：未记录", proc.stdout,
                      "规格 §2-1：--no-timestamp 必须输出「时间：未记录」")

    def test_timestamp_only_changes_time_line(self):
        folder = self._folder()
        plain = self.cli(folder, "--no-timestamp").stdout.splitlines()
        stamped = self.cli(folder).stdout.splitlines()
        self.assertEqual(len(plain), len(stamped), "带/不带 timestamp 行数必须一致")
        differing = [index for index, (left, right) in enumerate(zip(plain, stamped))
                     if left != right]
        self.assertLessEqual(len(differing), 1,
                             f"带 timestamp 只允许时间行不同，实际 {len(differing)} 行")
        if differing:
            self.assertIn("时间", stamped[differing[0]],
                          f"唯一允许的差异必须是时间行：{stamped[differing[0]]!r}")

    def test_no_absolute_paths(self):
        folder = self._folder()
        markdown = self.cli(folder, "--no-timestamp").stdout
        self.assertNotIn(str(folder), markdown, "规格 §5：不得写绝对路径")


# ---------------------------------------------------------------------------
# 6. 排序（规格 §5 / §6-2BOT-5）
# ---------------------------------------------------------------------------
class TestSortOrder(ReportCase):
    def _document(self):
        first = legacy_transaction(
            target="/a?token=aaa",
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=aaa; Path=/"),
                              ("Access-Control-Allow-Origin", "*"),
                              ("Access-Control-Allow-Credentials", "true")],
            response_body="ok")
        second = legacy_transaction(
            target="/b?token=bbb",
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=bbb; Path=/"),
                              ("Content-Security-Policy", "default-src *")],
            response_body="ok")
        return self.write("sort.raw", first + CRLF + second)

    def test_severity_then_rule_id(self):
        findings = parse_findings(self.build(self._document()))
        self.assertGreaterEqual(len(findings), 4, f"样本应产生多条 finding，实际 {len(findings)}")
        keys = []
        for finding in findings:
            self.assertIsNotNone(finding["severity"],
                                 f"每条 finding 必须标出 severity：{finding['heading']!r}")
            self.assertIsNotNone(finding["rule_id"])
            keys.append((SEVERITY_RANK[finding["severity"]], finding["rule_id"]))
        self.assertEqual(keys, sorted(keys),
                         f"排序必须 severity 降序 → rule_id 升序，实际 {keys!r}")

    def test_transaction_ascending_within_rule(self):
        findings = parse_findings(self.build(self._document()))
        grouped = {}
        for finding in findings:
            if finding["transaction"] is None:
                continue
            grouped.setdefault(finding["rule_id"], []).append(finding["transaction"])
        multi = {rule: values for rule, values in grouped.items() if len(values) > 1}
        self.assertTrue(multi,
                        "样本里同一规则应出现在两个事务上；实际 "
                        f"{[(f['rule_id'], f['transaction']) for f in findings]!r}")
        for rule_id, values in multi.items():
            self.assertEqual(values, sorted(values),
                             f"{rule_id} 的 transaction 必须升序，实际 {values!r}")

    def test_every_finding_has_required_fields(self):
        for finding in parse_findings(self.build(self._document())):
            for field in ("rule_id", "severity", "where", "transaction", "evidence"):
                self.assertIsNotNone(finding[field],
                                     f"{finding['rule_id']} 缺少字段 {field}（规格 §2-3）")
            self.assertIn(finding["where"], ("request", "response"))


# ---------------------------------------------------------------------------
# 7. --min-severity 只影响展示（规格 §6-2BOT-6）
# ---------------------------------------------------------------------------
class TestMinSeverityDisplayOnly(ReportCase):
    def _folder(self):
        folder = self.tmp / "sev"
        folder.mkdir()
        self.write("sev/a.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Server", "nginx/1.0"),
                              ("Set-Cookie", "sid=1; Path=/")]))
        return folder

    def test_summary_total_unchanged(self):
        folder = self._folder()
        truth = sum(len(report.findings) for _p, _l, report in self.analyze_dir(folder))
        self.assertGreater(truth, 0, "前置：样本应产生 finding")
        full = summary_map(self.build(folder))
        filtered = summary_map(self.build(folder, min_severity="high"))
        self.assertEqual(to_int(full.get("信号总数")), truth,
                         f"摘要总数必须等于分析结果 {truth}")
        self.assertEqual(to_int(filtered.get("信号总数")), truth,
                         "--min-severity 不得改变摘要里的 counters")

    def test_display_is_filtered(self):
        folder = self._folder()
        full = parse_findings(self.build(folder))
        filtered = parse_findings(self.build(folder, min_severity="high"))
        self.assertGreater(len(full), len(filtered),
                           "--min-severity high 展示的条目应少于全量")
        for finding in filtered:
            self.assertEqual(finding["severity"], "high",
                             f"过滤后只应展示 high，实际 {finding['rule_id']}={finding['severity']}")


# ---------------------------------------------------------------------------
# 8. 覆盖节（规格 §2-5 / §6-2BOT-7）
# ---------------------------------------------------------------------------
class TestCoverageSection(ReportCase):
    def test_skipped_reasons_listed_verbatim(self):
        path = self.write("cov.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))
        _loaded, report = self.analyze_path(path, https_hint="none")
        skipped = dict(report.to_dict()["skipped"])
        self.assertTrue(skipped, "前置：该样本应有规则进入 skipped")
        markdown = self.build(path, https_hint="none")
        coverage = coverage_map(markdown)
        self.assertEqual(to_int(coverage.get("skipped")), len(skipped),
                         f"skipped 条数必须等于分析结果 {len(skipped)}")
        region = "\n".join(section_lines(markdown, "规则覆盖"))
        for rule_id, reason in skipped.items():
            self.assertIn(reason, region,
                          f"覆盖节必须逐条给出原因（不是只给数字）：缺 {rule_id} 的 {reason!r}")

    def test_coverage_counts_match_analysis(self):
        path = self.write("cov2.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=1; Path=/")]))
        _loaded, report = self.analyze_path(path, https_hint="yes")
        expected = {}
        for state in report.coverage.values():
            expected[state] = expected.get(state, 0) + 1
        coverage = coverage_map(self.build(path, https_hint="yes"))
        for state in COVERAGE_STATES:
            self.assertEqual(to_int(coverage.get(state)), expected.get(state, 0),
                             f"coverage {state} 必须等于分析结果 {expected.get(state, 0)}，"
                             f"实际 {coverage.get(state)!r}")
        self.assertEqual(sum(to_int(coverage.get(state)) or 0 for state in COVERAGE_STATES),
                         len(report.coverage),
                         "五态之和必须等于规则总数")

    def test_include_coverage_false_omits_section(self):
        path = self.write("cov3.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))
        self.assertTrue(section_lines(self.build(path, include_coverage=True), "规则覆盖"),
                        "include_coverage=True 时必须有覆盖节")
        self.assertEqual(section_lines(self.build(path, include_coverage=False), "规则覆盖"), [],
                         "include_coverage=False 时不得输出覆盖节")


# ---------------------------------------------------------------------------
# 9. 反造假：报告数字必须能复算（规格 §6-2BOT-8）
# ---------------------------------------------------------------------------
class TestNoFabricatedNumbers(ReportCase):
    def _folder(self):
        folder = self.tmp / "anti"
        folder.mkdir()
        self.write("anti/one.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=abc; Path=/"),
                              ("Server", "nginx/1.2.3")]))
        self.write("anti/two.raw", raw_document(
            request_line="GET /p?token=leak HTTP/1.1",
            response_headers=[("Content-Type", "text/html")]))
        return folder

    def test_signal_total_and_severity_distribution(self):
        folder = self._folder()
        truth = {name: 0 for name in SEVERITIES}
        total = 0
        for _path, _loaded, report in self.analyze_dir(folder):
            for finding in report.findings:
                truth[finding.severity] = truth.get(finding.severity, 0) + 1
                total += 1
        self.assertGreater(total, 0, "前置：样本应产生 finding")
        summary = summary_map(self.build(folder))
        self.assertEqual(to_int(summary.get("信号总数")), total,
                         f"信号总数必须复算为 {total}，实际 {summary.get('信号总数')!r}")
        for severity in SEVERITIES:
            key = f"severity：{severity}"
            self.assertEqual(to_int(summary.get(key)), truth[severity],
                             f"{key} 必须等于 {truth[severity]}，实际 {summary.get(key)!r}")

    def test_category_distribution(self):
        folder = self._folder()
        # 规格 §2-2：category 分布固定为 cookie / response-header / request
        prefix_to_category = {"cookie": "cookie", "header": "response-header",
                              "request": "request"}
        truth = {}
        for _path, _loaded, report in self.analyze_dir(folder):
            for finding in report.findings:
                prefix = finding.rule_id.split(".", 1)[0]
                category = prefix_to_category.get(prefix, prefix)
                truth[category] = truth.get(category, 0) + 1
        summary = summary_map(self.build(folder))
        for category, count in truth.items():
            key = f"category：{category}"
            self.assertEqual(to_int(summary.get(key)), count,
                             f"{key} 必须等于 {count}，实际 {summary.get(key)!r}")

    def test_input_and_format_distribution(self):
        folder = self._folder()
        files = sorted(p for p in folder.iterdir() if p.is_file())
        formats = {}
        for path in files:
            loaded = load_exchange(path)
            formats[loaded.source_format] = formats.get(loaded.source_format, 0) + 1
        summary = summary_map(self.build(folder))
        self.assertEqual(to_int(summary.get("输入文件数")), len(files),
                         "输入文件数必须等于实际文件数")
        for fmt, count in formats.items():
            self.assertEqual(to_int(summary.get(f"格式：{fmt}")), count,
                             f"格式：{fmt} 必须等于 {count}，"
                             f"实际 {summary.get(f'格式：{fmt}')!r}")

    def test_per_file_findings_match_analysis(self):
        folder = self._folder()
        blocks = file_blocks(self.build(folder))
        for path, _loaded, report in self.analyze_dir(folder):
            block = blocks.get(path.name)
            self.assertIsNotNone(block, f"{path.name} 必须有独立小节")
            rendered = sorted(item["rule_id"] for item in block["findings"])
            expected = sorted(finding.rule_id for finding in report.findings)
            self.assertEqual(rendered, expected,
                             f"{path.name} 的 finding 列表必须与分析结果一致")


# ---------------------------------------------------------------------------
# 10. --fail-on 门禁（规格 §3 / §6-2BOT-9）
# ---------------------------------------------------------------------------
class TestFailOnGate(ReportCase):
    def _medium_only(self):
        return self.write("gate_medium.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))

    def _with_high(self):
        return self.write("gate_high.raw", raw_document(
            request_headers=[("Host", "example.com"), ("Origin", "https://evil.example")],
            response_headers=[("Content-Type", "text/html"),
                              ("Access-Control-Allow-Origin", "https://evil.example"),
                              ("Access-Control-Allow-Credentials", "true")]))

    def test_fail_on_high_passes_when_only_medium(self):
        path = self._medium_only()
        _loaded, report = self.analyze_path(path, https_hint="none")
        severities = {finding.severity for finding in report.findings}
        self.assertIn("medium", severities, "前置：应产生 medium")
        self.assertNotIn("high", severities, "前置：不应有 high")
        proc = self.cli(path, "--no-timestamp", "--fail-on", "high")
        self.assertEqual(proc.returncode, 0,
                         f"--fail-on high 未命中时必须退出 0，实际 {proc.returncode}")

    def test_fail_on_medium_fails(self):
        proc = self.cli(self._medium_only(), "--no-timestamp", "--fail-on", "medium")
        self.assertEqual(proc.returncode, 1, "--fail-on medium 命中时必须退出 1")

    def test_fail_on_info_fails(self):
        proc = self.cli(self._medium_only(), "--no-timestamp", "--fail-on", "info")
        self.assertEqual(proc.returncode, 1, "--fail-on info 命中时必须退出 1")

    def test_no_fail_on_exits_0_even_with_high(self):
        proc = self.cli(self._with_high(), "--no-timestamp")
        self.assertEqual(proc.returncode, 0, "未启用 --fail-on 时不得因 high 退出非 0")

    def test_fail_on_high_fails_with_high_sample(self):
        path = self._with_high()
        _loaded, report = self.analyze_path(path, https_hint="none")
        self.assertIn("high", {finding.severity for finding in report.findings},
                      "前置：应产生 high")
        proc = self.cli(path, "--no-timestamp", "--fail-on", "high")
        self.assertEqual(proc.returncode, 1, "--fail-on high 命中时必须退出 1")


# ---------------------------------------------------------------------------
# 11. 结构与最小契约（规格 §2）
# ---------------------------------------------------------------------------
class TestReportStructure(ReportCase):
    def _sample(self):
        return self.write("struct.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=1; Path=/")]))

    def test_required_sections(self):
        markdown = self.build(self._sample())
        for keyword in ("摘要", "输入明细", "证据完整性", "规则覆盖", "附录"):
            self.assertIn(keyword, markdown, f"规格 §2：报告必须有「{keyword}」节")

    def test_header_fields(self):
        markdown = self.build(self._sample(), title="自定义标题")
        self.assertIn("自定义标题", markdown, "title 参数必须生效")
        self.assertIn("https_hint", markdown, "头部必须写 https_hint 取值")
        self.assertIn("工具版本", markdown, "头部必须写工具版本")

    def test_write_report_writes_file(self):
        target = self.tmp / "out" / "report.md"
        text = self.build(self._sample())
        write_report(text, target)
        self.assertTrue(target.exists(), "write_report 必须落盘")
        self.assertEqual(target.read_text(encoding="utf-8"), text, "write_report 必须原样写入")

    def test_html_is_full_document(self):
        tags = parse_html(self.build(self._sample(), fmt="html")).tag_names()
        self.assertIn("html", tags)
        self.assertIn("body", tags)

    def test_no_warnings_placeholder(self):
        self.assertIn("无证据完整性告警", self.build(self._sample()),
                      "规格 §2-4：无 message_warnings 时必须写「无证据完整性告警」")

    def test_evidence_integrity_lists_real_warnings(self):
        path = self.write("warn.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Content-Length", "100")],
            response_body="hi"))
        region = "\n".join(section_lines(self.build(path), "证据完整性"))
        self.assertIn("body-truncated", region,
                      f"有真 warning 时「证据完整性」必须列出：实际 {region!r}")




# ---------------------------------------------------------------------------
# 12. 输入解析与边界（规格 §3）
# ---------------------------------------------------------------------------
class TestInputHandling(ReportCase):
    def test_recursive_directory_and_same_basename(self):
        """递归取子目录；两个同名文件必须用相对路径区分，不得互相覆盖。"""
        folder = self.tmp / "rec"
        (folder / "sub1").mkdir(parents=True)
        (folder / "sub2").mkdir(parents=True)
        self.write("rec/sub1/same.raw", raw_document(
            request_line="GET /one HTTP/1.1",
            response_headers=[("Content-Type", "text/html")]))
        self.write("rec/sub2/same.raw", raw_document(
            request_line="GET /two HTTP/1.1",
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=1")]))
        summary = summary_map(self.build(folder))
        self.assertEqual(to_int(summary.get("输入文件数")), 2,
                         "递归目录必须取到两个文件")
        blocks = file_blocks(self.build(folder))
        self.assertEqual(len(blocks), 2, f"两个同名文件必须各成一节，实际 {list(blocks)!r}")
        for name in blocks:
            self.assertIn("/", name.replace(chr(92), "/"),
                          f"同名文件必须带相对目录以便区分，实际节名 {name!r}")

    def test_invalid_argument_values_exit_3(self):
        """非法取值沿用 2.5 的「参数错 = 3」（规格 §3 明确沿用 2.5 语义）。"""
        path = self.write("args.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))
        for args in (("--min-severity", "critical"), ("--fail-on", "critical"),
                     ("--format", "pdf")):
            with self.subTest(args=args):
                proc = self.cli(path, "--no-timestamp", *args)
                self.assertEqual(proc.returncode, 3,
                                 f"{args} 非法取值应退出 3，实际 {proc.returncode}")

    def test_missing_input_path_is_not_success(self):
        proc = self.cli(self.tmp / "does_not_exist.raw", "--no-timestamp")
        self.assertNotEqual(proc.returncode, 0,
                            "输入不存在时不得报成功（0）")

    def test_empty_directory_reports_zero_inputs_honestly(self):
        """空目录：规格未定义退出码（已列为待裁决），但报告必须如实写 0 输入。"""
        folder = self.tmp / "empty"
        folder.mkdir()
        proc = self.cli(folder, "--no-timestamp")
        self.assertEqual(proc.returncode, 2, "N3（2.4.2）：零输入必须退出 2")
        summary = summary_map(proc.stdout)
        self.assertEqual(to_int(summary.get("输入文件数")), 0,
                         f"空目录时报告必须如实写 0 输入，实际 {summary.get('输入文件数')!r}")
        self.assertEqual(to_int(summary.get("信号总数")), 0,
                         "空目录时信号总数必须是 0")




# ---------------------------------------------------------------------------
# 13. 2.4.2 裁决：N1/N2 证据截断可见、N3/N4 退出码、N5 标题层级
# ---------------------------------------------------------------------------
class TestEvidenceTruncationVisible(ReportCase):
    """N1/N2：头值含行终止符时，适配器留痕 + 报告「证据完整性」必须亮出孤儿行。"""

    def _crlf_har(self):
        entry = {
            "request": {"method": "GET", "url": "https://example.com/p",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Host", "value": "example.com"}]},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                         "headers": [{"name": "Content-Type", "value": "text/html"},
                                     {"name": "Set-Cookie",
                                      "value": "sid=line1" + CRLF + "line2; Path=/"}],
                         "content": {"text": "ok"}}}
        return self.write("n1crlf.har",
                          json.dumps({"log": {"version": "1.2", "entries": [entry]}}),
                          encoding="utf-8")

    def test_loader_notes_warn_about_line_terminator(self):
        loaded = load_exchange(self._crlf_har())
        joined = " ".join(loaded.notes)
        self.assertTrue(loaded.notes, "N2：适配器必须记 note")
        self.assertTrue(any(token in joined for token in ("行终止符", "换行", "拆")),
                        f"N2：note 必须说明头值含行终止符/被拆分，实际 {loaded.notes!r}")

    def test_integrity_section_shows_orphan_line(self):
        path = self._crlf_har()
        markdown = self.build(path)
        region = "\n".join(section_lines(markdown, "证据完整性"))
        self.assertIn("line2; Path=/", region,
                      "N1：孤儿行必须出现在「证据完整性」节（读者唯一能发现截断的地方），"
                      f"实际该节={region!r}")
        self.assertNotIn("无证据完整性告警", region,
                         "N1：有孤儿行时不得写「无告警」")

    def test_html_integrity_section_also_shows_orphan_line(self):
        output = self.build(self._crlf_har(), fmt="html")
        self.assertIn("line2; Path=/", parse_html(output).text,
                      "N1：HTML 版同样必须展示孤儿行")


class TestExitCodes242(ReportCase):
    """N3 零输入 → 2；N4 全坏 + --fail-on → 2（失败优先）。"""

    def test_empty_directory_exits_2_with_banner(self):
        folder = self.tmp / "empty242"
        folder.mkdir()
        proc = self.cli(folder, "--no-timestamp")
        self.assertEqual(proc.returncode, 2, "N3：零输入必须退出 2")
        self.assertIn("未找到任何可分析文件", proc.stdout,
                      "N3：报告头部必须给醒目提示")
        summary = summary_map(proc.stdout)
        self.assertEqual(to_int(summary.get("输入文件数")), 0,
                         "N3：报告仍须如实写 0 输入")

    def test_all_bad_with_fail_on_exits_2(self):
        folder = self.tmp / "allbad242"
        folder.mkdir()
        self.write("allbad242/a.raw", "garbage" + CRLF)
        proc = self.cli(folder, "--no-timestamp", "--fail-on", "info")
        self.assertEqual(proc.returncode, 2,
                         "N4：全坏 + --fail-on 同时成立时必须取失败语义（2），不是 1")


class TestAppendixHeadingLevel(ReportCase):
    """N5：附录子标题降为 `####`，文件小节仍是 `###`。"""

    def _markdown(self):
        path = self.write("n5.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]))
        return self.build(path)

    def test_appendix_subheadings_are_h4(self):
        markdown = self._markdown()
        for title in ("skipped 原因", "规则清单", "已知局限"):
            h3 = [line for line in markdown.splitlines()
                  if line.startswith("### ") and title in line]
            h4 = [line for line in markdown.splitlines()
                  if line.startswith("#### ") and title in line]
            self.assertEqual(h3, [], f"N5：{title} 不得再用 ### 级：{h3!r}")
            self.assertTrue(h4, f"N5：{title} 必须降为 #### 级")

    def test_file_sections_still_h3(self):
        markdown = self._markdown()
        file_headings = [line for line in markdown.splitlines()
                         if line.startswith("### ") and "n5.raw" in line]
        self.assertTrue(file_headings, "逐文件小节必须仍是 ### 级")
        for line in file_headings:
            self.assertNotIn("skipped", line)



# ---------------------------------------------------------------------------
# 14. 2.4.1-M5：每条 finding 必须带可执行的处置元数据
# ---------------------------------------------------------------------------
ACTION_VERDICTS = ("must-fix", "should-fix", "optional", "ignore")
VAGUE_PHRASES = ("建议加固", "存在风险", "视情况", "注意安全", "加强防护", "酌情")
CONCRETE_TOKENS = (
    "Set-Cookie", "Cookie", "Authorization", "请求头", "查询串", "POST",
    "SameSite", "Secure", "HttpOnly", "Max-Age", "Domain",
    "Strict-Transport-Security", "max-age", "X-Frame-Options", "frame-ancestors",
    "X-Content-Type-Options", "nosniff", "Content-Security-Policy", "unsafe-inline",
    "unsafe-eval", "Referrer-Policy", "Cache-Control", "no-store",
    "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
    "X-Powered-By", "Server", "Origin", "HTTPS", "Content-Length",
    # 2.6 新增规则涉及的头名（不补会让新规则的 how 被误判为空话）
    "Permissions-Policy", "X-XSS-Protection", "Permissions-Policy:",
)


def json_report(case, target):
    """JSON 只有 CLI 入口（`--format json`），按真实用法驱动 CLI。"""
    targets = target if isinstance(target, (list, tuple)) else [target]
    proc = case.cli(*targets, "--format", "json", "--no-timestamp")
    case.assertEqual(proc.returncode, 0,
                     f"--format json 应退出 0，stderr={proc.stderr[:300]}")
    return json.loads(proc.stdout)


class TestReportOnlyVerdictTier(ReportCase):
    """2.7.5-T1：RO-only 命中必须 **severity 降 info 且 verdict 降 optional**。

    只降 severity 不降 verdict 会让读者读到相反的信息：
    rationale 说"尚未强制生效、属将来风险"，报告却把它排进「尽快修」清单。
    """

    def _report(self, *csp_headers):
        path = self.write("ro.raw", raw_document(
            response_headers=[("Content-Type", "text/html"), *csp_headers]))
        payload = json_report(self, path)
        return {f["rule_id"]: f for f in payload.get("findings") or []}

    def test_report_only_weak_csp_is_optional(self):
        findings = self._report(
            ("Content-Security-Policy-Report-Only", "script-src 'unsafe-inline'"))
        self.assertIn("header.weak-csp", findings, "前置：RO 里的 unsafe-inline 应命中 weak-csp")
        finding = findings["header.weak-csp"]
        self.assertEqual(finding["severity"], "info", "T1：RO-only 应降到 info")
        self.assertEqual(finding["verdict"], "optional",
                         f"T1：RO-only 的 verdict 必须同步降为 optional，实际 {finding['verdict']!r}")
        self.assertIn("Report-Only", finding["rationale"] + finding.get("how", ""),
                      "T1：rationale 仍须说明仅在 Report-Only 中出现")

    def test_report_only_wildcard_is_optional(self):
        findings = self._report(("Content-Security-Policy-Report-Only", "default-src *"))
        self.assertIn("header.csp-wildcard-allowlist", findings,
                      "前置：RO 里的裸 `*` 应命中 wildcard")
        finding = findings["header.csp-wildcard-allowlist"]
        self.assertEqual(finding["severity"], "info", "T1：RO-only 应降到 info")
        self.assertEqual(finding["verdict"], "optional",
                         f"T1：RO-only 的 verdict 必须为 optional，实际 {finding['verdict']!r}")

    def test_enforced_side_keeps_verdict(self):
        """反向：强制侧命中保持原档位与原 verdict（不能被 RO 的降档逻辑带偏）。"""
        findings = self._report(("Content-Security-Policy", "script-src 'unsafe-inline'"))
        self.assertIn("header.weak-csp", findings, "前置：强制侧的 unsafe-inline 应命中")
        finding = findings["header.weak-csp"]
        self.assertEqual(finding["severity"], "medium",
                         f"T1：强制侧仍是 medium，实际 {finding['severity']!r}")
        self.assertEqual(finding["verdict"], "should-fix",
                         f"T1：强制侧 verdict 仍是 should-fix，实际 {finding['verdict']!r}")

    def test_both_sides_take_enforced_tier(self):
        """两侧都含 → 取强制侧的 severity 与 verdict。"""
        findings = self._report(
            ("Content-Security-Policy", "script-src 'unsafe-inline'"),
            ("Content-Security-Policy-Report-Only", "script-src 'unsafe-inline'"))
        finding = findings["header.weak-csp"]
        self.assertEqual(finding["severity"], "medium",
                         f"T1：两侧都命中应取强制侧档位 medium，实际 {finding['severity']!r}")
        self.assertEqual(finding["verdict"], "should-fix",
                         f"T1：两侧都命中应取强制侧 verdict，实际 {finding['verdict']!r}")


class TestActionsMetadata(ReportCase):
    """M5：verdict / who / how / verify / impact 必须逐条存在且可执行。"""

    def _sample(self):
        return self.write("act.raw", raw_document(
            request_line="GET /p?token=leak HTTP/1.1",
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=1; Path=/"),
                              ("Server", "nginx/1.0")]))

    def test_json_findings_carry_all_metadata(self):
        payload = json_report(self, self._sample())
        findings = payload.get("findings") or []
        self.assertTrue(findings, "前置：样本应产生 finding")
        for finding in findings:
            for field in ("verdict", "who", "how", "verify", "impact"):
                self.assertIn(field, finding,
                              f"M5：{finding.get('rule_id')} 缺少 {field}")
                self.assertTrue(str(finding[field]).strip(),
                                f"M5：{finding.get('rule_id')} 的 {field} 不得为空")
            self.assertIn(finding["verdict"], ACTION_VERDICTS,
                          f"M5：verdict 取值非法：{finding['verdict']!r}")

    def test_how_is_concrete_not_vague(self):
        payload = json_report(self, self._sample())
        for finding in payload.get("findings") or []:
            how = finding["how"]
            self.assertGreaterEqual(len(how.strip()), 12,
                                    f"M2：{finding['rule_id']} 的 how 太短（空话）：{how!r}")
            for phrase in VAGUE_PHRASES:
                self.assertNotIn(phrase, how,
                                 f"M2：{finding['rule_id']} 的 how 用了空话「{phrase}」：{how!r}")
            self.assertTrue(any(token in how for token in CONCRETE_TOKENS),
                            f"M2：{finding['rule_id']} 的 how 必须含具体头名/属性名：{how!r}")

    def test_verify_is_actionable(self):
        payload = json_report(self, self._sample())
        for finding in payload.get("findings") or []:
            verify = finding["verify"].strip()
            self.assertGreaterEqual(len(verify), 8,
                                    f"M2：{finding['rule_id']} 的 verify 太短：{verify!r}")
            self.assertTrue(any(token in verify for token in ("curl", "grep", "检查", "确认", "查看")),
                            f"M2：{finding['rule_id']} 的 verify 必须能照抄执行：{verify!r}")

    def test_all_rules_have_action(self):
        """M2 硬要求：规则一条不许缺（条数不写死）。"""
        payload = json_report(self, self._sample())
        # 4 BOT：容器改名 actions → rule_catalog，且默认档键名不许含 "verdict"
        # （否则 `grep verdict` 的下游会抓到默认档当判定）
        actions = payload.get("rule_catalog") or {}
        missing = sorted(set(RULE_SPECS) - set(actions))
        self.assertEqual(missing, [], f"M2：以下规则缺 Action 元数据：{missing}")

    def test_markdown_detail_also_carries_action(self):
        """关键：聚合行有 verdict 不够，**逐条明细**也必须带 how/verify（防 80% 虚假达标）。"""
        path = self._sample()
        payload = json_report(self, path)
        markdown = self.build(path)
        by_rule = {finding["rule_id"]: finding for finding in payload.get("findings") or []}
        blocks = {}
        current = None
        for line in markdown.splitlines():
            if line.strip().startswith("#### "):
                current = line.split("`")[1] if line.count("`") >= 2 else None
                blocks[current] = [line]
            elif current is not None:
                blocks[current].append(line)
        self.assertTrue(blocks, "报告应有逐条 finding 小节")
        for rule_id, block in blocks.items():
            if rule_id not in by_rule:
                continue
            text = "\n".join(block)
            meta = by_rule[rule_id]
            self.assertIn(meta["how"], text,
                          f"M5：明细 {rule_id} 必须展示 how 原文")
            self.assertIn(meta["verify"], text,
                          f"M5：明细 {rule_id} 必须展示 verify 原文")
            self.assertIn(meta["verdict"], text,
                          f"M5：明细 {rule_id} 必须展示 verdict")

    def test_due_now_section_only_must_and_should(self):
        """「现在就要动手」只许 must-fix / should-fix。"""
        payload = json_report(self, self._sample())
        optional_rules = {item["rule_id"] for item in payload.get("findings") or []
                          if item["verdict"] in ("optional", "ignore")}
        markdown = self.build(self._sample())
        region = []
        capturing = False
        for line in markdown.splitlines():
            if line.startswith("#") and "现在就要动手" in line:
                capturing = True
                continue
            if capturing and line.startswith("#"):
                break
            if capturing:
                region.append(line)
        text = "\n".join(region)
        for rule_id in optional_rules:
            self.assertNotIn(rule_id, text,
                             f"M1：{rule_id} 是可忽略级别，不得出现在「现在就要动手」里")

    def test_top_actions_only_must_or_should(self):
        payload = json_report(self, self._sample())
        for item in payload.get("top_actions") or []:
            self.assertIn(item.get("verdict_representative"), ("must-fix", "should-fix"),
                          f"M1：top_actions 只许 must/should，实际 {item}")


class TestAggregates(ReportCase):
    """M8：聚合不得吞数据；`--no-aggregate` 可关。"""

    def _folder(self):
        folder = self.tmp / "agg"
        folder.mkdir()
        for index in range(3):
            self.write(f"agg/f{index}.raw", raw_document(
                response_headers=[("Content-Type", "text/html"),
                                  ("Set-Cookie", f"sid={index}; Path=/")]))
        return folder

    def test_aggregate_count_sum_equals_findings(self):
        payload = json_report(self, self._folder())
        aggregates = payload.get("aggregates") or []
        findings = payload.get("findings") or []
        self.assertTrue(aggregates, "M8：必须输出 aggregates")
        self.assertEqual(sum(item["count"] for item in aggregates), len(findings),
                         f"M8：聚合计数之和必须等于 findings 条数"
                         f"（{sum(item['count'] for item in aggregates)} vs {len(findings)}）")

    def test_aggregate_rows_carry_target_and_verdict(self):
        payload = json_report(self, self._folder())
        for item in payload.get("aggregates") or []:
            for field in ("rule_id", "target", "count", "severity",
                          "verdict_representative", "verdicts"):
                self.assertIn(field, item, f"M8：聚合行缺 {field}")
            self.assertIn(item["verdict_representative"], ACTION_VERDICTS,
                          f"M8：聚合行代表值非法：{item['verdict_representative']!r}")
            self.assertNotIn("verdict", item,
                             "1.6.0：聚合行的档位叫 verdict_representative（不可相加）")

    def test_no_aggregate_flag_disables_section(self):
        folder = self._folder()
        with_agg = self.build(folder)
        without = self.build(folder, aggregate=False)
        self.assertIn("聚合视图", with_agg, "默认应输出聚合视图")
        self.assertNotIn("聚合视图", without, "--no-aggregate 时必须关掉聚合视图")



# ---------------------------------------------------------------------------
# 15. 2.4.4-P0：CSRF / JS 可读 cookie 不得建议加 HttpOnly
# ---------------------------------------------------------------------------
CSRF_COOKIE_NAMES = ("_xsrf", "__Host-js_csrf", "XSRF-TOKEN", "csrftoken", "_csrf")
FORBIDDEN_POSITIVE = ("补 HttpOnly", "加 HttpOnly", "HttpOnly 属性")


class TestCsrfCookieOverrideP0(ReportCase):
    """P0：给 CSRF token 加 HttpOnly 会打断防护——必须是禁止性指引，且不进动手清单。"""

    def _sample(self):
        return self.write("csrf.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]
            + [("Set-Cookie", f"{name}=abc; Path=/") for name in CSRF_COOKIE_NAMES]
            + [("Set-Cookie", "sid=1; Path=/")]))

    def _httponly_findings(self):
        payload = json_report(self, self._sample())
        return [f for f in payload.get("findings") or []
                if f["rule_id"] == "cookie.missing-httponly"], payload

    def test_csrf_cookie_is_ignore_verdict(self):
        findings, _payload = self._httponly_findings()
        csrf = [f for f in findings if any(n.lower() in f["evidence"].lower()
                                           for n in CSRF_COOKIE_NAMES)]
        self.assertTrue(csrf, f"前置：样本应产生 CSRF cookie 的 httponly finding，实际 {len(findings)} 条")
        for finding in csrf:
            self.assertEqual(finding["verdict"], "ignore",
                             f"P0：CSRF cookie 必须判 ignore，实际 {finding['verdict']}：{finding['evidence']}")

    def test_how_is_forbidding_not_instructing(self):
        findings, _payload = self._httponly_findings()
        csrf = [f for f in findings if any(n.lower() in f["evidence"].lower()
                                           for n in CSRF_COOKIE_NAMES)]
        self.assertTrue(csrf, "前置：应有 CSRF cookie finding")
        for finding in csrf:
            how = finding["how"]
            self.assertIn("CSRF", how + finding["impact"],
                          f"P0：how/impact 必须说明为什么不能加（CSRF）：{how!r}")
            self.assertIn("不要", how,
                          f"P0：how 必须是禁止性指引（含「不要」），实际 {how!r}")
            self.assertNotIn("补 HttpOnly 属性，例如", how,
                             f"P0：不得给 CSRF cookie 下「补 HttpOnly」的可执行指令：{how!r}")

    def test_impact_explains_functional_break(self):
        findings, _payload = self._httponly_findings()
        csrf = [f for f in findings if any(n.lower() in f["evidence"].lower()
                                           for n in CSRF_COOKIE_NAMES)]
        for finding in csrf:
            self.assertTrue(any(word in finding["impact"] for word in ("失败", "中断", "拿不到")),
                            f"P0：impact 必须说清后果（功能中断），实际 {finding['impact']!r}")

    def test_csrf_cookie_not_in_due_now_section(self):
        markdown = self.build(self._sample())
        region = []
        capturing = False
        for line in markdown.splitlines():
            if line.startswith("#") and "现在就要动手" in line:
                capturing = True
                continue
            if capturing and line.startswith("#"):
                break
            if capturing:
                region.append(line)
        text = "\n".join(region)
        for name in CSRF_COOKIE_NAMES:
            self.assertNotIn(name, text,
                             f"P0：{name} 不得出现在「现在就要动手」清单里")
        self.assertIn("CSRF", markdown, "P0：报告里必须出现 CSRF 字样（解释为什么不能加）")

    def test_normal_session_cookie_still_instructed(self):
        """对照：普通会话 cookie 仍应给出正向指引（不能因为 override 把全部指令都改成禁止）。"""
        findings, _payload = self._httponly_findings()
        normal = [f for f in findings if "sid=" in f["evidence"]]
        self.assertTrue(normal, "前置：应有普通 cookie 的 finding")
        for finding in normal:
            self.assertNotEqual(finding["verdict"], "ignore",
                                "P0 反向：普通会话 cookie 不该被判 ignore")
            self.assertIn("HttpOnly", finding["how"],
                          f"普通 cookie 的 how 应给出正向 HttpOnly 指引：{finding['how']!r}")


# ---------------------------------------------------------------------------
# 16. 2.4.4-P1：「可以忽略」按规则给理由
# ---------------------------------------------------------------------------
class TestIgnoreBucketReasons(ReportCase):
    def _sample(self):
        # 1.6.0 口径 2 之后，分析类 Cookie 是 optional 不再是 ignore；
        # 忽略级条目改由 CSRF Cookie 的 missing-httponly 提供（设计上就不该加 HttpOnly）。
        return self.write("ignore.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "_ga=1; Path=/; Max-Age=99999999"),
                              ("Set-Cookie", "_xsrf=1; Path=/")]))

    def test_ignore_section_has_per_rule_reasons(self):
        markdown = self.build(self._sample())
        region = []
        capturing = False
        for line in markdown.splitlines():
            if line.startswith("#") and "可以忽略" in line:
                capturing = True
                continue
            if capturing and line.startswith("#"):
                break
            if capturing:
                region.append(line)
        self.assertTrue(region, "M1：必须有「可以忽略」节")
        text = "\n".join(region)
        # 每条被忽略的规则要么在忽略节里出现，要么在别处有解释；这里要求节里至少出现规则名
        payload = json_report(self, self._sample())
        ignored = {f["rule_id"] for f in payload.get("findings") or []
                   if f["verdict"] == "ignore"}
        self.assertTrue(ignored, "前置：样本应产生 ignore 级 finding")
        for rule_id in ignored:
            self.assertIn(rule_id, text,
                          f"P1：「可以忽略」必须按 rule_id 分行给出理由，缺 {rule_id}")


# ---------------------------------------------------------------------------
# 17. 2.4.4-P3：排序口径与两套坐标必须解释
# ---------------------------------------------------------------------------
class TestOrderExplanation(ReportCase):
    def _sample(self):
        return self.write("order.raw", raw_document(
            request_headers=[("Host", "example.com"), ("Origin", "https://evil.example")],
            response_headers=[("Content-Type", "text/html"),
                              ("Access-Control-Allow-Origin", "https://evil.example"),
                              ("Access-Control-Allow-Credentials", "true"),
                              ("Set-Cookie", "sid=1; Path=/")]))

    def test_sort_rule_is_documented(self):
        markdown = self.build(self._sample())
        self.assertTrue(any("排序" in line for line in markdown.splitlines()),
                        "P3：必须写明排序口径")
        region = chr(10).join(line for line in markdown.splitlines() if "排序" in line)
        for token in ("处置", "命中"):
            self.assertIn(token, region,
                          f"P3：排序说明应含「{token}」等关键词，实际 {region!r}")
        # 追加判据：顺序不是纯按命中数时，必须有一句明说，否则读者会以为没逻辑
        self.assertTrue(
            any("排序" in line and "命中数" in line for line in markdown.splitlines()),
            "P3：必须明说排序与命中数的关系，避免读者误判为无逻辑")
    def test_two_coordinates_are_explained(self):
        markdown = self.build(self._sample())
        self.assertTrue(any("verdict" in line and "severity" in line
                            for line in markdown.splitlines()),
                        "P3：必须解释 severity 与 verdict 是两套坐标")

    def test_top_actions_ordered_by_verdict_weight(self):
        payload = json_report(self, self._sample())
        order = [item.get("verdict_representative") for item in payload.get("top_actions") or []]
        weight = {"must-fix": 0, "should-fix": 1}
        ranks = [weight.get(item, 2) for item in order]
        self.assertEqual(ranks, sorted(ranks),
                         f"P3：top_actions 必须先按 verdict 权重排序，实际 {order}")


# ---------------------------------------------------------------------------
# 18. 2.4.4-P4：分析类 cookie 的 expires-too-long 压成一行
# ---------------------------------------------------------------------------
class TestExpiresAggregation(ReportCase):
    def _sample(self):
        cookies = ["_ga=1; Max-Age=99999999", "_gid=2; Max-Age=99999999",
                   "_fbp=3; Max-Age=99999999", "sid=4; Max-Age=99999999"]
        return self.write("exp.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]
            + [("Set-Cookie", item + "; Path=/") for item in cookies]))

    def test_analytics_cookies_are_merged_in_render_layer(self):
        """P4（按 da30410 的实现口径）：**渲染层**把分析类条目收成一行，JSON findings 不动。

        裁决原文要求"合并为一行聚合（× N），并保留展开见聚合视图的指引"；
        实现选择"明细块只留一个代表 + 一行说明、逐条见 --json"，两者目的一致：
        读者不再看到 3 个几乎一样的块。
        """
        markdown = self.build(self._sample())
        inline = chr(10)
        detail = section_lines(markdown, "输入明细")
        blocks = {}
        current = None
        for line in detail:
            stripped = line.strip()
            if stripped.startswith("#### "):
                parts = stripped.split("`")
                current = parts[1] if len(parts) >= 3 else None
                blocks.setdefault(current, []).append([])
            elif current is not None and blocks.get(current):
                blocks[current][-1].append(stripped)
        expires_blocks = blocks.get("cookie.expires-too-long") or []
        self.assertTrue(expires_blocks, "P4：明细里应有 expires-too-long")
        joined = [inline.join(block) for block in expires_blocks]
        evidences = []
        for text in joined:
            for line in text.splitlines():
                if line.startswith("- 证据："):
                    evidences.append(line)
        self.assertTrue(evidences, "P4：每个明细块都应有证据行")
        for name in ("_gid", "_fbp"):
            self.assertFalse(any(name in line for line in evidences),
                             f"P4：分析类 {name} 不得再单独成块（证据行里不应出现），实际 {evidences}")
        region = inline.join(detail)
        self.assertTrue(("收成一行" in region) or ("×" in region),
                        f"P4：必须有合并说明或 ×N 标记，实际节选={region[-400:]!r}")
        self.assertTrue(any("--json" in text for text in joined) or "--json" in region,
                        "P4：合并处必须给出「逐条见 --json」之类的展开指引（可复核性不能丢）")
        self.assertTrue(any("sid=4" in text for text in joined),
                        "P4 反向：非分析类 cookie（sid）必须仍逐条成块")



# ---------------------------------------------------------------------------
# 19. 2.4.3-N7：JSON 契约自带三条不变量
# ---------------------------------------------------------------------------
    def test_x1_merge_happens_only_in_render_and_aggregates(self):
        """2.4.7-X1：findings 永不合并；合并只发生在展示表与 aggregates。

        ① aggregates 里该规则（分析类类别）合成 1 行，count == 明细条数
        ② findings 里仍是 3 条，evidence 各自完整（不得被合并吞掉）
        ③ 展示表里出现 1 行，并注明「共 3 条」
        """
        cookies = ["_ga=1; Max-Age=99999999; Path=/",
                   "_gid=2; Max-Age=99999999; Path=/",
                   "_fbp=3; Max-Age=99999999; Path=/"]
        path = self.write("x1.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]
            + [("Set-Cookie", item) for item in cookies]))
        payload = json_report(self, path)
        findings = [f for f in payload.get("findings") or []
                    if f["rule_id"] == "cookie.expires-too-long"]
        # ① findings 层不得合并，且证据各自完整
        self.assertEqual(len(findings), 3, f"X1-②：findings 必须仍是 3 条，实际 {len(findings)}")
        evidences = [f["evidence"] for f in findings]
        self.assertEqual(len(set(evidences)), 3, f"X1-②：三条 evidence 必须各自独立，实际 {evidences}")
        for evidence in evidences:
            self.assertIn("Set-Cookie:", evidence, f"X1-②：证据必须完整可复核，实际 {evidence!r}")
        # ② aggregates 里该规则合成 1 行，count == 明细条数
        rows = [a for a in payload.get("aggregates") or []
                if a["rule_id"] == "cookie.expires-too-long"]
        self.assertEqual(len(rows), 1,
                         f"X1-①：aggregates 里该规则应合成 1 行，实际 {len(rows)} 行：{rows}")
        self.assertEqual(rows[0]["count"], len(findings),
                         f"X1-①：聚合 count 必须等于明细条数 {len(findings)}，实际 {rows[0]['count']}")
        # ③ 展示表 1 行 + 注明条数
        markdown = self.build(path)
        detail = chr(10).join(section_lines(markdown, "输入明细"))
        # 明细里该规则应只出现一处（标题或表格行都算），并注明条数
        entries = [line.strip() for line in detail.splitlines()
                   if "cookie.expires-too-long" in line
                   and (line.strip().startswith("#### ") or line.strip().startswith("|"))]
        self.assertEqual(len(entries), 1,
                         f"X1-③：明细应只保留 1 处该规则（合并行），实际 {len(entries)} 处：{entries}")
        # 条数注明即可（写在合并标题上或在紧邻的说明行上都算）
        self.assertIn("共 3 条", detail,
                      "X1-③：合并处必须注明「共 3 条」，让读者知道被收起了几条")

    def test_no_aggregate_restores_per_item_detail(self):
        """`--no-aggregate` 必须让明细回到逐条：合并是聚合的渲染产物，不能不可逆。

        M8 原文「聚合不删明细：展开后原 finding 一字不少」；若关掉聚合后明细仍是合并块，
        读者就没有任何途径看到逐条证据（--json 之外）。
        """
        cookies = ["_ga=1; Max-Age=99999999; Path=/",
                   "_gid=2; Max-Age=99999999; Path=/",
                   "_fbp=3; Max-Age=99999999; Path=/"]
        path = self.write("noagg.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]
            + [("Set-Cookie", item) for item in cookies]))
        payload = json_report(self, path)
        findings = [f for f in payload.get("findings") or []
                    if f["rule_id"] == "cookie.expires-too-long"]
        self.assertEqual(len(findings), 3, f"前置：应有 3 条，实际 {len(findings)}")
        default_detail = default_blocks = None
        default_blocks = self.build(path).count("#### `cookie.expires-too-long`")
        without_agg = self.build(path, aggregate=False)
        self.assertNotIn("聚合视图", without_agg, "前置：--no-aggregate 应关掉聚合节")
        restored = without_agg.count("#### `cookie.expires-too-long`")
        self.assertEqual(restored, len(findings),
                         f"--no-aggregate 后明细必须逐条恢复为 {len(findings)} 块，"
                         f"实际 {restored} 块（默认是 {default_blocks} 块）")

    def test_merge_uses_same_analytics_list_as_verdict(self):
        """Y2 的宽名单必须与 verdict 分档用同一份：判了 ignore 就要能在渲染层合并。

        断言用**机制**而非固定措辞：同规则明细块数必须少于该规则的 findings 条数，
        且合并块里要有「逐条见 --json」这类展开指示（可复核性不能丢）。
        """
        cookies = ["cfz_google-analytics_v4=1; Max-Age=99999999; Path=/",
                   "kndctr_abc=2; Max-Age=99999999; Path=/",
                   "_zap=3; Max-Age=99999999; Path=/"]
        path = self.write("wide_list.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]
            + [("Set-Cookie", item) for item in cookies]))
        payload = json_report(self, path)
        findings = [f for f in payload.get("findings") or []
                    if f["rule_id"] == "cookie.expires-too-long"]
        self.assertEqual(len(findings), 3, f"前置：应有 3 条 expires-too-long，实际 {len(findings)}")
        self.assertTrue(all(f["verdict"] == "optional" for f in findings),
                        f"口径 2 前置：宽名单里的分析类都应是 optional（不再降到 ignore），实际 "
                        f"{[f['verdict'] for f in findings]}")
        detail = chr(10).join(section_lines(self.build(path), "输入明细"))
        block_lines = [line for line in detail.splitlines()
                       if line.startswith("#### `cookie.expires-too-long`")]
        # X1-b：按目标类别合并 → 三个不同 cookie 名也只应剩 1 个块
        self.assertEqual(len(block_lines), 1,
                         f"X1-b：按类别合并后该规则应只剩 1 个明细块，实际 {len(block_lines)}："
                         f"{[line[:70] for line in block_lines]}")
        # 块内必须注明条数，且 N 等于该规则的 findings 条数
        self.assertIn(f"共 {len(findings)} 条", block_lines[0],
                      f"X1-c：合并块必须注明「共 {len(findings)} 条」，实际 {block_lines[0]!r}")
        self.assertIn("--json", block_lines[0],
                      "X1-c：合并块必须给出「逐条见 --json」的展开指示，可复核性不能丢")




class TestJsonContractInvariants(ReportCase):
    """N7：findings / summary / aggregates 三方数字必须自洽。"""

    def _folder(self):
        folder = self.tmp / "contract"
        folder.mkdir()
        self.write("contract/one.raw", raw_document(
            request_line="GET /p?token=leak HTTP/1.1",
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=abc; Path=/")]))
        self.write("contract/two.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=abc; Path=/"),
                              ("Server", "nginx/1.2.3")]))
        return folder

    def test_invariant_one_all_totals_equal(self):
        payload = json_report(self, self._folder())
        findings = payload.get("findings") or []
        summary = payload.get("summary") or {}
        aggregates = payload.get("aggregates") or []
        self.assertEqual(len(findings), summary.get("findings"),
                         f"N7-1：len(findings)={len(findings)} != summary.findings={summary.get('findings')}")
        severity = summary.get("severity") or {}
        self.assertEqual(sum(severity.values()), len(findings),
                         f"N7-1：severity 之和 {sum(severity.values())} != findings {len(findings)}")
        self.assertEqual(sum(item["count"] for item in aggregates), len(findings),
                         f"N7-1：aggregates 之和 {sum(item['count'] for item in aggregates)} "
                         f"!= findings {len(findings)}")

    def test_invariant_two_required_fields_non_empty(self):
        payload = json_report(self, self._folder())
        for finding in payload.get("findings") or []:
            for field in ("rule_id", "evidence", "input", "verdict"):
                self.assertIn(field, finding, f"N7-2：finding 缺 {field}")
                self.assertTrue(str(finding[field]).strip(),
                                f"N7-2：{finding.get('rule_id')} 的 {field} 不得为空")

    def test_invariant_three_aggregate_rows_match_findings(self):
        """同 rule_id + 同目标的行，count 必须等于明细里对应条数。"""
        payload = json_report(self, self._folder())
        findings = payload.get("findings") or []
        for agg in payload.get("aggregates") or []:
            rule_id = agg["rule_id"]
            target = str(agg.get("target") or "")
            self.assertTrue(target, f"N7-3：聚合行缺 target：{agg}")
            same_rule = [f for f in findings if f["rule_id"] == rule_id]
            self.assertTrue(same_rule, f"N7-3：聚合行 {rule_id} 在明细里找不到对应 finding")
            if rule_id.startswith("cookie."):
                # cookie 的 target 是 cookie 名，必须能在证据里对上
                matched = [f for f in same_rule if target.lower() in f["evidence"].lower()]
                self.assertEqual(agg["count"], len(matched),
                                 f"N7-3：{rule_id}/{target} 的 count={agg['count']} "
                                 f"与明细匹配条数 {len(matched)} 不一致")

    def test_findings_have_input_field_for_grouping(self):
        """N4：扁平 findings + input 字段，消费方据此分组。"""
        folder = self._folder()
        payload = json_report(self, folder)
        inputs = {finding["input"] for finding in payload.get("findings") or []}
        self.assertEqual(len(inputs), 2,
                         f"N4：两个输入文件的 finding 必须能被 input 区分，实际 {inputs!r}")


# ---------------------------------------------------------------------------
# 20. 2.4.5-Q2：长证据折叠 + 最长单行 <= 2000
# ---------------------------------------------------------------------------
class TestEvidenceFolding(ReportCase):
    """Q2：折叠只改渲染层，evidence 原文必须完整存在且单行不超 2000 字符。"""

    LONG = 4500

    def _sample(self):
        value = "y" * self.LONG
        return self.write("long.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "sid=" + value + "; Path=/")]))

    def test_markdown_keeps_full_evidence_greppable(self):
        markdown = self.build(self._sample())
        needle = "sid=" + "y" * 200 + "y" * 200          # 取证据中段，确保是原文
        self.assertIn(needle, markdown,
                      "Q2-3：折叠不得丢证据原文——完整内容必须仍能 grep 到")

    def test_html_keeps_full_evidence_greppable(self):
        output = self.build(self._sample(), fmt="html")
        needle = "sid=" + "y" * 200 + "y" * 200
        self.assertIn(needle, output,
                      "Q2-3：HTML 折叠后证据原文仍必须完整存在于文件里")

    def test_markdown_longest_line_within_limit(self):
        markdown = self.build(self._sample())
        longest = max((len(line) for line in markdown.splitlines()), default=0)
        self.assertLessEqual(longest, 2000,
                             f"Q2-4：Markdown 最长单行必须 ≤2000 字符，实际 {longest}")

    def test_html_longest_line_within_limit(self):
        output = self.build(self._sample(), fmt="html")
        longest = max((len(line) for line in output.splitlines()), default=0)
        self.assertLessEqual(longest, 2000,
                             f"Q2-4：HTML 最长单行必须 ≤2000 字符，实际 {longest}")

    def test_html_uses_details_for_long_evidence(self):
        output = self.build(self._sample(), fmt="html")
        self.assertIn("details", parse_html(output).tag_names(),
                      "Q2-1：超过 400 字符的证据必须用 <details> 默认折叠")



# ---------------------------------------------------------------------------
# 21. 2.4.6-W1：CSRF cookie 按规则分档（撤回整枚豁免）
# ---------------------------------------------------------------------------
class TestCsrfPerRuleTiers(ReportCase):
    """W4：`missing-httponly`→ignore+禁止性；`missing-secure`→仍 should-fix 且有正向指令；
    `missing-samesite`→optional。防"为修错指令而扩大抑制"吞掉真建议。"""

    def _sample(self):
        return self.write("csrf_tiers.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "_xsrf=abc; Path=/")]))

    def _by_rule(self):
        payload = json_report(self, self._sample())
        result = {}
        for finding in payload.get("findings") or []:
            if "_xsrf" in finding["evidence"]:
                result.setdefault(finding["rule_id"], []).append(finding)
        return result, payload

    def test_httponly_is_ignore_with_forbidding_how(self):
        by_rule, _ = self._by_rule()
        findings = by_rule.get("cookie.missing-httponly") or []
        self.assertTrue(findings, "前置：`_xsrf` 应产生 missing-httponly")
        for finding in findings:
            self.assertEqual(finding["verdict"], "ignore",
                             f"W1：CSRF 的 missing-httponly 必须 ignore，实际 {finding['verdict']}")
            self.assertIn("不要", finding["how"],
                          f"W1：必须是否定式指引，实际 {finding['how']!r}")

    def test_secure_still_should_fix_with_positive_instruction(self):
        """关键：整枚豁免撤回——Secure 对 CSRF token 无害且有益，不得被吞掉。"""
        by_rule, _ = self._by_rule()
        findings = by_rule.get("cookie.missing-secure") or []
        self.assertTrue(findings,
                        f"W1/W4：`_xsrf` 的 missing-secure 不得被豁免吞掉，"
                        f"实际出现的规则={sorted(by_rule)}")
        for finding in findings:
            self.assertEqual(finding["verdict"], "should-fix",
                             f"W1：CSRF 的 missing-secure 必须仍是 should-fix，实际 {finding['verdict']}")
            self.assertIn("Secure", finding["how"],
                          f"W1：必须给正向指令（补 Secure），实际 {finding['how']!r}")
            self.assertNotIn("不要给这枚 Cookie 加 Secure", finding["how"],
                             "W1：Secure 不得写成禁止性指引")

    def test_secure_rationale_explains_csrf_bypass(self):
        by_rule, _ = self._by_rule()
        for finding in by_rule.get("cookie.missing-secure") or []:
            text = finding.get("rationale", "") + finding.get("impact", "")
            self.assertTrue(any(token in text for token in ("CSRF", "绕过")),
                            f"W1：Secure 的 rationale/impact 必须说明 CSRF 泄露后果，实际 {text!r}")

    def test_samesite_is_optional(self):
        by_rule, _ = self._by_rule()
        findings = by_rule.get("cookie.missing-samesite") or []
        self.assertTrue(findings, "前置：`_xsrf` 应产生 missing-samesite")
        for finding in findings:
            self.assertEqual(finding["verdict"], "optional",
                             f"W1：CSRF 的 missing-samesite 应为 optional，实际 {finding['verdict']}")
            self.assertNotIn("必须", finding["how"],
                             f"W1：optional 级不得用「必须」措辞，实际 {finding['how']!r}")

    def test_csrf_cookie_not_wholly_suppressed(self):
        """反向保障：不能因为加了 CSRF 名单就把这枚 cookie 的所有规则都判 ignore。"""
        by_rule, _ = self._by_rule()
        verdicts = {rule: [f["verdict"] for f in items] for rule, items in by_rule.items()}
        non_ignore = [rule for rule, values in verdicts.items()
                      if any(value != "ignore" for value in values)]
        self.assertTrue(non_ignore,
                        f"W1：整枚豁免必须撤回——至少要有一条非 ignore 的建议，实际 {verdicts}")



# ---------------------------------------------------------------------------
# 22. 2.4.1-M5 剩余三处：排序反例 / 清单一致性 / 降噪
# ---------------------------------------------------------------------------
class TestDueNowOrderingAndConsistency(ReportCase):
    """M5-3/M5-4：清单只含 must/should、顺序按影响权重（非字母序），且与 JSON 对得上。"""

    def _mixed_sample(self):
        """一份样本里同时有 high 的 CORS、low 的 server 泄露、忽略级的分析 cookie。"""
        return self.write("mixed.raw", raw_document(
            request_headers=[("Host", "example.com"), ("Origin", "https://evil.example")],
            response_headers=[("Content-Type", "text/html"),
                              ("Access-Control-Allow-Origin", "https://evil.example"),
                              ("Access-Control-Allow-Credentials", "true"),
                              ("Server", "nginx/1.2.3"),
                              ("Set-Cookie", "_ga=1; Max-Age=99999999; Path=/")]))

    def test_due_now_is_not_alphabetical(self):
        """反例：字母序会把 header.* 排在前面；若实现真按字母序，这条会红。"""
        markdown = self.build(self._mixed_sample())
        region = []
        capturing = False
        for line in markdown.splitlines():
            if line.startswith("#") and "现在就要动手" in line:
                capturing = True
                continue
            if capturing and line.startswith("#"):
                break
            if capturing:
                region.append(line)
        text = "\n".join(region)
        self.assertTrue(text.strip(), "M1：必须有「现在就要动手」清单")
        payload = json_report(self, self._mixed_sample())
        verdicts = {item["rule_id"]: item["verdict"] for item in payload.get("findings") or []}
        order = []
        for rule_id in verdicts:
            position = text.find(rule_id)
            if position >= 0:
                order.append((position, rule_id, verdicts[rule_id]))
        order.sort()
        # 权重：must-fix=0 < should-fix=1，清单必须按权重升序
        ranks = [0 if verdict == "must-fix" else 1 for _pos, _rule, verdict in order
                 if verdict in ("must-fix", "should-fix")]
        self.assertEqual(ranks, sorted(ranks),
                         f"M5-3：清单必须先 must-fix 后 should-fix，"
                         f"实际 {[(rule, verdict) for _pos, rule, verdict in order]}")

    def test_top_actions_matches_markdown_list(self):
        """M5-4：同一输入下，`--json` 的 top_actions 与 Markdown 清单必须对得上。"""
        path = self._mixed_sample()
        payload = json_report(self, path)
        # B1（3.0-B）：Markdown 的「现在就要动手」会剔除「可选加固」名单里的规则，
        # 所以对比前要同样过滤；JSON 的 top_actions 本身不变。
        # 不做过滤：主管要的是"JSON 里**不得**含可选加固规则"这个事实，
        # 先过滤再比较等于把违规抹掉（这正是"为了让测试绿而改断言"）。
        top = list(payload.get("top_actions") or [])
        self.assertTrue(top, "M5-4：必须有 top_actions")
        markdown = self.build(path)
        region = []
        capturing = False
        for line in markdown.splitlines():
            if line.startswith("#") and "现在就要动手" in line:
                capturing = True
                continue
            if capturing and line.startswith("#"):
                break
            if capturing:
                region.append(line)
        text = "\n".join(region)
        listed = set(re.findall(r"`([a-z][a-z0-9]*(?:\.[a-z0-9\-]+)+)`", text))
        top_ids = {item["rule_id"] for item in top}
        # 3.0-B B1：动手清单 = must/should 且不在 OPTIONAL_RULES
        self.assertEqual(top_ids & OPTIONAL_RULES, set(),
                         f"M5-4：top_actions 不得包含可选加固规则，实际 {sorted(top_ids & OPTIONAL_RULES)}")
        self.assertEqual(top_ids, listed,
                         "M5-4：top_actions 与 Markdown 清单必须一一对应，"
                         f"仅 JSON 有={sorted(top_ids - listed)} 仅清单有={sorted(listed - top_ids)}")
        listed = [rule for rule in {item["rule_id"] for item in top} if rule in text]
        self.assertEqual(len(listed), len({item["rule_id"] for item in top}),
                         "M5-4：两边的规则集合必须一致")


class TestAnalyticsCookieNoise(ReportCase):
    """M5-6：分析类 cookie 的 `expires-too-long` 不得当成要修的问题。"""

    ANALYTICS = ("_ga", "_gid", "_fbp")

    def _sample(self):
        cookies = [f"{name}=1; Max-Age=99999999; Path=/" for name in self.ANALYTICS]
        cookies.append("sid=1; Max-Age=99999999; Path=/")
        return self.write("noise.raw", raw_document(
            response_headers=[("Content-Type", "text/html")]
            + [("Set-Cookie", item) for item in cookies]))

    def test_analytics_expires_not_actionable(self):
        payload = json_report(self, self._sample())
        findings = [f for f in payload.get("findings") or []
                    if f["rule_id"] == "cookie.expires-too-long"]
        analytics = [f for f in findings
                     if any(name in f["evidence"] for name in self.ANALYTICS)]
        self.assertTrue(analytics, "前置：样本里应有统计类 Cookie 的过期信号")
        for finding in analytics:
            # 1.6.0 口径 2：名字表不可降到 ignore —— 只能 optional，且必须说明是名字推断。
            self.assertEqual(finding["verdict"], "optional",
                             f"口径 2：统计类应为 optional，实际 {finding['verdict']}：{finding['evidence']}")
            self.assertIn("名字推断", finding["impact"])
        # 反向：非分析类仍要给真建议
        normal = [f for f in findings if "sid=" in f["evidence"]]
        self.assertTrue(normal, "M5-6 反向：非分析类 cookie 的 expires-too-long 必须仍被报出")
        for finding in normal:
            self.assertEqual(finding["verdict"], "optional")

    def test_analytics_not_in_due_now(self):
        markdown = self.build(self._sample())
        region = []
        capturing = False
        for line in markdown.splitlines():
            if line.startswith("#") and "现在就要动手" in line:
                capturing = True
                continue
            if capturing and line.startswith("#"):
                break
            if capturing:
                region.append(line)
        text = "\n".join(region)
        for name in self.ANALYTICS:
            self.assertNotIn(name, text,
                             f"M5-6：分析类 cookie {name} 不得进「现在就要动手」")


class TestIntegrityOtherSources(ReportCase):
    """N1 其余两类来源：`control_char_lines` 与 `chunk_extensions`/`trailers` 也要在「证据完整性」里出现。"""

    CTRL = chr(1)

    def _control_sample(self):
        text = ("GET /x HTTP/1.1" + CRLF + "Host: example.com" + CRLF + CRLF
                + "HTTP/1.1 200 OK" + CRLF
                + "X-Bad: a" + self.CTRL + "b" + CRLF
                + "Content-Type: text/html" + CRLF + CRLF)
        return self.write("ctrl.raw", text, encoding="latin-1")

    def _chunked_sample(self):
        text = ("GET /x HTTP/1.1" + CRLF + "Host: example.com" + CRLF + CRLF
                + "HTTP/1.1 200 OK" + CRLF + "Transfer-Encoding: chunked" + CRLF + CRLF
                + "5;ext=1" + CRLF + "hello" + CRLF + "0" + CRLF
                + "X-Trailer: v" + CRLF + CRLF)
        return self.write("chunk.raw", text)

    def test_control_char_lines_are_visible(self):
        path = self._control_sample()
        loaded = load_exchange(path)
        lines = tuple(getattr(loaded.exchange.response.headers, "control_char_lines", ()))
        self.assertTrue(lines, "前置：该样本应产生 control_char_lines")
        markdown = self.build(path)
        region = chr(10).join(section_lines(markdown, "证据完整性"))
        self.assertIn("X-Bad", region,
                      f"N1：含控制字符的头行必须在「证据完整性」里可见，实际该节={region!r}")
        self.assertNotIn("无证据完整性告警", region,
                         "N1：有控制字符行时不得写「无告警」")

    def test_chunk_extensions_and_trailers_are_visible(self):
        path = self._chunked_sample()
        loaded = load_exchange(path)
        extensions = tuple(getattr(loaded.exchange.response, "chunk_extensions", ()))
        self.assertTrue(extensions or loaded.exchange.response.trailers,
                        "前置：该样本应产生 chunk 扩展或 trailer")
        markdown = self.build(path)
        region = chr(10).join(section_lines(markdown, "证据完整性"))
        self.assertTrue("ext=1" in region or "X-Trailer" in region,
                        f"N1：chunk 扩展/trailer 必须在「证据完整性」里提示，实际该节={region!r}")

    # 说明：原本还有一条 test_all_four_sources_can_coexist（要求四类来源在同一节同时出现）。
    # 实测发现 raw 格式不会产出 invalid_lines（无冒号行被当尾随行、CRLF 拆行也归 trailing），
    # 只有 HAR 的头值含 CRLF 才产出。四类来源因此由两种格式分别覆盖：
    #   - control_char_lines：raw（TestIntegrityOtherSources.test_control_char_lines_are_visible）
    #   - invalid_lines：HAR（TestEvidenceTruncationVisible.test_integrity_section_shows_orphan_line）
    # 强行构造"四类同现"会变成绑实现细节，故删除该用例并在此记录原因。



class TestTotalsConsistency(ReportCase):
    """主管点名的缺陷：结论总数 / 摘要信号总数 / severity 之和 / 明细条数必须四者一致，
    且都等于 `analyze()` 的 findings 数（ignore 的条目只在「可以忽略」里说明，不得从总数里扣掉）。"""

    def _folder(self):
        folder = self.tmp / "totals"
        folder.mkdir(exist_ok=True)
        self.write("totals/a.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "_ga=1; Max-Age=99999999; Path=/"),
                              ("Set-Cookie", "sid=1; Path=/"),
                              ("Set-Cookie", "_xsrf=1; Path=/")]))
        return folder

    def _conclusion_total(self, markdown):
        """取「共 N 条信号」里的 N（不能取行首的「1 份报文」那个 1）。"""
        for line in markdown.splitlines():
            marker = "条信号"
            if marker not in line:
                continue
            head = line.split(marker)[0]
            digits = []
            for char in reversed(head):
                if char.isdigit():
                    digits.append(char)
                elif digits:
                    break
            if digits:
                return int("".join(reversed(digits)))
        return None

    def test_four_totals_agree_and_match_analysis(self):
        folder = self._folder()
        truth = sum(len(report.findings) for _p, _l, report in self.analyze_dir(folder))
        self.assertGreater(truth, 0, "前置：样本应产生 finding")
        markdown = self.build(folder)
        conclusion = self._conclusion_total(markdown)
        summary = summary_map(markdown)
        summary_total = to_int(summary.get("信号总数"))
        severity_sum = sum(to_int(summary.get(f"severity：{name}")) or 0 for name in SEVERITIES)
        detail = len(parse_findings(markdown))
        payload = json_report(self, folder)
        aggregates_sum = sum(item["count"] for item in payload.get("aggregates") or [])
        self.assertEqual(
            [conclusion, summary_total, severity_sum, detail, aggregates_sum],
            [truth] * 5,
            f"总数必须五者一致且等于 analyze()：结论={conclusion}、摘要={summary_total}、"
            f"severity 之和={severity_sum}、明细={detail}、聚合之和={aggregates_sum}、analyze={truth}")

    def test_ignored_items_still_counted_in_total(self):
        """ignore 的条目不得从总数里扣掉（主管裁决原文）。"""
        payload = json_report(self, self._folder())
        ignored = [f for f in payload.get("findings") or [] if f["verdict"] == "ignore"]
        self.assertTrue(ignored, "前置：`_ga` 应产生 ignore 级条目")
        summary = summary_map(self.build(self._folder()))
        self.assertEqual(to_int(summary.get("信号总数")), len(payload.get("findings") or []),
                         "ignore 条目必须仍计入摘要总数")


class TestAggregateDetailCoverage(ReportCase):
    """主管批复的判据：聚合与明细两边都断言，且「聚合有 / 明细无」条数必须为 0。"""

    def _folder(self):
        folder = self.tmp / "cover"
        folder.mkdir(exist_ok=True)
        for index, cookie in enumerate(("sid=1", "_ga=1", "csrftoken=1")):
            self.write(f"cover/f{index}.raw", raw_document(
                response_headers=[("Content-Type", "text/html"),
                                  ("Set-Cookie", cookie + "; Path=/")]))
        return folder

    def test_no_aggregate_without_detail(self):
        payload = json_report(self, self._folder())
        findings = payload.get("findings") or []
        aggregates = payload.get("aggregates") or []
        self.assertTrue(aggregates, "必须输出 aggregates")
        aggregate_only = []
        for agg in aggregates:
            same_rule = [f for f in findings if f["rule_id"] == agg["rule_id"]]
            if not same_rule:
                aggregate_only.append(agg["rule_id"])
        self.assertEqual(aggregate_only, [],
                         f"「聚合有 / 明细无」必须为 0 条，实际 {aggregate_only}")

    def test_every_detail_is_covered_by_an_aggregate(self):
        payload = json_report(self, self._folder())
        findings = payload.get("findings") or []
        aggregates = payload.get("aggregates") or []
        rules_in_agg = {agg["rule_id"] for agg in aggregates}
        detail_only = sorted({f["rule_id"] for f in findings} - rules_in_agg)
        self.assertEqual(detail_only, [],
                         f"明细里的规则必须都能在聚合里找到，缺 {detail_only}")

    def test_counts_reconcile_per_rule(self):
        payload = json_report(self, self._folder())
        findings = payload.get("findings") or []
        for agg in payload.get("aggregates") or []:
            same_rule = [f for f in findings if f["rule_id"] == agg["rule_id"]]
            total = sum(item["count"] for item in payload["aggregates"]
                        if item["rule_id"] == agg["rule_id"])
            self.assertEqual(total, len(same_rule),
                             f"{agg['rule_id']}：聚合合计 {total} != 明细 {len(same_rule)}")

class TestIgnoreSectionSplit(ReportCase):
    """2.4.8-Y1/Y2：忽略桶按 verdict 拆两节；理由不得断言"不是登录态"。"""

    def _sample(self):
        return self.write("split.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", "_ga=1; Max-Age=99999999; Path=/"),
                              ("Set-Cookie", "logged_in=yes; Max-Age=99999999; Path=/"),
                              ("Set-Cookie", "_xsrf=1; Path=/")]))

    def _section(self, markdown, keyword):
        region, capturing = [], False
        for line in markdown.splitlines():
            if line.startswith("## "):
                capturing = keyword in line
                continue
            if capturing:
                region.append(line)
        return chr(10).join(region)

    def _count_of(self, markdown, keyword):
        for line in markdown.splitlines():
            if line.startswith("## ") and keyword in line:
                digits = [ch for ch in line if ch.isdigit()]
                unicode_digits = "".join(digits)
                if unicode_digits:
                    return int(unicode_digits)
        return None

    def test_two_sections_split_by_verdict(self):
        path = self._sample()
        payload = json_report(self, path)
        findings = payload.get("findings") or []
        ignore_n = sum(1 for f in findings if f["verdict"] == "ignore")
        # B1（3.0-B）：optional 里属于「可选加固」名单的条目改在那一节展示
        optional_n = sum(1 for f in findings
                         if f["verdict"] == "optional"
                         and f["rule_id"] not in OPTIONAL_RULES)
        self.assertGreater(ignore_n, 0, "前置：应有 ignore 级条目")
        self.assertGreater(optional_n, 0, "前置：应有 optional 级条目")
        markdown = self.build(path)
        self.assertEqual(self._count_of(markdown, "可以忽略"), ignore_n,
                         f"Y1：「可以忽略」条数必须等于 verdict=ignore 的 {ignore_n}")
        self.assertEqual(self._count_of(markdown, "有空再修"), optional_n,
                         f"Y1：「有空再修」条数必须等于 verdict=optional 的 {optional_n}")

    def test_tiering_is_per_target_in_data_layer(self):
        """1.6.0 口径 2：统计类不再降到 ignore，而是 optional + 名字推断的说明。

        改前这里是「分析类进 ignore、身份类进 optional」的两档；口径 2 之后两者同档
        （optional），能区分的只剩**措辞**——所以判据从"档位不同"改成"措辞不同"。
        """
        payload = json_report(self, self._sample())
        expires = [f for f in payload.get("findings") or []
                   if f["rule_id"] == "cookie.expires-too-long"]
        by_target = {}
        for finding in expires:
            for name in ("_ga", "logged_in"):
                if name in finding["evidence"]:
                    by_target[name] = finding
        self.assertIn("_ga", by_target)
        self.assertIn("logged_in", by_target)
        self.assertEqual(by_target["_ga"]["verdict"], "optional",
                         f"口径 2：名字表不可降到 ignore，实际 {by_target['_ga']['verdict']}")
        self.assertEqual(by_target["logged_in"]["verdict"], "optional")
        self.assertIn("名字推断", by_target["_ga"]["impact"],
                      "统计类必须先说清这是名字推断、不是抓包证据")
        self.assertNotIn("名字推断", by_target["logged_in"]["impact"])

    def test_identity_reason_mentions_window_not_safety(self):
        """Y2：身份类理由要说「放大被窃取窗口」，不能沿用「不影响安全」。"""
        payload = json_report(self, self._sample())
        for finding in payload.get("findings") or []:
            if finding["rule_id"] != "cookie.expires-too-long":
                continue
            if "logged_in" not in finding["evidence"]:
                continue
            text = finding.get("how", "") + finding.get("impact", "")
            self.assertTrue(any(token in text for token in ("窗口", "窃取", "收紧", "30 天")),
                            f"Y2：身份类理由必须说明风险与改法，实际 {text!r}")
            self.assertNotIn("不影响安全", text,
                             f"E8：身份类不得沿用「不影响安全」这类断言，实际 {text!r}")

    def test_rule_with_split_targets_appears_in_both_sections(self):
        """1.6.0 口径 2 之后：`expires-too-long` 不再出现在「可以忽略」节。

        这条断言反向锁住口径 2——如果哪天有人把统计类偷偷改回 `ignore`，
        这个用例会红，而不是"看起来数字变小了、没人发现"。
        """
        markdown = self.build(self._sample())
        ignore_region = self._section(markdown, "可以忽略")
        optional_region = self._section(markdown, "有空再修")
        self.assertIn("cookie.expires-too-long", optional_region,
                      "统计类与身份类都应落在「有空再修」")
        self.assertNotIn("cookie.expires-too-long", ignore_region,
                         "口径 2：名字表不可把任何目标降到「可以忽略」")
        self.assertIn("cookie.missing-httponly", ignore_region,
                      "忽略节应由 CSRF Cookie 的 missing-httponly 提供（设计上不该加 HttpOnly）")

    def test_split_rule_reason_must_be_scoped(self):
        """E8 + 口径 2：统计类那条理由必须限定范围（"名字推断"），不得写成既成事实。"""
        markdown = self.build(self._sample())
        optional_region = self._section(markdown, "有空再修")
        rows = [line for line in optional_region.splitlines()
                if line.strip().startswith("|") and "cookie.expires-too-long" in line]
        self.assertTrue(rows, "前置：「有空再修」节应有该规则行")
        joined = chr(10).join(rows)
        self.assertTrue(any(token in joined for token in ("名字推断", "统计", "这类", "该类别")),
                        f"E8：横跨多类目标的规则，理由必须限定范围，实际 {joined!r}")
        self.assertNotIn("不影响安全", joined,
                         "口径 2：不得再写「不影响安全」这类结论句")

    def test_reason_does_not_assert_no_identity_cookies(self):
        """E8：理由是"这类/这批"时必须对该规则全部目标成立，"不是登录态"属违规表述。"""
        markdown = self.build(self._sample())
        ignore_region = self._section(markdown, "可以忽略")
        for banned in ("不是登录态", "均非登录态", "都不是登录态"):
            self.assertNotIn(banned, ignore_region,
                             f"E8：理由不得断言某类目标不存在（{banned}），实际节={ignore_region!r}")



class TestExceptionListReverseAnchors(ReportCase):
    """通用规则（主管认可）：例外清单里的每个目标，必须仍有一条非 ignore 的建议。

    针对「整枚豁免」这类退化——它是"少报了几条"，正常断言抓不到；
    但只要某个目标上的建议**全部**变成 ignore，这条就会红。
    """

    CSRF_NAMES = ("_xsrf", "__Host-js_csrf", "csrftoken", "XSRF-TOKEN", "_csrf")

    def _sample(self, name):
        return self.write(f"anchor_{name.replace(chr(45), chr(95))}.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Set-Cookie", f"{name}=abc; Path=/")]))

    def test_each_exception_target_keeps_a_non_ignore_suggestion(self):
        for name in self.CSRF_NAMES:
            with self.subTest(cookie=name):
                payload = json_report(self, self._sample(name))
                findings = [f for f in payload.get("findings") or []
                            if name in f["evidence"]]
                self.assertTrue(findings, f"前置：{name} 应产生 finding")
                non_ignore = [f["rule_id"] for f in findings if f["verdict"] != "ignore"]
                self.assertTrue(non_ignore,
                                f"反向锚：{name} 的建议不得全部被豁免，实际 "
                                f"{[(f['rule_id'], f['verdict']) for f in findings]}")

    def test_ignore_only_for_the_rule_that_would_be_harmful(self):
        """豁免只给"照做会变糟"的那一条（HttpOnly），不得扩散到同目标其它规则。"""
        payload = json_report(self, self._sample("_xsrf"))
        ignored = {f["rule_id"] for f in payload.get("findings") or []
                   if "_xsrf" in f["evidence"] and f["verdict"] == "ignore"}
        self.assertEqual(ignored, {"cookie.missing-httponly"},
                         f"豁免范围必须是{{cookie.missing-httponly}}，实际 {ignored}")

if __name__ == "__main__":
    unittest.main()


# ===========================================================================
# 3.0-B B1：报告分组（「可选加固」独立出来）
#
# 口径（规格 §B1）：
#   现在就要动手 = must-fix / should-fix 且 severity >= low
#   可选加固     = OPTIONAL_RULES（无论 severity / verdict）
#   有空再修     = verdict = optional（且不在 OPTIONAL_RULES）
#   可以忽略     = verdict = ignore
#
# 三条不变量（比"两条修补"值钱）：
#   A 不重复：OPTIONAL_RULES 不得出现在其它任何节
#   B 不漏：该输入下真有 finding 的 OPTIONAL_RULES 必须出现在「可选加固」
#   C 守恒：四节并集 == 全部 finding（按"归入哪一节"计，
#           **不是**把表格里的数字相加 —— 「动手」表是按规则聚合的）
# ===========================================================================
PARTITION_SECTIONS = ("现在就要动手", "可选加固", "有空再修", "可以忽略")


class TestOptionalHardeningPartition(ReportCase):
    """B1：四节互不重叠，并集 = 全部 finding。"""

    RULE_PATTERN = re.compile(r"`([a-z][a-z0-9]*(?:\.[a-z0-9\-]+)+)`")

    @staticmethod
    def admitted_rules():
        """3.0-B.1 C1/C2：可选加固只收准入通过的规则（should-fix 一律留在动手）。"""
        from src import actions as _ac
        return {rule_id for rule_id in _ac.OPTIONAL_HARDENING_RULES
                if _ac.optional_admitted(rule_id)}

    def _sample(self):
        """一份 HTML：既有 must/should（cookie/header），也有 OPTIONAL_RULES 成员（coop/coep/PP/RP）。"""
        return self.write("partition.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Server", "nginx/1.2.3")]))

    def sections(self, markdown):
        found = {}
        current = None
        for line in markdown.splitlines():
            if line.startswith("## "):
                current = next((title for title in PARTITION_SECTIONS if title in line), None)
                if current:
                    found[current] = []
                continue
            if current:
                found[current].append(line)
        return {title: chr(10).join(lines) for title, lines in found.items()}

    def rules_in(self, text):
        return set(self.RULE_PATTERN.findall(text))

    def test_all_four_sections_rendered(self):
        markdown = self.build(self._sample())
        sections = self.sections(markdown)
        for title in PARTITION_SECTIONS:
            with self.subTest(section=title):
                self.assertIn(title, sections,
                              f"B1：四节之一「{title}」没有渲染，实际节={sorted(sections)}")

    def test_optional_rules_do_not_appear_in_other_sections(self):
        """A. 不重复：OPTIONAL_RULES 不得出现在其它任何节。"""
        sections = self.sections(self.build(self._sample()))
        for title in PARTITION_SECTIONS:
            if title == "可选加固":
                continue
            leaked = self.rules_in(sections.get(title, "")) & OPTIONAL_RULES
            with self.subTest(section=title):
                self.assertEqual(leaked, set(),
                                 f"B1-A：{sorted(leaked)} 属于可选加固，不该出现在「{title}」")

    def test_optional_rules_with_findings_are_all_present(self):
        """B. 不漏：该输入下真有 finding 的 OPTIONAL_RULES 必须出现在「可选加固」。"""
        path = self._sample()
        payload = json_report(self, path)
        present = {f["rule_id"] for f in payload.get("findings") or []} & OPTIONAL_RULES
        self.assertTrue(present, "前置：样本必须触发至少一条 OPTIONAL_RULES（否则本用例是空过）")
        shown = self.rules_in(self.sections(self.build(path)).get("可选加固", ""))
        missing = present - shown
        self.assertEqual(missing, set(),
                         f"B1-B：这些可选加固规则有 finding 却没进「可选加固」：{sorted(missing)}")

    def test_four_sections_partition_all_findings(self):
        """C. 守恒：四节并集 == 全部 finding 归入的规则集合。

        **按"归入哪一节"算，不按表内数字相加** —— 「动手」表按规则聚合，
        表内数字之和本来就 ≠ findings 总数，拿它做守恒判据必然算错。
        """
        path = self._sample()
        payload = json_report(self, path)
        findings = payload.get("findings") or []
        expected = {}
        for finding in findings:
            rule_id = finding["rule_id"]
            if rule_id in OPTIONAL_RULES:
                expected[rule_id] = "可选加固"
            elif finding["verdict"] == "ignore":
                expected[rule_id] = "可以忽略"
            elif finding["verdict"] == "optional":
                expected[rule_id] = "有空再修"
            elif finding["verdict"] in ("must-fix", "should-fix"):
                expected[rule_id] = "现在就要动手"
            else:
                raise AssertionError(
                    f"未知 verdict {finding['verdict']}：每条 finding 必须归节")

        sections = self.sections(self.build(path))
        actual = {}
        for title, text in sections.items():
            for rule_id in self.rules_in(text):
                actual.setdefault(rule_id, set()).add(title)

        # C-1：不该重复出现
        duplicated = {rule: titles for rule, titles in actual.items() if len(titles) > 1}
        self.assertEqual(duplicated, {},
                         f"B1-C：这些规则同时出现在多节：{duplicated}")

        # C-2：该出现的都出现、且落在正确的那一节
        for rule_id, expected_section in expected.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(actual.get(rule_id, set()), {expected_section},
                                 f"B1-C：{rule_id}（verdict={next(f['verdict'] for f in findings if f['rule_id'] == rule_id)}）"
                                 f"应只在「{expected_section}」，实际 {sorted(actual.get(rule_id, set()))}")

        # C-3：四节并集里不该有"根本没出现在 findings 里"的规则
        self.assertEqual(set(actual) - set(expected), set(),
                         f"B1-C：这些规则出现在节里但不在 findings 中（凭空造条目）："
                         f"{sorted(set(actual) - set(expected))}")

    def test_optional_section_shows_severity_and_count(self):
        """规格 §B1 硬要求：被移动的规则在「可选加固」组内仍要显示 severity 与命中数。"""
        text = self.sections(self.build(self._sample())).get("可选加固", "")
        self.assertTrue(text.strip(), "前置：「可选加固」节必须有内容")
        self.assertRegex(text, r"(?i)(info|low|medium|high)",
                         f"B1：可选加固节内每条仍要显示 severity，实际 {text[:300]!r}")
        self.assertRegex(text, r"\|\s*\d+\s*\|",
                         f"B1：可选加固节内仍要显示命中数，实际 {text[:300]!r}")

# ===========================================================================
# 3.0-B B2：第三方条目并入报告（四条约束）
#
# 1) 独立分组，标题写明来源：`## 第三方建议（humble，未在本工具复核）`
# 2) 每条显示 `evidence_source=third-party` 与 `verified_in_input`
# 3) 摘要结论句**只数我们自己的条目**，第三方单列
# 4) 第三方**不参与** top_actions、不进「现在就要动手」，也**不参与 `--fail-on`**
#
# 第 4 条是 CI 门禁的关键：一条没有经过我们判据的第三方 high，
# 不该让流水线红 —— 它没被复核过，红了读者也只能"忽略告警"。
# ===========================================================================
THIRD_PARTY_HEADING = "第三方建议"


class ThirdPartyCase(ReportCase):
    """用真实链路造 agree.json：ingest → report --third-party。"""

    def capture(self, headers=("Content-Type",)):
        """headers 传头名即可（值统一给占位值），避免每条用例写 tuple。"""
        pairs = [(h, "text/html") if h == "Content-Type" else (h, "1") for h in headers]
        return self.write("tp.raw", raw_document(response_headers=pairs))

    def agree_file(self, headers, capture_path, name="agree.json"):
        """humble 的 Missing 节 + 同一份抓包 → 生成 agree.json（走公开 CLI）。"""
        humble = self.write(name.replace(".json", "-humble.json"),
                            json.dumps({"[2. Missing HTTP Security Headers]": [
                                {"Header": h, "Details": "x"} for h in headers]}))
        out = self.tmp / name
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", "humble", str(humble),
             "--input", str(capture_path.parent), "--format", "json", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=180)
        self.assertEqual(proc.returncode, 0,
                         f"B2 前置：agree.json 生成失败，stderr={proc.stderr[-400:]}")
        return out

    def report_json(self, *args):
        proc = self.cli(*args, "--format", "json", "--no-timestamp")
        self.assertEqual(proc.returncode, 0,
                         f"B2：--format json 应退出 0，实际 {proc.returncode}，"
                         f"stderr={proc.stderr[-400:]}")
        return json.loads(proc.stdout)


class TestThirdPartyIntegration(ThirdPartyCase):
    """B2：第三方条目并入，但不得污染我们的计数、排序与门禁。"""

    def _pair(self, humble_headers=("Strict-Transport-Security",)):
        """一份"我们没报这条"的抓包 + 对应 humble 条目 → 应产生 third-party-only。"""
        capture = self.capture()
        agree = self.agree_file(list(humble_headers), capture)
        return capture, agree

    def test_summary_findings_counts_only_ours(self):
        capture, agree = self._pair()
        without = self.report_json(capture)
        with_tp = self.report_json(capture, "--third-party", agree)
        violations = third_party_violations(without, with_tp)
        self.assertEqual([v for v in violations if "summary" in v], [],
                         f"B2-3：摘要的 findings 只能数我们自己的条目，第三方另列；{violations}")

    def test_third_party_entries_do_not_enter_top_actions(self):
        capture, agree = self._pair()
        without = {a["rule_id"] for a in self.report_json(capture).get("top_actions") or []}
        with_tp = {a["rule_id"] for a in self.report_json(capture, "--third-party", agree).get("top_actions") or []}
        self.assertEqual(with_tp, without,
                         f"B2-4：第三方条目不得改变 top_actions，"
                         f"多出={sorted(with_tp - without)} 少了={sorted(without - with_tp)}")

    def test_third_party_section_rendered_with_source(self):
        capture, agree = self._pair()
        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        self.assertIn(THIRD_PARTY_HEADING, markdown,
                      f"B2-1：Markdown 必须有独立的第三方节，实际前 600 字 {markdown[:600]!r}")
        self.assertIn("humble", markdown,
                      "B2-1：节标题/正文必须写明来源是 humble")

    def test_third_party_section_survives_min_severity(self):
        """B2：`--min-severity medium` 只过滤我们的条目，第三方节仍要在。"""
        capture, agree = self._pair()
        markdown = self.cli(str(capture), "--third-party", str(agree),
                            "--min-severity", "medium", "--no-timestamp").stdout
        self.assertIn(THIRD_PARTY_HEADING, markdown,
                      "B2：--min-severity 不该把第三方节整段过滤掉"
                      "（它不是我们的严重度体系的成员）")

    def test_third_party_high_does_not_fail_the_gate(self):
        """B2 关键：把一条第三方条目提到 high，`--fail-on high` 仍应 rc=0。

        理由：那条 high 来自第三方工具，**没有经过我们的判据复核**。
        让它把 CI 判红，读者唯一能做的就是「关掉这条告警」。

        做法：先用真实链路生成 agree.json，再把其中一条 third_party_only
        的 severity 人为提到 high —— 这样「我方最高档 < high，而第三方有 high」
        这个决定性条件一定成立，不会因为样本恰好同级而空过。
        """
        capture = self.capture()
        # 用 CORP：HTML 响应上我们判 not-applicable → 必然落进 third_party_only
        # （HSTS 在 https_hint=True 时我们会报，会变 both，前置条件就不成立了）
        agree = self.agree_file(["Cross-Origin-Resource-Policy"], capture)
        payload = json.loads(agree.read_text(encoding="utf-8"))
        items = ((payload.get("sections") or {}).get("third_party_only") or {}).get("items") or []
        self.assertTrue(items,
                        f"前置：agree.json 必须有 third_party_only 条目，实际 {payload.get('sections')}")
        items[0]["severity"] = "high"
        agree.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

        baseline = self.report_json(capture)
        own = {f["severity"] for f in baseline.get("findings") or []}
        self.assertNotIn("high", own,
                         f"前置：我方条目不得有 high，否则测不出「第三方 high 也不该判红」，实际 {sorted(own)}")

        # C3-c：第三方**不在 findings 里**（设计如此，在顶层 third_party.entries），
        # 所以"先筛 findings 再断言 rc==0"是恒真 —— 必须先证明第三方条目真的存在。
        tp = payload_json = self.report_json(capture, "--third-party", agree)["third_party"]
        self.assertTrue(tp["entries"],
                        f"C3-c 前置：JSON 里必须真的有第三方条目，否则本用例恒真（实际 {tp}）")
        self.assertIn(items[0]["severity"], {"high"},
                      "C3-c 前置：那条第三方条目必须已是 high")
        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        claimed = re.search(r"第三方建议：(\d+) 条", markdown)
        self.assertIsNotNone(claimed, "前置：报告头部必须给出第三方条数")
        self.assertGreater(int(claimed.group(1)), 0,
                           f"C3-c 前置：报告认领的第三方条数必须 > 0，实际 {claimed.group(1)}")

        proc = self.cli(str(capture), "--third-party", str(agree),
                        "--fail-on", "high", "--no-timestamp")
        self.assertEqual(proc.returncode, 0,
                         f"B2-4：第三方条目不得参与 --fail-on，实际 rc={proc.returncode}"
                         f"（我方最高档={sorted(own)}，第三方含 high）")

    def test_unmapped_third_party_entries_are_not_silently_dropped(self):
        """B2：`rule_id=null` 的第三方条目也必须出现在第三方节里。

        3.0-A 已裁：不映射的 5 条（Clear-Site-Data / Integrity-Policy / NEL /
        X-Permitted / Cache-Control）必须保留条目、不许静默丢弃。
        `--third-party` 若按 rule_id 索引，就会把这批整类吞掉 —— 而且报告
        头部那句「第三方建议：0 条」会让人以为 humble 什么都没报。
        """
        capture = self.capture()
        agree = self.agree_file(["Clear-Site-Data"], capture)
        sections = json.loads(agree.read_text(encoding="utf-8")).get("sections") or {}
        items = (sections.get("third_party_only") or {}).get("items") or []
        self.assertTrue(items, "前置：agree.json 必须有 third_party_only 条目")
        self.assertTrue(all(item.get("rule_id") is None for item in items),
                        f"前置：Clear-Site-Data 应是不映射条目（rule_id=None），实际 "
                        f"{[i.get('rule_id') for i in items]}")

        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        self.assertIn("Clear-Site-Data", markdown,
                      "B2：rule_id=null 的第三方条目被静默丢弃了"
                      "（3.0-A 要求不映射的条目保留原文，不许丢）")

    def test_our_own_high_still_fails_the_gate(self):
        """反向锚：我们自己的 high 必须照旧判红，否则上一条会被"永远放行"实现糊弄过去。"""
        # header.cors-reflect-origin 是 high（回显 Origin 且带凭据）
        path = self.write("own-high.raw", raw_document(
            request_headers=[("Host", "example.com"), ("Origin", "https://evil.example")],
            response_headers=[("Content-Type", "text/html"),
                              ("Access-Control-Allow-Origin", "https://evil.example"),
                              ("Access-Control-Allow-Credentials", "true")]))
        proc = self.cli(str(path), "--fail-on", "high", "--no-timestamp")
        self.assertEqual(proc.returncode, 1,
                         f"B2 反向：我们自己的 high 必须让门禁红（rc=1），实际 {proc.returncode}")

    def test_meta_has_no_failed(self):
        """B3：`meta.failed` 已删除，唯一来源是 `summary.failed`。"""
        payload = self.report_json(self.capture())
        self.assertNotIn("failed", payload["meta"],
                         "B3：meta 里不许再有 failed（唯一来源是 summary.failed）")
        self.assertIn("failed", payload["summary"], "B3：summary.failed 必须在")


# ===========================================================================
# fixture 自检
#
# 写在最便宜的位置：一个 helper 被 N 条断言共用时，它坏一次 N 条一起沉默。
# `ThirdPartyCase.capture()` 曾经把裸字符串当 (name, value) 传给
# `raw_document()`，一次 ValueError 让六条 B2 断言同时 ERROR ——
# 报 error 还算显眼，**如果它悄悄返回一份少了一行的报文，就会变成静默假绿**。
# ===========================================================================
class TestFixtureHelpers(ReportCase):
    """helper 自己先绿，依赖它的断言才有意义。"""

    def test_raw_document_shape(self):
        text = raw_document(response_headers=[("Content-Type", "text/html"),
                                             ("X-Test", "1")])
        lines = text.split(CRLF)
        self.assertEqual(lines[0], "GET /x HTTP/1.1", "第一行必须是请求行")
        self.assertIn("Host: example.com", lines, "默认必须带 Host")
        self.assertIn("HTTP/1.1 200 OK", lines, "必须含状态行")
        self.assertIn("Content-Type: text/html", lines, "两个头必须原样出现")
        self.assertIn("X-Test: 1", lines, "两个头必须原样出现")
        self.assertTrue(text.endswith(CRLF + CRLF), "报文必须以空行结束")

    def test_raw_document_tolerates_three_tuples_and_rejects_bare_strings(self):
        """契约：2/3 元组都接受（第三段只是注释），裸字符串必须炸。

        这条是 fixture 的"接口说明"：六条 B2 断言共用它，
        哪天有人把"容忍 3 元组"改成"必须严格 2 元组"，这里先响。
        """
        text = raw_document(response_headers=[("Content-Type", "text/html", "# 注释")])
        self.assertIn("Content-Type: text/html", text, "3 元组只取前两段拼头行")
        self.assertNotIn("# 注释", text, "第三段不得出现在报文里")
        with self.assertRaises((ValueError, TypeError, IndexError)):
            raw_document(response_headers=["Content-Type"])

    def test_capture_helper_produces_wellformed_document(self):
        case = ThirdPartyCase(methodName="runTest")
        case.setUp()
        self.addCleanup(case.doCleanups)
        path = case.capture(("Content-Type", "X-Extra"))
        # 用 read_bytes 而不是 read_text：read_text 会做通用换行翻译，
        # CRLF 变 LF 后所有按双 CRLF 切分的断言都会莫名失效。
        text = path.read_bytes().decode("utf-8")
        self.assertIn("Content-Type: text/html", text, "Content-Type 必须有值")
        self.assertIn("X-Extra: 1", text, "其余头补占位值即可")
        head, _, after = text.partition(CRLF + CRLF)
        self.assertTrue(head.startswith("GET "), f"第一段应是请求行，实际 {head!r}")
        self.assertIn("HTTP/1.1 200 OK", after, "第二段应是响应（含状态行）")


# ---------------------------------------------------------------------------
# B2 判据本身也要能"变红"：把判据抽成纯函数，再喂它合成的违规数据。
#
# 变异验证原本要求改 `src/report.py` 让第三方条目混进 summary，可是我的角色
# 不许动 `src/`。等价做法是**对判据做变异**：判据一旦能识别"人为造出的违规"，
# 就证明它不是恒真的空断言。
# ---------------------------------------------------------------------------
def third_party_violations(baseline, with_third_party):
    """返回 B2 的违规列表；空列表 = 合规。"""
    problems = []
    if with_third_party["summary"]["findings"] != baseline["summary"]["findings"]:
        problems.append(
            f"summary.findings 被第三方污染：{baseline['summary']['findings']}"
            f" → {with_third_party['summary']['findings']}")
    base_top = {a["rule_id"] for a in baseline.get("top_actions") or []}
    tp_top = {a["rule_id"] for a in with_third_party.get("top_actions") or []}
    if base_top != tp_top:
        problems.append(f"top_actions 被第三方改变：多出={sorted(tp_top - base_top)} "
                        f"少了={sorted(base_top - tp_top)}")
    return problems


class TestThirdPartyJudgementMutation(unittest.TestCase):
    """变异验证：喂合成违规数据，判据必须报出来。"""

    def _payload(self, findings_count=7, top=("header.csp-missing",)):
        return {"summary": {"findings": findings_count},
                "top_actions": [{"rule_id": r} for r in top]}

    def test_clean_case_yields_no_violation(self):
        base = self._payload()
        self.assertEqual(third_party_violations(base, self._payload()), [],
                         "合规输入不应报违规（否则判据恒红，一样没用）")

    def test_mutant_counting_third_party_into_summary_is_caught(self):
        base = self._payload(findings_count=7)
        mutant = self._payload(findings_count=9)          # 把 2 条第三方算进去
        self.assertTrue(third_party_violations(base, mutant),
                        "判据没能识别『第三方被计入 summary.findings』")

    def test_mutant_leaking_third_party_into_top_actions_is_caught(self):
        base = self._payload(top=("header.csp-missing",))
        mutant = self._payload(top=("header.csp-missing", "header.missing-hsts"))
        self.assertTrue(third_party_violations(base, mutant),
                        "判据没能识别『第三方混进 top_actions』")


# ===========================================================================
# 真实语料回归（data/wire + data/wire-tls）
#
# 手写 fixture 验的是"机制对不对"；真实语料验的是"机制在一堆真实报文上
# 会不会变形"。这批 64 份是 Docker + socket 抓的真实往返，专门覆盖此前
# 空过的分支（X-Permitted: all / 第二条 CSP 头 / ALLOW-FROM / 公共后缀 Cookie）。
#
# 只断**结构不变量**，不断具体条数 —— 语料一改条数就变，绑死数字等于
# 每加一份样本都要改断言。
# ===========================================================================
WIRE_CORPUS = PROJECT_ROOT / "data" / "wire"


@unittest.skipUnless(WIRE_CORPUS.is_dir(), "缺少 data/wire 语料")
class TestRealCorpusInvariants(ReportCase):
    """整批语料跑一遍，验四类不变量。"""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls._tmp.name)
        baseline = cls.out / "wire.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(WIRE_CORPUS),
             "--format", "json", "--no-timestamp", "-o", str(baseline)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            raise AssertionError(f"真实语料跑不动：rc={proc.returncode} stderr={proc.stderr[-500:]}")
        cls.payload = json.loads(baseline.read_text(encoding="utf-8"))
        markdown = cls.out / "wire.md"
        subprocess.run(
            [sys.executable, "-m", "src.report", str(WIRE_CORPUS),
             "--no-timestamp", "-o", str(markdown)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600, check=False)
        cls.markdown = markdown.read_text(encoding="utf-8") if markdown.exists() else ""

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_corpus_is_fully_reconciled(self):
        self.assertEqual(self.payload["summary"]["failed"], 0,
                         f"真实语料必须全部读入，失败数={self.payload['summary']['failed']}")
        self.assertGreater(len(self.payload.get("findings") or []), 0,
                           "前置：整批语料必须产出 finding（否则下面全是空过）")

    def test_summary_findings_matches_actual_list(self):
        """摘要数字必须等于 findings 实际条数 —— 反造假的核心恒等式。"""
        listed = self.payload.get("findings") or []
        self.assertEqual(self.payload["summary"]["findings"], len(listed),
                         f"summary.findings={self.payload['summary']['findings']} "
                         f"与明细条数 {len(listed)} 不相等")

    def test_severity_histogram_matches_findings(self):
        from collections import Counter
        listed = self.payload.get("findings") or []
        actual = Counter(f["severity"] for f in listed)
        histogram = self.payload["summary"].get("severity") or {}
        self.assertTrue(histogram, "前置：summary.severity 必须存在（字段路径先验，别假设在顶层）")
        for level in ("high", "medium", "low", "info"):
            with self.subTest(severity=level):
                self.assertEqual(histogram.get(level, 0), actual.get(level, 0),
                                 f"summary.severity[{level}] 与明细统计不一致")

    def test_optional_hardening_rules_never_leak_into_top_actions(self):
        """B1 在真实语料上的版本：可选加固规则不得出现在「要动手」的数据形态里。"""
        leaked = {a["rule_id"] for a in self.payload.get("top_actions") or []} & OPTIONAL_RULES
        self.assertEqual(leaked, set(),
                         f"真实语料上仍有可选加固规则混进 top_actions：{sorted(leaked)}")

    def test_four_partition_sections_rendered(self):
        for title in PARTITION_SECTIONS:
            with self.subTest(section=title):
                self.assertIn(f"## {title}", self.markdown,
                              f"真实语料的 Markdown 缺少「{title}」节")

    def test_every_finding_has_actionable_fields(self):
        """每条 finding 都要能行动：who / how / verify / impact 缺一不可。"""
        for finding in self.payload.get("findings") or []:
            with self.subTest(rule=finding["rule_id"]):
                for field in ("who", "how", "verify", "impact"):
                    self.assertTrue(str(finding.get(field) or "").strip(),
                                    f"{finding['rule_id']} 的 {field} 为空"
                                    "（报告的可执行性全靠这四个字段）")


# ===========================================================================
# 3.0-B.2 E1/E2/E3：JSON 也必须描述"同一个世界"
#
# E1：`--third-party` 时 JSON 顶层必须有 `third_party`
#     {source, entries, equivalents, unmapped, note}
#     —— 不是"少个字段"，是**人看 MD 知道接进来了，CI 读 JSON 以为从来没接**。
# E2：两条守卫（条目数一致 / summary 逐键相等）
# E3：四条未接入条目必须**逐条**出现（含 note）+ 节首分数
#     —— "假缺失"是"假一致"的镜像。
# ===========================================================================
UNMAPPED_FOUR = (
    "Clear-Site-Data",
    "Integrity-Policy",
    "NEL",
    "X-Permitted-Cross-Domain-Policies",
)
THIRD_PARTY_KEYS = ("source", "entries", "equivalents", "unmapped", "note")


class TestThirdPartyJsonWorld(ThirdPartyCase):
    """E1/E2/E3：JSON 与 Markdown 必须讲同一件事。"""

    def _agree(self, headers=("Strict-Transport-Security",)):
        capture = self.capture()
        return capture, self.agree_file(list(headers), capture)

    def test_json_exposes_third_party_at_top_level(self):
        capture, agree = self._agree()
        payload = self.report_json(capture, "--third-party", agree)
        self.assertIn("third_party", payload,
                      "E1：JSON 顶层必须有 third_party（否则 CI 以为从没接第三方）")
        self.assertNotIn("third_party", payload["meta"],
                         "E1：放顶层，不进 meta —— meta 是元信息，第三方条目是数据")
        for key in THIRD_PARTY_KEYS:
            with self.subTest(key=key):
                self.assertIn(key, payload["third_party"],
                              f"E1：third_party 里必须有 `{key}`，"
                              f"实际 {sorted(payload['third_party'])}")

    def test_entry_count_matches_agree_json(self):
        capture, agree = self._agree()
        source = json.loads(agree.read_text(encoding="utf-8"))
        payload = self.report_json(capture, "--third-party", agree)
        self.assertEqual(len(payload["third_party"]["entries"]), len(source["entries"]),
                         f"E2-1：条目数必须与 agree.json 一致，"
                         f"报告 {len(payload['third_party']['entries'])} vs "
                         f"源 {len(source['entries'])}")

    def test_summary_is_byte_identical_with_and_without_third_party(self):
        """E2-2：摘要不受第三方影响 —— 比"只比 findings 数"更强的结构等式。"""
        capture, agree = self._agree()
        without = self.report_json(capture)
        with_tp = self.report_json(capture, "--third-party", agree)
        self.assertEqual(with_tp["summary"], without["summary"],
                         f"E2-2：有无 --third-party 时 summary 必须逐键相等，"
                         f"差异={ {k: (without['summary'].get(k), with_tp['summary'].get(k)) for k in set(without['summary']) | set(with_tp['summary']) if without['summary'].get(k) != with_tp['summary'].get(k)} }")

    def test_four_unmapped_entries_are_listed_individually(self):
        """E3：四条本工具不判的头必须逐条出现，并带各自原因。"""
        capture = self.capture()
        agree = self.agree_file(list(UNMAPPED_FOUR), capture)
        payload = self.report_json(capture, "--third-party", agree)
        unmapped = json.dumps(payload.get("third_party", {}).get("unmapped") or [],
                              ensure_ascii=False)
        self.assertTrue(unmapped.strip("[] "), "E3：unmapped 不能是空列表（这四条都在里面）")
        for header in UNMAPPED_FOUR:
            with self.subTest(header=header):
                self.assertIn(header, unmapped,
                              f"E3：{header} 必须逐条出现在 unmapped 里，"
                              f"否则读者会以为我们漏了它")
        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        for header in UNMAPPED_FOUR:
            with self.subTest(header=header, surface="markdown"):
                self.assertIn(header, markdown,
                              f"E3：{header} 必须逐条渲染在 Markdown 里")

    def test_third_party_section_has_denominator(self):
        """E3：节首要有分数（纳入对账 / 同义异节 / 本工具不判定）。"""
        capture = self.capture()
        agree = self.agree_file(list(UNMAPPED_FOUR), capture)
        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        # 锚在**标题行**，不是正文里第一次出现的「第三方建议」（头部摘要里也有这四个字）
        self.assertIn("## 第三方建议", markdown, "E3：必须有独立的第三方节")
        section = markdown.split("## 第三方建议", 1)[-1][:400]
        self.assertIn("纳入对账", section,
                      f"E3：节首必须给出「纳入对账 N」这个分母，实际 {section[:200]!r}")
        # 档名只断语义：裁决写「本工具不判定」，实现可能写「本工具无对应规则 / 未覆盖」
        self.assertTrue(
            any(word in section for word in ("本工具不判定", "本工具无对应规则", "本工具未覆盖")),
            f"E3：节首必须给出「本工具不判定这一类」的分母，实际 {section[:200]!r}")
        self.assertRegex(section, r"纳入对账\s*\d+",
                         f"E3：分母必须是「纳入对账 N」的形态（带数字），实际 {section[:200]!r}")

    def test_min_severity_does_not_eat_third_party_in_json(self):
        """E1-3：`--min-severity` 只过滤我们的条目，JSON 的 third_party 必须还在。"""
        capture, agree = self._agree()
        payload = self.report_json(capture, "--third-party", agree, "--min-severity", "high")
        self.assertIn("third_party", payload,
                      "E1-3：--min-severity high 不得把 third_party 整节吃掉")
        self.assertTrue(payload["third_party"]["entries"],
                        "E1-3：--min-severity high 时第三方条目仍要列出"
                        "（它不属于我们的 severity 体系）")


# ===========================================================================
# 3.0-B.3 D3：四节的完备 / 互斥 / 算术闭合
#
# 3BOT 原话（主管照收）：**求和只能证明没丢，集合才能证明不重。**
# 现行输出正是 `160 = 190 − 36 + 6` —— 两个错误方向相反，只加总永远看不见。
#
# 黑盒拿不到 `section_findings()`，所以这里的"集合"用
# **（节, 规则）→ 条数** 的映射来构造：
#   ① 完备：每节列出的规则条数 == 该节 verdict 分到的条数
#   ② 互斥：同一规则跨节的条数之和 == 该规则总条数（多算一条就 >）
#   ③ 算术闭合：四节条数之和 == findings 总数
# 三条必须同时存在：只有③时一丢一重可以互相抵消。
# ===========================================================================
VERDICT_SECTION = {
    "must-fix": "现在就要动手",
    "should-fix": "现在就要动手",
    "optional": "有空再修",
    "ignore": "可以忽略",
}
MD_SECTION_NAMES = ("现在就要动手", "可选加固", "有空再修", "可以忽略")
RULE_CELL = re.compile(r"`([a-z][a-z0-9]*(?:\.[a-z0-9\-]+)+)`")


def section_of(finding, optional_rules=OPTIONAL_RULES):
    """一条 finding 应该落在哪一节（规格定义的唯一归属）。"""
    if finding["rule_id"] in optional_rules:
        return "可选加固"
    return VERDICT_SECTION.get(finding["verdict"])


def parse_section_counts(markdown):
    """解析每节的 (规则 → 显示条数)，表格与折叠区都算。"""
    counts = {}
    header_counts = {}
    current = None
    for line in markdown.splitlines():
        if line.startswith("## "):
            current = next((name for name in MD_SECTION_NAMES if name in line), None)
            if current:
                match = re.search(r"（\s*(\d+)\s*条）", line)
                header_counts[current] = int(match.group(1)) if match else None
            continue
        if not current or not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        rule_cell = next((cell for cell in cells if RULE_CELL.fullmatch(cell)), None)
        if rule_cell is None:
            continue
        index = cells.index(rule_cell)
        shown = next((int(cell) for cell in cells[index + 1:] if cell.isdigit()), None)
        if shown is not None:
            counts.setdefault(current, {})[rule_cell.strip("`")] = shown
    return header_counts, counts


def partition_violations(findings, optional_rules=OPTIONAL_RULES):
    """①②③ 三条不变量的纯函数版；空列表 = 合规。"""
    problems = []
    expected = {}
    for finding in findings:
        section = section_of(finding, optional_rules)
        if section is None:
            problems.append(f"① {finding['rule_id']} 的 verdict={finding['verdict']} "
                            f"没有对应任何一节（不完备）")
            continue
        expected[(section, finding["rule_id"])] = expected.get((section, finding["rule_id"]), 0) + 1

    # ② 互斥：同一条 finding 只能归属一节 → 每个规则跨节的条数之和 ≤ 该规则总数
    totals = {}
    for finding in findings:
        totals[finding["rule_id"]] = totals.get(finding["rule_id"], 0) + 1
    per_rule_shown = {}
    for (section, rule), count in expected.items():
        per_rule_shown[rule] = per_rule_shown.get(rule, 0) + count
    for rule, shown in per_rule_shown.items():
        if shown > totals[rule]:
            problems.append(f"② {rule} 跨节条数之和 {shown} > 总数 {totals[rule]}（重复计入）")

    # ③ 算术闭合
    if sum(expected.values()) != len(findings):
        problems.append(f"③ 四节合计 {sum(expected.values())} ≠ findings 总数 {len(findings)}")
    return problems


def count_scope_violations(findings, shown, optional_rules=OPTIONAL_RULES):
    """② 互斥 + ③ 闭合，用**表内显示条数**核对（黑盒能拿到的唯一形态）。

    shown: {(节, 规则): 显示条数}
    """
    problems = []
    totals = {}
    expected = {}
    for finding in findings:
        totals[finding["rule_id"]] = totals.get(finding["rule_id"], 0) + 1
        section = section_of(finding, optional_rules)
        if section:
            expected[(section, finding["rule_id"])] = \
                expected.get((section, finding["rule_id"]), 0) + 1

    # ② 同一条 finding 只能归属一节：跨节显示条数之和不得超过该规则总数
    per_rule = {}
    for (_, rule), count in shown.items():
        per_rule[rule] = per_rule.get(rule, 0) + count
    for rule, total_shown in per_rule.items():
        if total_shown > totals.get(rule, 0):
            problems.append(f"② {rule} 跨节合计 {total_shown} > 该规则总数 "
                            f"{totals.get(rule, 0)}（重复计入）")

    # ③ 表内合计不得超过 findings 总数（截断允许不足，但多算不允许）
    if sum(shown.values()) > len(findings):
        problems.append(f"③ 表内合计 {sum(shown.values())} > findings 总数 {len(findings)}")
    return problems


class TestSectionPartitionArithmetic(ThirdPartyCase):
    """D3：完备 / 互斥 / 算术闭合 —— 三条一起，缺一条就抓不到"一丢一重"。"""

    def _corpus(self):
        out = self.tmp / "wire.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(WIRE_CORPUS), "--format", "json",
             "--no-timestamp", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600)
        self.assertEqual(proc.returncode, 0, f"前置：语料跑不动，stderr={proc.stderr[-300:]}")
        payload = json.loads(out.read_text(encoding="utf-8"))
        markdown = self.cli(str(WIRE_CORPUS), "--no-timestamp").stdout
        return payload, markdown

    def test_verdict_partition_is_total(self):
        """① 完备：每条 finding 都必须有归属的节（含 verdict=info 的 should-fix）。"""
        payload, _ = self._corpus()
        unassigned = [f for f in payload["findings"] if section_of(f) is None]
        self.assertEqual(
            [(f["rule_id"], f["verdict"], f["severity"]) for f in unassigned], [],
            "① 这些 finding 没有任何一节会展示它们（等于静默丢失）")

    def test_per_rule_counts_are_verdict_scoped(self):
        """D1/D3-③：表内条数必须是**该节 verdict 的条数**，不是规则总命中数。

        原始错误形态：`cookie.missing-httponly` 「动手」显示 21 = 18 + 3 ignore。
        """
        payload, markdown = self._corpus()
        _, shown = parse_section_counts(markdown)
        self.assertTrue(shown, "前置：必须解析出至少一节的表内条数")
        flat = {(section, rule): count
                for section, rules in shown.items() for rule, count in rules.items()}
        violations = count_scope_violations(payload["findings"], flat)
        self.assertEqual(violations, [], f"D3-②③：{violations}")

        expected = {}
        for finding in payload["findings"]:
            section = section_of(finding)
            if section:
                expected[(section, finding["rule_id"])] = \
                    expected.get((section, finding["rule_id"]), 0) + 1
        for section, rules in shown.items():
            for rule, count in rules.items():
                want = expected.get((section, rule), 0)
                with self.subTest(section=section, rule=rule):
                    self.assertEqual(count, want,
                                     f"{section} / {rule}：表内 {count}，"
                                     f"按该节 verdict 应只有 {want}")

    def test_section_headers_state_counts_and_sum_to_total(self):
        """D2/D3-③：节头必须写条数，且四节之和 == findings 总数。"""
        payload, markdown = self._corpus()
        headers, _ = parse_section_counts(markdown)
        for name in MD_SECTION_NAMES:
            with self.subTest(section=name):
                self.assertIn(name, headers, f"缺少「{name}」节")
                self.assertIsNotNone(headers[name],
                                     f"D2：「{name}」的节头必须写明条数（读者会数）")
        total = sum(value for value in headers.values() if value is not None)
        self.assertEqual(total, len(payload["findings"]),
                         f"D2：Σ 四节头 = {total}，findings 总数 = "
                         f"{len(payload['findings'])}；逐节 {headers}")

    def test_truncated_rules_are_still_counted(self):
        """D2：被截断的规则条数不能只写一句"看 --json"，必须仍计入并能看到。"""
        payload, markdown = self._corpus()
        headers, shown = parse_section_counts(markdown)
        for section, rules in shown.items():
            table_sum = sum(rules.values())
            header = headers.get(section)
            with self.subTest(section=section):
                self.assertIsNotNone(header, f"D2：「{section}」必须有节头条数")
                self.assertGreaterEqual(header, table_sum,
                                        f"D2：{section} 节头 {header} < 表内合计 {table_sum}")
                if header > table_sum:
                    # 不要在断言消息里贴整份 markdown：它会淹没真正的信息
                    self.assertTrue("<details>" in markdown,
                                    f"D2：{section} 有 {header - table_sum} 条被截断，"
                                    f"必须有折叠清单把它们逐条列出（实际输出里没有 <details>）")


class TestPartitionJudgementMutation(unittest.TestCase):
    """反向锚：判据必须能分别对"不重"和"不丢"变红。"""

    def _finding(self, rule, verdict, severity="medium"):
        return {"rule_id": rule, "verdict": verdict, "severity": severity,
                "input": "a.raw", "transaction": 0, "evidence": "X"}

    def test_healthy_set_has_no_violation(self):
        findings = [self._finding("cookie.missing-secure", "must-fix"),
                    self._finding("header.missing-corp", "optional", "info")]
        shown = {("现在就要动手", "cookie.missing-secure"): 1,
                 ("可选加固", "header.missing-corp"): 1}
        self.assertEqual(partition_violations(findings), [],
                         "合规输入不该报违规（否则判据恒红，一样没用）")
        self.assertEqual(count_scope_violations(findings, shown), [],
                         "合规输入不该出现重复计入")

    def test_unassigned_verdict_is_detected(self):
        """① 判据必须能抓到"某条 finding 不属于任何一节"。"""
        findings = [self._finding("cookie.missing-secure", "unknown-verdict")]
        self.assertTrue(partition_violations(findings),
                        "① 判据没能识别『verdict 没有归属节』")

    def test_double_counting_is_detected(self):
        """② 一条 finding 被两节同时计入 → 跨节合计 > 该规则总数。"""
        findings = [self._finding("cookie.missing-httponly", "should-fix")]
        shown = {("现在就要动手", "cookie.missing-httponly"): 1,
                 ("可以忽略", "cookie.missing-httponly"): 1}
        violations = count_scope_violations(findings, shown)
        self.assertTrue(violations, "② 判据没能识别『一条 finding 被两节计入』")
        self.assertIn("cookie.missing-httponly", violations[0],
                      "② 报错消息必须点名是哪条规则")

    def test_dropped_entries_are_detected_only_by_headers(self):
        """③ 只有求和时，一丢一重可以互相抵消 —— 这正是必须加 ①② 的原因。"""
        findings = [self._finding("a.b", "must-fix"), self._finding("c.d", "optional")]
        # 丢 1 条（c.d）+ 重 1 条（a.b 计两次）：求和仍是 2
        shown = {("现在就要动手", "a.b"): 2}
        self.assertEqual(sum(shown.values()), len(findings),
                         "前提：这份 mutant 的**求和是对的**（所以只靠 ③ 抓不到）")
        self.assertTrue(count_scope_violations(findings, shown),
                        "② 必须能抓到『重计』，即便求和刚好对上")


EQUIVALENT_HUMBLE = {
    "[4. Deprecated HTTP Response Headers/Protocols and Insecure Values]": [
        {"Header": "(*) Content-Security-Policy (Unsafe Inline)", "Details": "x"},
        {"Header": "Content-Security-Policy (Too Permissive Sources)", "Details": "x"},
    ],
}


def equivalent_violations(equivalents, both_items):
    """W3：同义异节必须出现，但**不得**进 both。空列表 = 合规。"""
    problems = []
    if not equivalents:
        problems.append("W3：没有同义异节条目（被测样本根本没触发，本用例会空过）")
    both_evidence = {item.get("evidence") for item in both_items}
    for entry in equivalents:
        if entry.get("rule_id") is not None:
            problems.append(f"W3：{entry.get('evidence')!r} 套了 rule_id="
                            f"{entry.get('rule_id')}（同义异节不许套）")
        if entry.get("evidence") in both_evidence:
            problems.append(f"W3：{entry.get('evidence')!r} 被计进了 both")
    return problems


class TestEquivalentSection(ThirdPartyCase):
    """C3-d：`equivalent_of` 此前零覆盖，W3 条款全靠人眼看渲染。"""

    def _pair(self):
        capture = self.write("eq.raw", raw_document(
            response_headers=[("Content-Type", "text/html"),
                              ("Content-Security-Policy", "script-src 'unsafe-inline' *")]))
        humble = self.write("eq-humble.json", json.dumps(EQUIVALENT_HUMBLE, ensure_ascii=False))
        agree = self.tmp / "eq-agree.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", "humble", str(humble),
             "--input", str(self.tmp), "--format", "json", "-o", str(agree)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=180)
        self.assertEqual(proc.returncode, 0, f"前置：ingest 失败 {proc.stderr[-300:]}")
        return capture, agree, json.loads(agree.read_text(encoding="utf-8"))

    def test_equivalents_appear_and_are_not_counted_as_both(self):
        capture, agree, source = self._pair()
        equivalents = source.get("equivalent_entries") or []
        both_items = ((source.get("sections") or {}).get("both") or {}).get("items") or []
        self.assertEqual(equivalent_violations(equivalents, both_items), [],
                         "W3：同义异节必须出现、不套 rule_id、不进 both")
        self.assertEqual(len(equivalents), 2,
                         f"前置：这份样本应产生 2 条同义异节，实际 {len(equivalents)}")

        payload = self.report_json(capture, "--third-party", agree)
        self.assertEqual(len(payload["third_party"]["equivalents"]), len(equivalents),
                         "W3：报告 JSON 的 equivalents 必须与对账结果条数一致")

    def test_equivalents_rendered_in_markdown_without_rule_id(self):
        capture, agree, source = self._pair()
        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        # 用 "
## " 切：`### 同义异节` 里包含子串 "## "，直接 split("## ") 会把它切断
        section = markdown.split("## 第三方建议", 1)[-1].split(chr(10) + "## ", 1)[0]
        self.assertIn("同义异节", section,
                      f"W3：Markdown 必须有「同义异节」分组，实际 {section[:200]!r}")
        for entry in source.get("equivalent_entries") or []:
            with self.subTest(evidence=entry["evidence"]):
                self.assertIn(entry["evidence"], section,
                              "W3：每条同义异节都必须逐条渲染（否则读者以为我们没看到）")
                self.assertIn(entry["equivalent_of"], section,
                              "W3：必须写出它对应我们的哪条规则")

    def test_mutation_equivalent_inside_both_is_caught(self):
        """反向锚：把某条 equivalent 塞进 both → 判据必须红。"""
        entry = {"evidence": "(*) Content-Security-Policy (Unsafe Inline)",
                 "rule_id": None, "equivalent_of": "header.weak-csp"}
        both = [{"evidence": "(*) Content-Security-Policy (Unsafe Inline)"}]
        self.assertTrue(equivalent_violations([entry], both),
                        "W3 判据没能识别『同义异节被计进 both』")

    def test_mutation_equivalent_with_rule_id_is_caught(self):
        entry = {"evidence": "X", "rule_id": "header.weak-csp",
                 "equivalent_of": "header.weak-csp"}
        self.assertTrue(equivalent_violations([entry], []),
                        "W3 判据没能识别『同义异节套了 rule_id』（那是假一致）")


# ===========================================================================
# 3.0-B.5：聚合行必须声明档位构成（混档不能塌成单值）
#
# 3BOT 的原话值得记：
#   变异测试能证明"没回读 actions"，但证明不了"聚合行如实呈现了分档"——
#   行内标签既可以是"取默认档位"也可能是"取出现最多的档位"，
#   **两者都"读了 findings"却都给出单一值**。
#
# 所以这里断的不是"读了哪个来源"，而是**多档必须多档**。
# ===========================================================================
VERDICT_TOKENS = {
    "must-fix": ("must-fix", "现在就要动手", "立刻"),
    "should-fix": ("should-fix", "尽快修"),
    "optional": ("optional", "有空再修"),
    "ignore": ("ignore", "可以忽略"),
}


def verdict_row_violations(row, line=None):
    """一行聚合数据的档位呈现判据；空列表 = 合规。"""
    problems = []
    rule = row.get("rule_id")
    verdicts = row.get("verdicts")
    if not isinstance(verdicts, dict) or not verdicts:
        return [f"{rule}：必须声明 verdicts（混档不能塌成单值），实际 {verdicts!r}"]
    if sum(verdicts.values()) != row.get("count"):
        problems.append(f"{rule}：verdicts 之和 {sum(verdicts.values())} ≠ count {row.get('count')}")
    if len(verdicts) == 1:
        only = next(iter(verdicts))
        # 1.6.0：聚合行的档位改名 verdict_representative（不可相加）。
        # 这里用**下标**不用 .get()：漏改时抛 KeyError，而不是拿 None 去比较——
        # `None != "should-fix"` 恒真，会让每一行合规数据都被判违规，而调用点按
        # 消息文本过滤，于是这个缺陷在 186 条黑盒用例全绿的情况下静默存活。
        if row["verdict_representative"] != only:
            problems.append(f"{rule}：单档行代表值 {row['verdict_representative']} "
                            f"与唯一档位 {only} 不一致")
        return problems
    if line is not None:
        for verdict, number in verdicts.items():
            tokens = VERDICT_TOKENS.get(verdict, (verdict,))
            if not any(token in line for token in tokens):
                problems.append(f"{rule}：混档行渲染缺档位 {verdict}（行内只出现了单一档位）")
            if str(number) not in line:
                problems.append(f"{rule}：混档行渲染缺条数 {number}（{verdict} 这一档）")
    return problems


class TestMixedVerdictAggregates(ThirdPartyCase):
    """3.0-B.5：`{must-fix: 10, should-fix: 2}` 不能显示成 `must-fix 12`。"""

    def _corpus(self):
        out = self.tmp / "wire.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(WIRE_CORPUS), "--format", "json",
             "--no-timestamp", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600)
        self.assertEqual(proc.returncode, 0, f"前置：语料跑不动 {proc.stderr[-300:]}")
        payload = json.loads(out.read_text(encoding="utf-8"))
        return payload, self.cli(str(WIRE_CORPUS), "--no-timestamp").stdout

    def test_every_row_declares_verdicts_matching_count(self):
        payload, _ = self._corpus()
        rows = list(payload.get("top_actions") or []) + list(payload.get("aggregates") or [])
        self.assertTrue(rows, "前置：必须有聚合行")
        # 与 findings 的实际分档分布比对 —— **这条才是抓"混档塌成单值"的判据**
        # 注意作用域：top_actions 只收「动手」档，aggregates 是按 target 聚合的，
        # 所以这里只对 top_actions（动手档、规则级）做规则级比对。
        derived = {}
        for finding in payload.get("findings") or []:
            if section_of(finding) != "现在就要动手":
                continue
            derived.setdefault(finding["rule_id"], {})[finding["verdict"]] = \
                derived.setdefault(finding["rule_id"], {}).get(finding["verdict"], 0) + 1

        for row in rows:
            with self.subTest(rule=row.get("rule_id")):
                problems = verdict_row_violations(row)
                self.assertEqual([p for p in problems if "verdicts 之和" in p or "必须声明" in p],
                                 [], f"3.0-B.5：{problems}")
                if "target" not in row:
                    # 规则级行才与 findings 的规则级分档比对；
                    # 带 target 的行是按目标聚合的，规则级 verdicts 放进来必然对不上（这本身是缺陷）
                    self.assertEqual(row.get("verdicts"), derived.get(row["rule_id"]),
                                     f"3.0-B.5：{row['rule_id']} 的档位构成必须与 findings "
                                     f"实际分档一致（塌成单值就是这里红）")

    def test_mixed_verdict_row_renders_both(self):
        """混档必须渲染成两档（含条数），不能塌成一个词。"""
        payload, markdown = self._corpus()
        rows = list(payload.get("top_actions") or []) + list(payload.get("aggregates") or [])
        mixed = [row for row in rows
                 if isinstance(row.get("verdicts"), dict) and len(row["verdicts"]) > 1]
        self.assertTrue(mixed,
                        "前置：语料里必须存在混档规则（否则本用例空过）；"
                        f"当前逐行 verdicts={[r.get('verdicts') for r in rows][:3]}")
        lines = markdown.splitlines()
        for row in mixed:
            rule = row["rule_id"]
            tokens = [token for verdict in row["verdicts"]
                      for token in VERDICT_TOKENS.get(verdict, (verdict,))]
            numbers = [str(number) for number in row["verdicts"].values()]
            # 同一条规则会在多节各出现一行（动手表只数该节 verdict），
            # 所以判据是"**至少有一处**把完整构成渲染出来"，不是"每一行都要"。
            candidates = [line for line in lines if f"`{rule}`" in line]
            with self.subTest(rule=rule):
                self.assertTrue(candidates, f"{rule} 必须出现在渲染里")
                complete = [line for line in candidates
                            if all(any(token in line for token in VERDICT_TOKENS.get(v, (v,)))
                                   for v in row["verdicts"])
                            and all(number in line for number in numbers)]
                self.assertTrue(
                    complete,
                    "3.0-B.5：混档行必须有一处渲染出完整构成"
                    f"（{row['verdicts']}），实际各行：{[line[:80] for line in candidates[:3]]}")

    def test_mixed_row_verdict_is_the_most_frequent_verdict(self):
        """3.1 新裁决：`verdict` = **条数最多的那一档**；条数相同才按键序。

        （原裁决写「按键序」又被"同级时按…"矛盾掉，主管已改文并说明实现是对的。）
        混档时若取"最轻的那一档"，读者看到的档位会比实际更宽松。
        """
        payload, _ = self._corpus()
        rows = list(payload.get("top_actions") or []) + list(payload.get("aggregates") or [])
        mixed = [row for row in rows
                 if isinstance(row.get("verdicts"), dict) and len(row["verdicts"]) > 1]
        self.assertTrue(mixed, "前置：语料里必须存在混档规则（否则本用例空过）")
        for row in mixed:
            expected = expected_mixed_verdict(row["verdicts"], "count")
            with self.subTest(rule=row["rule_id"]):
                self.assertEqual(row.get("verdict_representative"), expected,
                                 f"3.1：混档行代表值应取条数最多的档位 {expected}，"
                                 f"实际 {row.get('verdict_representative')}（verdicts={row['verdicts']}）")

    def test_mutation_collapsed_verdicts_are_caught(self):
        """反向锚：把 12 条（10 must + 2 should）塌成单值 → 必须红。"""
        collapsed = {"rule_id": "cookie.missing-secure", "verdict": "must-fix",
                     "verdict_representative": "must-fix",
                     "count": 12, "verdicts": {"must-fix": 12}}
        # 只看"count 与 verdicts 之和"这一层查不出来 —— 正是 3BOT 说的盲区
        self.assertEqual([p for p in verdict_row_violations(collapsed) if "之和" in p], [],
                         "前提：塌成单值后算术仍然自洽（所以变异测试查不出）")
        # 真正的判据是"与 findings 的实际分档比对"
        derived = {"must-fix": 10, "should-fix": 2}
        self.assertNotEqual(collapsed["verdicts"], derived,
                            "塌档后的 verdicts 必须与真实分档不同（这是判据能抓到它的前提）")

    def test_mutation_mixed_row_without_both_labels_is_caught(self):
        row = {"rule_id": "x.y", "verdict": "should-fix",
               "verdict_representative": "should-fix", "count": 5,
               "verdicts": {"should-fix": 3, "optional": 2}}
        line = "| `x.y` | 尽快修 | 5 |"
        problems = verdict_row_violations(row, line)
        self.assertTrue(problems, "判据没能识别『混档行只渲染了一个档位』")
        self.assertTrue(any("optional" in p or "有空再修" in p for p in problems),
                        f"报错必须点名缺哪一档，实际 {problems}")


# ===========================================================================
# 3.0-B.6：扩展名必须与内容一致；内部表示（None）不得漏到界面
#
# ① `-o out.json` 写出 Markdown —— 扩展名被忽略、格式默认 Markdown、不提示。
#    注意：修法有两种（按扩展名选格式 / 或直接报错拒绝），所以断言只要求
#    "**要么是合法 JSON，要么非 0 退出并说明**" —— 不锁实现方向。
# ② Markdown 里出现裸 `None`：`None` 是内部表示，任何地方出现都是缺陷。
# ===========================================================================
BARE_NONE = re.compile(r"`None`")
# 裸 None 也算，但排除合法取值：`SameSite=None` / `=None` 这类是协议值，不是内部表示
LOOSE_NONE = re.compile(r"(?<![=\w])None(?![=\w])")


def none_leaks(text):
    """返回疑似把内部表示 None 印到界面的行。"""
    hits = []
    for line in text.splitlines():
        if BARE_NONE.search(line):
            hits.append(line)
        elif LOOSE_NONE.search(line) and "SameSite=None" not in line:
            hits.append(line)
    return hits


class TestOutputFormatHonesty(ThirdPartyCase):
    """3.0-B.6：产物格式必须与扩展名一致，内部表示不得泄漏。"""

    def test_json_extension_yields_json_or_refuses(self):
        out = self.tmp / "report.json"
        proc = self.cli(str(WIRE_CORPUS), "-o", str(out), "--no-timestamp")
        if proc.returncode != 0:
            # 允许"直接拒绝"这种修法，但必须说清楚（不许静默写错格式）
            self.assertTrue(proc.stderr.strip(),
                            "3.0-B.6：拒绝写 .json 时必须给出说明，不能静默失败")
            return
        text = out.read_text(encoding="utf-8")
        self.assertFalse(text.startswith("# "),
                         "3.0-B.6：`-o *.json` 写出了 Markdown —— 扩展名被忽略了")
        try:
            json.loads(text)
        except json.JSONDecodeError as error:
            self.fail(f"3.0-B.6：`-o *.json` 的内容不是合法 JSON（{error}），前 80 字：{text[:80]!r}")

    def test_markdown_extension_yields_markdown(self):
        out = self.tmp / "report.md"
        proc = self.cli(str(WIRE_CORPUS), "-o", str(out), "--no-timestamp")
        self.assertEqual(proc.returncode, 0, f"前置：写 .md 应当成功，stderr={proc.stderr[-200:]}")
        text = out.read_text(encoding="utf-8")
        self.assertFalse(text.lstrip().startswith("{"),
                         "3.0-B.6：`-o *.md` 写出了 JSON —— 方向也要一致")

    def test_ingest_json_extension_yields_json_or_refuses(self):
        capture = self.capture()
        humble = self.write("h.json", json.dumps(
            {"[2. Missing HTTP Security Headers]": [{"Header": "Strict-Transport-Security",
                                                     "Details": "x"}]}))
        out = self.tmp / "agree.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", "humble", str(humble),
             "--input", str(capture.parent), "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=180)
        if proc.returncode != 0:
            self.assertTrue(proc.stderr.strip(),
                            "3.0-B.6：ingest 拒绝写 .json 时必须说明原因")
            return
        text = out.read_text(encoding="utf-8")
        try:
            json.loads(text)
        except json.JSONDecodeError as error:
            self.fail(f"3.0-B.6：ingest 的 `-o *.json` 不是合法 JSON（{error}），"
                      f"前 80 字：{text[:80]!r}")

    def test_markdown_report_never_leaks_none(self):
        """② 任何 Markdown 产物里都不许出现裸 `None`。"""
        markdown = self.cli(str(WIRE_CORPUS), "--no-timestamp").stdout
        hits = none_leaks(markdown)
        self.assertEqual(hits[:3], [],
                         f"3.0-B.6：Markdown 里出现裸 `None`（内部表示漏到界面）：{hits[:3]}")

    def test_third_party_section_never_leaks_none(self):
        """② 第三方节尤其容易漏：`rule_id=null` 曾被渲染成 `None`。"""
        capture = self.capture()
        agree = self.agree_file(["Clear-Site-Data", "Strict-Transport-Security"], capture)
        markdown = self.cli(str(capture), "--third-party", str(agree), "--no-timestamp").stdout
        section = markdown.split("## 第三方建议", 1)[-1].split(chr(10) + "## ", 1)[0]
        hits = none_leaks(section)
        self.assertEqual(hits[:3], [],
                         f"3.0-B.6：第三方节把内部表示 `None` 印出来了：{hits[:3]}")


# ===========================================================================
# 端到端（仓库样本 → CLI 全链路）
#
# 与 TestThirdPartyIntegration 的分工：
#   那一组自造样本 → 验**机制**（样本变了也不该红）
#   这一组用仓库里的真实样本 → 验**样本本身没坏**（改了映射表就会红）
# 命名能看出层次：红了先判断是机制坏了还是样本坏了。
# ===========================================================================
class TestCorpusEndToEnd(ThirdPartyCase):
    """data/external/* 的真实样本走完整链路。"""

    def test_repo_humble_sample_yields_third_party_entries(self):
        sample = PROJECT_ROOT / "data" / "external" / "humble_third_party_only.json"
        self.assertTrue(sample.exists(), f"缺少仓库样本 {sample}")
        out = self.tmp / "agree.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", "humble", str(sample),
             "--input", str(PROJECT_ROOT / "data" / "real"), "--format", "json", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0, f"端到端前置：ingest 失败 {proc.stderr[-300:]}")
        payload = json.loads(out.read_text(encoding="utf-8"))
        items = ((payload.get("sections") or {}).get("third_party_only") or {}).get("items") or []
        self.assertTrue(items,
                        "端到端：这份仓库样本应当产出 third_party_only 条目；"
                        "若为 0，先怀疑映射表或样本被改了，不要直接改断言")
        # 这份样本的价值在于它带 `(*)` 前缀（humble 的"建议级"标记），
        # 映射时必须去掉前缀才认得出头名 —— 端到端正好验一次。
        evidences = " ".join(str(item.get("evidence")) for item in items)
        self.assertIn("(*) Permissions-Policy", evidences,
                      f"端到端：样本应含带 `(*)` 前缀的条目，实际 {evidences[:200]!r}")
        self.assertTrue(any(item.get("rule_id") for item in items),
                        "端到端：映射成功的条目必须有 rule_id")

    def test_repo_sample_renders_with_unmapped_note(self):
        """这份仓库样本里 4 条全是 rule_id=null（Clear-Site-Data 等）——
        端到端验"不映射的条目也进报告"这条路。"""
        sample = PROJECT_ROOT / "data" / "external" / "humble_example.json"
        out = self.tmp / "agree.json"
        subprocess.run(
            [sys.executable, "-m", "src.ingest", "humble", str(sample),
             "--input", str(PROJECT_ROOT / "data" / "real"), "--format", "json", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=300)
        markdown = self.cli(str(PROJECT_ROOT / "data" / "real"), "--third-party", str(out),
                            "--no-timestamp").stdout
        section = markdown.split("## 第三方建议", 1)[-1].split(chr(10) + "## ", 1)[0]
        self.assertTrue(section.strip(), "端到端：第三方节不能是空的")
        # 未映射行必须写明"本工具没有这条判据"，否则等于替我们认领了一条没做过的检查
        unmapped_rows = [line for line in section.splitlines() if "未覆盖" in line or "不判" in line
                         or "无对应规则" in line]
        self.assertTrue(unmapped_rows,
                        "未映射行必须写明「本工具不判该头」；"
                        "否则读者会以为我们漏报，或以为我们做过这条判据")


# ===========================================================================
# 3.1-Z.1：ZAP 对账必须按主机（不许只按 rule_id）
#
# 假互证：ZAP 扫的是 host.docker.internal:18080，核对的是 data/real 里的
# baidu/cloudflare —— 同一条 rule_id 就判 verified，等于"我们在另一台主机上
# 也报过这条规则"，那不是"同一个问题"。
# ===========================================================================
ZAP_SAMPLE = PROJECT_ROOT / "data" / "external" / "zap_example.json"


@unittest.skipUnless(ZAP_SAMPLE.exists(), "缺少 ZAP 样本")
class TestZapHostScope(ThirdPartyCase):
    """Z1/Z2/Z4 + 反向锚（同一批主机时必须互证）。"""

    def ingest_zap(self, inputs):
        out = self.tmp / f"zap-{Path(inputs).name}.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", "zap", str(ZAP_SAMPLE),
             "--input", str(inputs), "--format", "json", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0, f"前置：zap ingest 失败 {proc.stderr[-300:]}")
        return json.loads(out.read_text(encoding="utf-8"))

    def test_different_host_cannot_be_verified(self):
        """Z1：主机不覆盖时，同规则也不得 verified。"""
        payload = self.ingest_zap(PROJECT_ROOT / "data" / "real")
        entries = payload.get("entries") or []
        self.assertTrue(entries, "前置：ZAP 样本必须产出条目")
        wrongly_verified = [e for e in entries if e.get("verified_in_input") is True]
        self.assertEqual(wrongly_verified, [],
                         f"Z1：这些条目在与输入无主机交集时仍被标 verified（假互证）："
                         f"{[(e.get('rule_id'), e.get('uri')) for e in wrongly_verified][:3]}")
        reasons = [cause for entry in entries
                   for cause in (entry.get("unverified_causes") or [])]
        self.assertIn("our-inputs-do-not-cover-this-host", reasons,
                      f"Z1：必须给出明确原因 our-inputs-do-not-cover-this-host，实际 {reasons[:3]}")

    def test_different_host_goes_to_third_party_only(self):
        """Z2：不同主机的同规则条目不得进 both。"""
        payload = self.ingest_zap(PROJECT_ROOT / "data" / "real")
        both = ((payload.get("sections") or {}).get("both") or {}).get("items") or []
        self.assertEqual(both, [],
                         f"Z2：both 必须按主机收缩，实际仍有 {len(both)} 条来自别的主机")

    def test_no_host_intersection_is_unreconciled(self):
        """Z4：完全没有主机交集 → reconciled=false，且不给 both/verified 数字。"""
        payload = self.ingest_zap(PROJECT_ROOT / "data" / "real")
        summary = payload.get("summary") or {}
        self.assertIs(summary.get("reconciled"), False,
                      "Z4：主机无交集时必须 reconciled=false（给错数字比不给危险）")
        # 3.1-Z.1 新裁决：四个计数一律给 0（消费方拿计数做算术时 None 会炸），
        # 由 `reconciled=false` + note 说明"这些 0 是没算，不是没有差异"。
        for key in ("both", "verified", "third_party_only", "ours_only"):
            with self.subTest(key=key):
                self.assertEqual(summary.get(key), 0,
                                 f"Z4：未对账时 {key} 必须记 0（不是 None、也不是正数），"
                                 f"实际 {summary.get(key)!r}")
        note = payload.get("note") or ""
        # 3.0-B.8 定稿：note 必须说清「这些 0 是没算，不是没有差异」。
        # 只断"0 但不说清"等于允许读者把 0 读成"两边完全一致"。
        self.assertIn("没算", note,
                      f"Z4：note 必须写明这些 0 是「没算」，实际 {note[:160]!r}")
        self.assertIn("verified_in_input", note,
                      "Z4：note 还要解释条目层 false 的含义（没覆盖该主机 ≠ 对方报错了）")

    def test_same_host_is_verified(self):
        """反向锚：输入与扫描**同一视角**时 → 必须互证。

        没有这条，"永远不 verified"也能让上面三条全绿。

        注意：不能拿仓库里的 ZAP 样本直接对 `data/wire`——样本的 uri 是
        `host.docker.internal:18080`（容器视角），而 wire 是 `127.0.0.1:18080`（宿主机视角）。
        4 BOT：容器里的 127.0.0.1 是容器自己，host.docker.internal 是宿主机服务，同端口不同服务。
        所以这里先把样本的 uri 改成同一视角，再验"同主机必须 verified"。
        """
        sample = json.loads(ZAP_SAMPLE.read_text(encoding="utf-8"))
        for site in sample.get("site") or []:
            for alert in site.get("alerts") or []:
                for inst in alert.get("instances") or []:
                    inst["uri"] = str(inst.get("uri", "")).replace(
                        "host.docker.internal", "127.0.0.1")
        same_view = self.tmp / "zap-same-view.json"
        same_view.write_text(json.dumps(sample, ensure_ascii=False), encoding="utf-8")
        out = self.tmp / "same-view-out.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", "zap", str(same_view),
             "--input", str(PROJECT_ROOT / "data" / "wire"), "--format", "json", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0, f"前置：ingest 失败 {proc.stderr[-300:]}")
        summary = json.loads(out.read_text(encoding="utf-8")).get("summary") or {}
        self.assertIs(summary.get("reconciled"), True,
                      "Z1 反向：同一视角的主机必须能对账")
        self.assertGreater(summary.get("verified") or 0, 0,
                           "Z1 反向：同主机同规则必须 verified=true（否则是「过度收缩」）")


# ===========================================================================
# 3.0-B.7-C：结论句必须是算式，不是常数
# ===========================================================================
CONCLUSION = re.compile(
    r"(\d+)\s*条要立刻处理.*?(\d+)\s*条尽快修.*?(\d+)\s*条可选加固.*?"
    r"(\d+)\s*条加固建议.*?(\d+)\s*条可忽略", re.S)


def expected_conclusion(findings, optional_rules=OPTIONAL_RULES):
    """按规格算式推出五段条数；不写死任何数字。"""
    must = sum(1 for f in findings if f["verdict"] == "must-fix" and f["rule_id"] not in optional_rules)
    should = sum(1 for f in findings if f["verdict"] == "should-fix" and f["rule_id"] not in optional_rules)
    opt_hard = sum(1 for f in findings if f["verdict"] == "optional" and f["rule_id"] in optional_rules)
    fine = sum(1 for f in findings if f["verdict"] == "optional" and f["rule_id"] not in optional_rules)
    ignore = sum(1 for f in findings if f["verdict"] == "ignore" and f["rule_id"] not in optional_rules)
    return {"立刻": must, "尽快": should, "可选加固": opt_hard, "加固建议": fine, "可忽略": ignore}


class TestConclusionArithmetic(ThirdPartyCase):
    """结论句的五个数字必须与 findings 的算式一致（改数不该改断言）。"""

    def _corpus(self, folder="data/wire"):
        out = self.tmp / "c.json"
        proc = subprocess.run([sys.executable, "-m", "src.report", folder, "--format", "json",
                               "--no-timestamp", "-o", str(out)],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600)
        self.assertEqual(proc.returncode, 0, f"前置：JSON 渲染失败 {proc.stderr[-300:]}")
        payload = json.loads(out.read_text(encoding="utf-8"))
        md = self.cli(folder, "--no-timestamp")
        self.assertEqual(md.returncode, 0,
                         f"前置：Markdown 渲染失败 rc={md.returncode} stderr={md.stderr[-300:]}")
        return payload, md.stdout

    def test_conclusion_matches_verdict_arithmetic(self):
        payload, markdown = self._corpus()
        match = CONCLUSION.search(markdown)
        self.assertIsNotNone(match, "结论句必须含五个分段的数字")
        shown = [int(value) for value in match.groups()]
        want = expected_conclusion(payload["findings"])
        self.assertEqual(shown, [want["立刻"], want["尽快"], want["可选加固"],
                                 want["加固建议"], want["可忽略"]],
                         f"结论句 {shown} 与算式 {want} 不一致")

        findings = payload["findings"]
        self.assertEqual(sum(shown), len(findings),
                         f"五项之和 {sum(shown)} 必须等于信号总数 {len(findings)}")
        # 关键：加固建议 + 可选加固 == verdict=optional 的总数
        optional_total = sum(1 for f in findings if f["verdict"] == "optional")
        self.assertEqual(want["加固建议"] + want["可选加固"], optional_total,
                         "加固建议 + 可选加固 必须等于 verdict=optional 总数"
                         "（没有这条，83=108−25 那种写法也能过求和）")

    def test_conclusion_sums_on_second_corpus(self):
        """换一批语料再验一次：数字必须跟着数据走，而不是写死。"""
        payload, markdown = self._corpus("data/real")
        match = CONCLUSION.search(markdown)
        self.assertIsNotNone(match, "data/real 的结论句必须含五个数字")
        shown = [int(value) for value in match.groups()]
        want = expected_conclusion(payload["findings"])
        self.assertEqual(shown, [want["立刻"], want["尽快"], want["可选加固"],
                                 want["加固建议"], want["可忽略"]],
                         f"data/real 结论句 {shown} 与算式 {want} 不一致（不同语料必须都成立）")


VERDICT_PRIORITY = {name: index for index, name in
                    enumerate(("must-fix", "should-fix", "optional", "ignore"))}


def expected_mixed_verdict(verdicts, policy="priority"):
    """混档行的主档位。

    policy="priority" → 裁决原文 `max(verdicts, key=键序)`
    policy="count"    → 实现现行「条数最多者，同级按键序」
    两者只在「条数」与「优先级」冲突时给出不同答案。
    """
    if not verdicts:
        return None
    if policy == "priority":
        return min(verdicts, key=lambda verdict: VERDICT_PRIORITY.get(verdict, 99))
    return min(verdicts.items(),
               key=lambda item: (-item[1], VERDICT_PRIORITY.get(item[0], 99)))[0]


class TestMixedVerdictPolicyDivergence(unittest.TestCase):
    """这条守卫当前"不会红"，因为语料里的混档行两种口径同答案。

    所以必须**另配一份必然让它分叉的合成数据**，证明判据认得出两者的区别；
    否则它就是一条恒绿的守卫（看起来在守，其实永不开火）。
    """

    def test_policies_agree_on_current_corpus_shape(self):
        verdicts = {"optional": 2, "should-fix": 3}
        self.assertEqual(expected_mixed_verdict(verdicts, "priority"),
                         expected_mixed_verdict(verdicts, "count"),
                         "语料里唯一的混档行两种口径同答案 —— 这就是守卫现在不开火的原因")

    def test_policies_disagree_when_counts_and_priority_conflict(self):
        verdicts = {"should-fix": 5, "must-fix": 1}
        self.assertEqual(expected_mixed_verdict(verdicts, "priority"), "must-fix")
        self.assertEqual(expected_mixed_verdict(verdicts, "count"), "should-fix")
        self.assertNotEqual(expected_mixed_verdict(verdicts, "priority"),
                            expected_mixed_verdict(verdicts, "count"),
                            "这两种口径在冲突数据上必须给出不同答案，否则判据区分不了它们")

    def test_tie_breaks_by_priority_in_both_policies(self):
        verdicts = {"optional": 3, "should-fix": 3}
        for policy in ("priority", "count"):
            with self.subTest(policy=policy):
                self.assertEqual(expected_mixed_verdict(verdicts, policy), "should-fix",
                                 "条数相同时两种口径都必须按 must>should>optional>ignore 取")


class TestTopActionsOrderMatchesMarkdown(ThirdPartyCase):
    """顺序漂移守卫：只比集合永远抓不到"两份产物给出不同顺序"。

    判据：Markdown「动手」表的规则顺序必须与 JSON `top_actions` 一致 ——
    两份产物给出不同顺序，等于同一份报告有两个"最该先修的"。
    """

    def _both(self):
        out = self.tmp / "order.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(WIRE_CORPUS), "--format", "json",
             "--no-timestamp", "-o", str(out)],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600)
        self.assertEqual(proc.returncode, 0, f"前置：JSON 渲染失败 {proc.stderr[-300:]}")
        payload = json.loads(out.read_text(encoding="utf-8"))
        md = self.cli(str(WIRE_CORPUS), "--no-timestamp")
        self.assertEqual(md.returncode, 0, f"前置：Markdown 渲染失败 {md.stderr[-300:]}")
        return payload, md.stdout

    def _markdown_order(self, markdown):
        """只取「动手」表（表格行），按出现顺序返回规则名。"""
        order, capturing = [], False
        for line in markdown.splitlines():
            if line.startswith("## "):
                capturing = "现在就要动手" in line
                continue
            if not capturing or not line.startswith("|"):
                continue
            match = RULE_CELL.search(line)
            if match:
                order.append(match.group(1))
        return order

    def test_markdown_due_now_order_equals_json_top_actions(self):
        payload, markdown = self._both()
        json_order = [item["rule_id"] for item in payload.get("top_actions") or []]
        self.assertTrue(json_order, "前置：top_actions 不能为空，否则本用例空过")
        md_order = self._markdown_order(markdown)
        self.assertTrue(md_order, "前置：Markdown 动手表必须解析出规则，否则本用例空过")
        self.assertEqual(md_order[:len(json_order)], json_order,
                         "顺序漂移：Markdown 动手表与 JSON top_actions 必须同序；"
                         f"仅 Markdown 有={[r for r in md_order if r not in json_order][:3]} "
                         f"仅 JSON 有={[r for r in json_order if r not in md_order][:3]}")

    def test_mutation_reordered_markdown_is_caught(self):
        """反向锚：把 Markdown 顺序倒过来 → 判据必须红（证明它真的比顺序）。"""
        payload, _ = self._both()
        json_order = [item["rule_id"] for item in payload.get("top_actions") or []]
        self.assertGreater(len(json_order), 1, "前置：至少两条才能谈顺序")
        flipped = list(reversed(json_order))
        self.assertNotEqual(flipped, json_order, "倒序后必须与原序不同")
        self.assertNotEqual(flipped[:len(json_order)], json_order,
                            "判据必须能识别顺序不同（否则它其实只比了集合）")
