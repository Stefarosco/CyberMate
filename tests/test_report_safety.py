"""输出路径安全 + 结构化遮罩的正确性。

三条都是**深挖时才暴露的**，不是构造出来的理论问题：

1. `report 抓包.raw -o 抓包.raw` 原来 **rc=0 且真的覆盖了输入**——原始证据被报告替掉；
2. `-o 指向目录` 原来抛 `PermissionError` traceback，而不是干净报错；
3. `--redact --format json` 原来会产出**非法 JSON**：证据里带一个引号
   （`Set-Cookie: s="onerror=...`）时，文本级遮罩把字符串的闭合引号一起吃掉。
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp        # noqa: E402

SAMPLE = PROJECT_ROOT / "data" / "wire" / "wire_xfo-allow-from.raw"
CRLF = chr(13) + chr(10)

INJECTION = CRLF.join([
    "GET /x?token=SECRETTOKEN HTTP/1.1",
    "Host: a.example",
    "Cookie: sid=SECRETCOOKIE",
    "",
    "HTTP/1.1 200 OK",
    "Content-Type: text/html",
    'Set-Cookie: s="onerror=alert(1);sid=SECRETCOOKIE; HttpOnly',
    "",
    "<html>ok</html>",
])

XSS_EVIDENCE = CRLF.join([
    "GET /x HTTP/1.1",
    "Host: a.example",
    "",
    "HTTP/1.1 200 OK",
    "Content-Type: text/html",
    "Server: nginx/1.2.3<script>alert(1)</script>",
    "",
    "<html>ok</html>",
])


class TestOutputPathSafety(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_refuses_to_overwrite_input(self):
        victim = self.dir / "victim.raw"
        victim.write_bytes(SAMPLE.read_bytes())
        before = victim.read_bytes()
        rc = rp.main([str(victim), "-o", str(victim)])
        self.assertEqual(rc, 2, "输出与输入同路径时必须拒绝，而不是写下去")
        self.assertEqual(victim.read_bytes(), before, "输入文件不许被改动一个字节")

    def test_refuses_directory_target(self):
        import contextlib
        import io
        before = sorted(p.name for p in self.dir.iterdir())
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            rc = rp.main([str(SAMPLE), "-o", str(self.dir)])
        self.assertEqual(rc, 2, "目标是目录时应干净报错 rc=2，而不是抛 traceback")
        message = buf.getvalue()
        self.assertIn("目录", message, "报错必须说清是目录，而不是只给一个退出码")
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), before,
                         "拒绝写入时不许在目标目录里留下任何文件")

    def test_normal_write_still_works(self):
        out = self.dir / "r.md"
        self.assertEqual(rp.main([str(SAMPLE), "--no-timestamp", "-o", str(out)]), 0)
        text = out.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# "), "正常写入应以标题开头")
        # 只验开头等于只验"产生了文件"；这里要求正文里真有内容
        self.assertIn("输入明细", text, "正常写入必须包含输入明细")
        self.assertRegex(text, r"\| `header\.", "正常写入必须包含规则行")


class TestUrlQueryRedaction(unittest.TestCase):
    """URL 查询串里的值**按决策 ①-② 不遮**；Cookie / Authorization 照遮。

    1.6 这套用例钉的是「URL 参数值必须被遮」。1.7 用户批准了选项②（URL 参数值
    是证据主体，遮了不可复核），所以断言方向必须翻转——但**防护强度不能降**：
    同一个夹具里必须同时钉住「Cookie / Authorization 的值仍然被遮」，
    否则一个"什么都不遮"的实现也能让这一组全绿。
    """

    def setUp(self):
        import sys
        sys.path.insert(0, str(PROJECT_ROOT / "src"))
        import report as rp
        self.rp = rp

    def test_url_param_values_preserved_by_policy(self):
        """决策 ①-②：URL 参数值原样保留（它是证据主体，遮了不可复核）。"""
        for url in ("/p?token=SECRET123&page=2",
                    "/p?api_key=AKIA1234&x=1",
                    "https://a.test/cb?code=ABC123&state=xyz",
                    "?sessionid=999&lang=zh"):
            self.assertEqual(self.rp.redact_text(url), url,
                             f"{url} 被改了 —— 与决策 ①-② 相反")

    def test_cookie_and_authorization_still_masked(self):
        """同一组夹具的**防护侧**：Cookie / Authorization 的值必须仍然被遮。

        这条是上一条的对重。只留「URL 不遮」的话，把 redact_text 改成恒等函数
        也能全绿；有了这条，那种实现会立刻红。
        """
        cases = [
            ("Set-Cookie: sess=SECRET123; Path=/", "SECRET123"),
            ("Cookie: sid=SECRET123", "SECRET123"),
            ("Authorization: Bearer SECRET123", "SECRET123"),
            ("Proxy-Authorization: Basic SECRET123", "SECRET123"),
        ]
        for line, secret in cases:
            got = self.rp.redact_text(line)
            self.assertNotIn(secret, got, f"凭据没被遮：{line} → {got}")
            self.assertIn("REDACTED", got)

    def test_benign_params_untouched(self):
        url = "/p?page=2&q=hello&utm_source=x"
        self.assertEqual(self.rp.redact_text(url), url, "非敏感参数一个字节都不许改")

    def test_placeholder_is_not_masked(self):
        self.assertEqual(self.rp.redact_text("/p?token=..."), "/p?token=...",
                         "示例里的占位符 `...` 不是真凭据，遮了会毁掉可照抄的示例")

    def test_end_to_end_url_value_kept_and_cookie_masked(self):
        """走完整渲染链：JSON 仍合法、URL 值仍在、**Cookie 值不残留**。"""
        raw = (CRLF.join(["GET /p?token=SECRETTOKEN42&page=1 HTTP/1.1",
                          "Host: a.example",
                          "Cookie: sid=SESSIONSECRET99",
                          "",
                          "HTTP/1.1 200 OK",
                          "Content-Type: text/html",
                          "",
                          "x"])).encode("latin-1")
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "u.raw"
            src.write_bytes(raw)
            out = Path(td) / "r.json"
            self.assertEqual(self.rp.main([str(src), "--no-timestamp", "--redact",
                                           "--format", "json", "-o", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
        doc = json.loads(text)
        self.assertIn("SECRETTOKEN42", text,
                      "URL 参数值被遮了 —— 与决策 ①-② 相反")
        self.assertNotIn("SESSIONSECRET99", text,
                         "Cookie 值不许出现在交付 JSON 里")
        self.assertIn("redacted", doc["meta"])


class TestRedactedOutputStaysWellFormed(unittest.TestCase):
    """遮罩不许破坏输出结构——三种格式各自有各自的「结构字符」。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.raw = self.dir / "inj.raw"
        self.raw.write_bytes(INJECTION.encode("latin-1"))

    def _render(self, fmt, suffix, *extra):
        out = self.dir / f"r.{suffix}"
        rc = rp.main([str(self.raw), "--no-timestamp", *extra,
                      "--format", fmt, "-o", str(out)])
        self.assertEqual(rc, 0)
        return out.read_text(encoding="utf-8")

    def test_json_is_still_valid_json(self):
        text = self._render("json", "json", "--redact")
        payload = json.loads(text)            # 非法 JSON 会直接抛
        self.assertGreater(len(payload["findings"]), 0, "前置：必须有 finding，否则本用例空过")

    def test_json_redacts_every_evidence_path(self):
        """`top_actions[].evidence` 走的是另一条数据路径，逐字段白名单会漏。"""
        text = self._render("json", "json", "--redact")
        self.assertNotIn("SECRETCOOKIE", text, "任何 evidence 路径都不许残留 Cookie 值")

    def test_markdown_and_html_redact(self):
        for fmt, suffix in (("markdown", "md"), ("html", "html")):
            text = self._render(fmt, suffix, "--redact")
            self.assertNotIn("SECRETCOOKIE", text, f"{fmt} 里残留了 Cookie 值")

    def test_html_escapes_evidence(self):
        """转义要在**不遮罩时**验：遮罩会把 cookie 值整体换成 REDACTED，script 就消失了。

        所以用不被遮罩的证据载体：`Server: nginx/1.2.3<script>`（版本泄露规则的证据是整行）。
        """
        path = self.dir / "xss.raw"
        path.write_bytes(XSS_EVIDENCE.encode("latin-1"))
        out = self.dir / "xss.html"
        self.assertEqual(rp.main([str(path), "--no-timestamp", "-o", str(out)]), 0)
        text = out.read_text(encoding="utf-8")
        self.assertIn("nginx/1.2.3", text, "前置：该证据必须真的进了报告")
        self.assertNotIn("<script>alert(1)</script>", text, "证据里的 <script> 必须被转义")
        self.assertIn("&lt;script&gt;", text, "应能看到转义后的形态")

    def test_markdown_table_not_broken_by_quotes(self):
        text = self._render("markdown", "md", "--redact")
        for line in text.splitlines():
            if line.startswith("| ") and "Set-Cookie" in line:
                self.assertTrue(line.rstrip().endswith("|"),
                                f"表格行被引号/分号破坏：{line[:80]}")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
