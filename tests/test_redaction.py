"""遮罩（3.0-C）：报告是发给客户的，Cookie/凭据的值不能原样带出去。

判据三条，缺一条这份"遮罩"就是骗人的：

1. **值消失**——会话值、请求 Cookie 值都不许出现在输出里；
2. **名字与属性保留**——本项目判的正是属性（HttpOnly/Secure/SameSite/前缀），
   遮了属性就无法复核，等于把报告变成废纸；
3. **判定不变**——遮罩只改渲染文本，不许影响任何规则结果（结论句必须与不遮时相同）。
"""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp         # noqa: E402

RAW_TEMPLATE = (
    "GET /p HTTP/1.1\r\nHost: a.example\r\n"
    "Cookie: sid=SUPERSECRETSESSION; theme=dark\r\n\r\n"
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
    "{extra_headers}"
    "Set-Cookie: sess=TOPSECRET123; Path=/; HttpOnly; SameSite=Lax\r\n\r\n"
    "hello"
)


class TestRedaction(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raw = Path(self.tmp.name) / "x.raw"
        self._write("")

    def _write(self, extra_headers):
        self.raw.write_bytes(RAW_TEMPLATE.format(extra_headers=extra_headers).encode("latin-1"))

    def _run(self, *extra):
        out = Path(self.tmp.name) / "r.md"
        buf = io.StringIO()
        with redirect_stderr(buf):
            rc = rp.main([str(self.raw), "-o", str(out), *extra])
        self.assertEqual(rc, 0, f"rc 应为 0（实际 {rc}）")
        return out.read_text(encoding="utf-8"), buf.getvalue()

    def test_redact_removes_values_keeps_names(self):
        text, _ = self._run("--redact")
        self.assertNotIn("TOPSECRET123", text, "响应 Cookie 值必须在遮罩后消失")
        self.assertNotIn("SUPERSECRETSESSION", text, "请求 Cookie 值也必须消失")
        self.assertIn("sess=REDACTED", text,
                      "前置：cookie 名字必须还在——只说\"遮了一枚 cookie\"读者不知道是哪枚")

    def test_redact_keeps_attributes(self):
        text, _ = self._run("--redact")
        for attr in ("Path=/", "HttpOnly", "SameSite=Lax"):
            self.assertIn(attr, text,
                          f"属性 {attr} 不是值，绝对不许遮——本项目判的就是属性")

    def test_redact_never_touches_value_judged_headers(self):
        # 按值判定的头（CSP / HSTS / Referrer-Policy）绝不能被遮，否则报告无法复核。
        for header in ("Content-Security-Policy: script-src 'self'",
                       "Strict-Transport-Security: max-age=31536000",
                       "Referrer-Policy: strict-origin-when-cross-origin"):
            self.assertEqual(rp.redact_text(header), header,
                             f"{header.split(':')[0]} 是按值判定的头，不许遮")

    def test_without_redact_warns_with_count(self):
        text, err = self._run()
        self.assertIn("TOPSECRET123", text, "默认不遮（保住\"证据是输入原样子串\"的承诺）")
        self.assertIn("--redact", err, "不遮就必须告警：静默把凭据带出去才是问题")
        self.assertRegex(err, r"\d+ 处", "告警必须给条数，读者才知道有多严重")

    def test_redaction_does_not_change_findings(self):
        redacted, _ = self._run("--redact")
        plain, _ = self._run()
        def concl(text):
            return [line for line in text.splitlines() if "份报文共" in line]
        self.assertEqual(concl(redacted), concl(plain), "遮值不许改变任何规则判定")
        self.assertTrue(concl(plain), "前置：必须解析出结论句，否则本用例恒真")

    def test_unit_redacts_first_pair_at_line_start(self):
        # 这条守的是真实踩过的坑：`(?<=[=:;\s])` 在字符串开头不匹配，
        # 导致 `Set-Cookie: sess=xxx` 的第一对名字被整段跳过（遮了个寂寞）。
        self.assertEqual(rp.redact_text("Cookie: a=1; b=2"), "Cookie: a=REDACTED; b=REDACTED")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
