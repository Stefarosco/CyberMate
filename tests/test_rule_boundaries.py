"""规则的语义边界：40 条「读 RFC/MDN 后的期望」对实现。

为什么单独一份：现有用例大多验证"某个样本会报某条规则"，而这里验证的是
**边界取值下报不报**——`SameSite=None` 有没有 Secure、`Domain=com` 算不算过宽、
`max-age=0` 算不算关闭、`style-src 'unsafe-inline'` 该不该按脚本同等对待……

两处需要特别说明（都是既有裁决，不是 bug）：

* `HSTS max-age=0` → **仍然报 missing-hsts**（S2：显式删除策略与不设等价）；
* `style-src 'unsafe-inline'` → **仍然报 weak-csp，但降为 info**（非脚本类指令影响较低）。
"""

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import analyzer as az        # noqa: E402
import loader as ld          # noqa: E402

CRLF = chr(13) + chr(10)


def rules_for(headers=(), *, url="/p", method="GET", request_headers=(),
              body="", https=True, content_type="text/html"):
    lines = [f"{method} {url} HTTP/1.1", "Host: a.example", *request_headers, ""]
    if body:
        lines.append(body)
    lines.append("HTTP/1.1 200 OK")
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    lines += list(headers)
    lines.append("")
    raw = CRLF.join(lines).encode("latin-1")
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "x.raw"
        path.write_bytes(raw)
        loaded = ld.load_exchange(path)
    report = az.analyze(loaded.exchange, https_hint=https)
    return {finding.rule_id for finding in report.findings}


def findings_for(headers=(), **kwargs):
    """同 rules_for，但返回 finding 对象——档位/证据类断言需要它。"""
    lines = [f"{kwargs.pop('method', 'GET')} {kwargs.pop('url', '/p')} HTTP/1.1",
             "Host: a.example"]
    lines += list(kwargs.pop("request_headers", ()))
    lines.append("")
    body = kwargs.pop("body", "")
    if body:
        lines.append(body)
    lines.append("HTTP/1.1 200 OK")
    content_type = kwargs.pop("content_type", "text/html")
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    lines += list(headers)
    lines.append("")
    raw = CRLF.join(lines).encode("latin-1")
    import tempfile as _tf
    with _tf.TemporaryDirectory() as td:
        path = Path(td) / "x.raw"
        path.write_bytes(raw)
        loaded = ld.load_exchange(path)
    return az.analyze(loaded.exchange, https_hint=kwargs.pop("https", True)).findings


class TestCookieBoundaries(unittest.TestCase):

    def test_samesite_none_needs_secure(self):
        self.assertIn("cookie.samesite-none-without-secure",
                      rules_for(["Set-Cookie: s=1; SameSite=None"]))
        self.assertNotIn("cookie.samesite-none-without-secure",
                         rules_for(["Set-Cookie: s=1; SameSite=None; Secure"]))

    def test_samesite_lax_is_clean(self):
        self.assertNotIn("cookie.missing-samesite", rules_for(["Set-Cookie: s=1; SameSite=Lax"]))
        # 反向锚：规则被改名/删掉时，上面那条 NotIn 会恒真
        self.assertIn("cookie.missing-samesite", rules_for(["Set-Cookie: s=1"]))

    def test_domain_single_label_is_too_wide(self):
        self.assertIn("cookie.domain-too-wide", rules_for(["Set-Cookie: s=1; Domain=com"]))
        self.assertNotIn("cookie.domain-too-wide",
                         rules_for(["Set-Cookie: s=1; Domain=.a.example"]))

    def test_prefix_rules(self):
        self.assertIn("cookie.prefix-violation", rules_for(["Set-Cookie: __Secure-t=1"]))
        self.assertNotIn("cookie.prefix-violation",
                         rules_for(["Set-Cookie: __Secure-t=1; Secure"]))
        self.assertIn("cookie.prefix-violation", rules_for(["Set-Cookie: __Host-t=1; Secure"]))

    def test_max_age_zero_is_not_a_long_expiry(self):
        self.assertNotIn("cookie.expires-too-long",
                         rules_for(["Set-Cookie: s=1; Max-Age=0"]))
        self.assertIn("cookie.expires-too-long",
                      rules_for(["Set-Cookie: s=1; Max-Age=63072000"]))


class TestFrameAndCspBoundaries(unittest.TestCase):

    def test_csp_frame_ancestors_replaces_xfo(self):
        self.assertNotIn("header.missing-frame-options",
                         rules_for(["Content-Security-Policy: frame-ancestors 'none'"]))

    def test_xfo_values(self):
        self.assertNotIn("header.missing-frame-options", rules_for(["X-Frame-Options: DENY"]))
        # ALLOW-FROM 是失效值（2.7.9 裁决），必须仍报
        self.assertIn("header.missing-frame-options",
                      rules_for(["X-Frame-Options: ALLOW-FROM https://x.test"]))
        self.assertIn("header.missing-frame-options", rules_for(["X-Frame-Options:"]))

    def test_weak_csp_scope(self):
        self.assertNotIn("header.weak-csp",
                         rules_for(["Content-Security-Policy: script-src 'self'"]))
        self.assertIn("header.weak-csp",
                      rules_for(["Content-Security-Policy: script-src 'unsafe-inline'"]))
        # 非脚本指令：仍报，但档位必须降到 info（只验"报了"会漏掉档位回归）
        style = [f for f in findings_for(["Content-Security-Policy: style-src 'unsafe-inline'"])
                 if f.rule_id == "header.weak-csp"]
        self.assertEqual([f.severity for f in style], ["info"],
                         "style-src 的 unsafe-inline 必须降为 info，不能与脚本类同档")
        script = [f for f in findings_for(["Content-Security-Policy: script-src 'unsafe-inline'"])
                  if f.rule_id == "header.weak-csp"]
        self.assertEqual([f.severity for f in script], ["medium"],
                         "script-src 的 unsafe-inline 必须是 medium")

    def test_wildcard_allowlist(self):
        self.assertIn("header.csp-wildcard-allowlist",
                      rules_for(["Content-Security-Policy: default-src *"]))
        self.assertIn("header.csp-wildcard-allowlist",
                      rules_for(["Content-Security-Policy: default-src https:"]))

    def test_report_only_alone_is_flagged(self):
        self.assertIn("header.csp-report-only-only",
                      rules_for(["Content-Security-Policy-Report-Only: default-src 'self'"]))

    def test_non_html_does_not_require_csp(self):
        self.assertNotIn("header.csp-missing",
                         rules_for([], content_type="application/json"))
        # 反向锚：HTML 上必须报，否则上面那条 NotIn 可能只是"规则永不触发"
        self.assertIn("header.csp-missing", rules_for([]))


class TestHstsAndCorsBoundaries(unittest.TestCase):

    def test_hsts_max_age_zero_counts_as_missing(self):
        """S2 裁决：显式删除策略与不设等价 → 仍报 missing-hsts。"""
        self.assertIn("header.missing-hsts",
                      rules_for(["Strict-Transport-Security: max-age=0"]))

    def test_hsts_short_vs_long(self):
        self.assertIn("header.hsts-short-max-age",
                      rules_for(["Strict-Transport-Security: max-age=3600"]))
        self.assertNotIn("header.hsts-short-max-age",
                         rules_for(["Strict-Transport-Security: max-age=31536000"]))

    def test_referrer_unsafe(self):
        self.assertIn("header.referrer-policy-unsafe",
                      rules_for(["Referrer-Policy: unsafe-url"]))
        self.assertNotIn("header.referrer-policy-unsafe",
                         rules_for(["Referrer-Policy: no-referrer"]))

    def test_cors_combinations(self):
        self.assertIn("header.cors-wildcard-with-credentials",
                      rules_for(["Access-Control-Allow-Origin: *",
                                 "Access-Control-Allow-Credentials: true"]))
        self.assertNotIn("header.cors-wildcard-with-credentials",
                         rules_for(["Access-Control-Allow-Origin: *"]))
        self.assertIn("header.cors-reflect-origin",
                      rules_for(["Access-Control-Allow-Origin: https://evil.test",
                                 "Access-Control-Allow-Credentials: true"],
                                request_headers=["Origin: https://evil.test"]))
        self.assertIn("header.cors-null-origin",
                      rules_for(["Access-Control-Allow-Origin: null"]))

    def test_server_version_leak(self):
        self.assertIn("header.server-version-leak", rules_for(["Server: nginx/1.2.3"]))
        self.assertNotIn("header.server-version-leak", rules_for(["Server: nginx"]))

    def test_x_xss_protection_legacy(self):
        self.assertIn("header.x-xss-protection-legacy",
                      rules_for(["X-XSS-Protection: 1; mode=block"]))
        self.assertNotIn("header.x-xss-protection-legacy",
                         rules_for(["X-XSS-Protection: 0"]))


class TestRequestSideBoundaries(unittest.TestCase):

    def test_get_with_body(self):
        self.assertIn("request.get-with-body",
                      rules_for([], request_headers=["Content-Length: 3"], body="a=1"))

    def test_sensitive_param_in_url(self):
        self.assertIn("request.sensitive-param-in-url", rules_for([], url="/p?token=abc"))
        self.assertNotIn("request.sensitive-param-in-url", rules_for([], url="/p?page=2"))

    def test_duplicate_param(self):
        self.assertIn("request.duplicate-param", rules_for([], url="/p?a=1&a=2"))
        self.assertNotIn("request.duplicate-param", rules_for([], url="/p?a=1&a=1"))

    def test_cookie_over_http(self):
        self.assertIn("request.cookie-over-http",
                      rules_for([], request_headers=["Cookie: sid=1"], https=False))


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
