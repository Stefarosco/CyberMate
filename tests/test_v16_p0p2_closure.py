# -*- coding: utf-8 -*-
"""按 `1.6.0-问题清单-v1.md` 的 P0/P1/P2 项逐条钉住（判据取自文档的「验收判据」列）。

每条用例对应文档里的一个格子，名字里带格子号，便于对照清单复查。
输入一律构造报文写临时目录、走 CLI 出 JSON —— 不走内部 API（内部入口参数形状
对不上时会给 0 条 finding，用例全绿却没验任何东西，本项目踩过）。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]

RESP = "HTTP/1.1 200 OK\r\n"


def run_cli(text: str, *extra: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="cm-p02-") as tmp:
        path = pathlib.Path(tmp) / "case.raw"
        path.write_bytes(text.encode("utf-8"))
        out = subprocess.run(
            [sys.executable, "-m", "src.report", str(path), "--no-timestamp",
             "--format", "json", *extra],
            cwd=str(PROJECT_ROOT), capture_output=True)
        if out.returncode != 0:
            raise AssertionError("CLI 失败：" + out.stderr.decode("utf-8", "replace")[:500])
        return json.loads(out.stdout.decode("utf-8"))


def findings(payload: dict, rule_id: str) -> list[dict]:
    return [f for f in payload["findings"] if f["rule_id"] == rule_id]


def get(text: str) -> str:
    return "GET https://shop.example/p HTTP/1.1\r\nHost: shop.example\r\n\r\n" + RESP + text


class TestP0_1ImpactHasPremise(unittest.TestCase):
    """P0-1：impact 不许写绝对句（rationale 有前提、impact 没有 = 同一行两套话）。"""

    PREMISE = ("若", "一旦", "取决于", "可能", "当", "如果")

    def test_four_rules_carry_premise_words(self):
        sys.path.insert(0, str(PROJECT_ROOT))
        from src.actions import ACTIONS
        for rule in ("header.missing-coop", "cookie.missing-samesite",
                     "cookie.missing-secure", "cookie.missing-httponly"):
            impact = ACTIONS[rule].impact or ""
            self.assertTrue(any(w in impact for w in self.PREMISE),
                            f"{rule} 的 impact 是绝对句：{impact!r}")


class TestP1_4ReflectWithoutCredentials(unittest.TestCase):
    """P1-4：反射任意来源但不放凭据 → 不许零 finding + coverage=clean。"""

    def _payload(self):
        text = ("GET https://shop.example/api HTTP/1.1\r\nHost: shop.example\r\n"
                "Origin: https://evil.test\r\n\r\n")
        text += RESP + "Content-Type: application/json\r\n" \
                       "Access-Control-Allow-Origin: https://evil.test\r\n\r\n{}"
        return text, run_cli(text)

    def test_emits_low_signal(self):
        _, payload = self._payload()
        hits = findings(payload, "header.cors-reflect-origin")
        self.assertEqual(len(hits), 1, "跨站反射必须出一条信号")
        self.assertEqual(hits[0]["severity"], "low")
        self.assertNotEqual(hits[0]["verdict"], "ignore")

    def test_evidence_is_input_substring(self):
        text, payload = self._payload()
        self.assertIn(findings(payload, "header.cors-reflect-origin")[0]["evidence"], text)

    def test_coverage_is_not_clean(self):
        payload = _first_payload(self._payload()[0])
        cov = payload["inputs"][0]["coverage"]["header.cors-reflect-origin"]
        self.assertEqual(cov, "hit", "出过 finding 就不能记 clean")

    def test_credentials_still_high(self):
        text = ("GET https://shop.example/api HTTP/1.1\r\nHost: shop.example\r\n"
                "Origin: https://evil.test\r\n\r\n")
        text += RESP + "Content-Type: application/json\r\n" \
                       "Access-Control-Allow-Origin: https://evil.test\r\n" \
                       "Access-Control-Allow-Credentials: true\r\n\r\n{}"
        hits = findings(run_cli(text), "header.cors-reflect-origin")
        self.assertEqual(hits[0]["severity"], "high")


class TestP1_5NullWithCredentials(unittest.TestCase):
    """P1-5：`ACAO: null` + 允许凭据 → high（sandbox iframe 路径）。"""

    def _run(self, credentials: bool):
        text = ("GET https://shop.example/api HTTP/1.1\r\nHost: shop.example\r\n"
                "Origin: null\r\n\r\n")
        text += RESP + "Content-Type: application/json\r\n" \
                       "Access-Control-Allow-Origin: null\r\n"
        if credentials:
            text += "Access-Control-Allow-Credentials: true\r\n"
        return findings(run_cli(text + "\r\n{}"), "header.cors-null-origin")[0]

    def test_with_credentials_is_high(self):
        hit = self._run(True)
        self.assertEqual(hit["severity"], "high")

    def test_without_credentials_stays_medium(self):
        self.assertEqual(self._run(False)["severity"], "medium")


class TestP1_6CspKeywordCaseInsensitive(unittest.TestCase):
    """P1-6：`'UNSAFE-INLINE'` 与 `'unsafe-inline'` 输出必须一致（浏览器认大写）。"""

    def _hit(self, token: str):
        payload = run_cli(get(f"Content-Type: text/html\r\n"
                              f"Content-Security-Policy: script-src {token}\r\n\r\nx"))
        return findings(payload, "header.weak-csp")

    def test_three_cases_identical(self):
        lower = self._hit("'unsafe-inline'")
        upper = self._hit("'UNSAFE-INLINE'")
        mixed = self._hit("'Unsafe-Inline'")
        self.assertEqual(len(lower), 1, "小写必须命中（基线）")
        self.assertEqual(len(upper), 1, "大写是同一语义，必须命中")
        self.assertEqual(len(mixed), 1)
        self.assertEqual(lower[0]["severity"], upper[0]["severity"])


class TestP2_7CspHeaderFollowsHitLine(unittest.TestCase):
    """P2-7：弱策略在 Report-Only 里时，header 不许记到强制头。"""

    def test_report_only_header(self):
        payload = run_cli(get("Content-Type: text/html\r\n"
                              "Content-Security-Policy-Report-Only: script-src * 'unsafe-inline'\r\n\r\nx"))
        hits = findings(payload, "header.csp-wildcard-allowlist") + \
            findings(payload, "header.weak-csp")
        self.assertTrue(hits, "Report-Only 里的弱来源必须报")
        for hit in hits:
            self.assertEqual(hit["header"], "Content-Security-Policy-Report-Only")

    def test_enforced_header_stays_enforced(self):
        payload = run_cli(get("Content-Type: text/html\r\n"
                              "Content-Security-Policy: script-src *\r\n\r\nx"))
        hits = findings(payload, "header.csp-wildcard-allowlist")
        self.assertEqual(hits[0]["header"], "Content-Security-Policy")


class TestP2_8UrlParameterTable(unittest.TestCase):
    """P2-8：URL 参数单独一张表；`csrf_token` 降 low；无关参数不报。"""

    def _hit(self, param: str):
        return findings(run_cli(
            f"GET https://shop.example/p?{param}=S3CRET HTTP/1.1\r\n"
            "Host: shop.example\r\n\r\n" + RESP + "Content-Type: text/html\r\n\r\nx"),
            "request.sensitive-param-in-url")

    def test_credential_params_hit(self):
        for param in ("api_key", "apikey", "password", "passwd", "secret",
                      "authorization", "sig", "signature", "token"):
            self.assertEqual(len(self._hit(param)), 1, f"?{param}= 必须命中")

    def test_short_lived_csrf_is_low(self):
        hits = self._hit("csrf_token")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "low")

    def test_unrelated_params_do_not_hit(self):
        for param in ("user_id", "redirect", "pair", "page"):
            self.assertEqual(self._hit(param), [], f"?{param}= 不该命中")


class TestP2_9CacheOnSensitive(unittest.TestCase):
    """P2-9：两条 Cookie 头都要看、证据必须是原始那一行。"""

    BODY = "<html><body>hello</body></html>"

    def _payload(self, cookie_headers: list[str]):
        text = ("GET https://shop.example/p HTTP/1.1\r\nHost: shop.example\r\n"
                + "".join(f"{h}\r\n" for h in cookie_headers) + "\r\n")
        text += (RESP + "Content-Type: text/html\r\n"
                 f"Content-Length: {len(self.BODY)}\r\n"
                 "Cache-Control: public, max-age=600\r\n\r\n" + self.BODY)
        return text, run_cli(text)

    def test_second_cookie_header_is_seen(self):
        _, payload = self._payload(["Cookie: theme=dark", "Cookie: PHPSESSID=abc"])
        self.assertEqual(len(findings(payload, "header.cache-on-sensitive")), 1,
                         "会话 Cookie 在第二条 Cookie 头里时也必须命中")

    def test_evidence_keeps_original_spacing(self):
        text, payload = self._payload(["Cookie:   PHPSESSID=abc"])
        hits = findings(payload, "header.cache-on-sensitive")
        self.assertEqual(len(hits), 1)
        self.assertIn(hits[0]["evidence"], text,
                      "证据必须能在客户文件里原样搜到（含原有空格）")


class TestLoaderPreservesHeaderBytes(unittest.TestCase):
    """P2-9② 的根因在 loader：canonical_text 曾把 `Cookie:   x` 压成 `Cookie: x`。"""

    def test_canonical_text_keeps_ows(self):
        sys.path.insert(0, str(PROJECT_ROOT))
        from src.loader import load_exchange
        text = ("GET https://shop.example/p HTTP/1.1\r\nHost: shop.example\r\n"
                "Cookie:   PHPSESSID=abc\r\n\r\n" + RESP + "Content-Length: 0\r\n\r\n")
        with tempfile.TemporaryDirectory(prefix="cm-ows-") as tmp:
            path = pathlib.Path(tmp) / "x.raw"
            path.write_bytes(text.encode("utf-8"))
            loaded = load_exchange(path)
        self.assertIn("Cookie:   PHPSESSID=abc", loaded.canonical_text,
                      "canonical_text 是证据基准，不许改写头部字节（注释也写着「头部一字节不改」）")


def _first_payload(text: str) -> dict:
    return run_cli(text)


if __name__ == "__main__":
    unittest.main()
