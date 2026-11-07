"""HAR 只给 cookies 数组时，cookie 规则必须记 skipped，不能记 not-applicable。

5 BOT 独立实测指出（锚 b96ff09）：HAR 常把 Cookie 写进 `response.cookies` 数组，
而本工具的 cookie 属性规则只看 `Set-Cookie` 头。原来这种情况在覆盖率表里显示
`not-applicable`，读者会读成「没有 cookie 问题」——和「没测」被读成「没问题」是同一个坑。

实测：`data/real`（25）/ `data/wire`（50）/ `data/wire-tls`（16）三批语料里
**没有一份**属于这种形态，所以这条只在构造样本上验证——不许说成"真实语料已验证"。
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

COOKIE_RULES = (
    "cookie.missing-httponly", "cookie.missing-secure", "cookie.missing-samesite",
    "cookie.samesite-none-without-secure", "cookie.domain-too-wide",
    "cookie.expires-too-long", "cookie.prefix-violation", "cookie.session-cookie-on-auth",
)


def _har(*, set_cookie_in_headers: bool) -> dict:
    headers = [
        {"name": "Content-Type", "value": "text/html"},
        {"name": "X-Frame-Options", "value": "DENY"},
        {"name": "X-Content-Type-Options", "value": "nosniff"},
        {"name": "Content-Security-Policy", "value": "default-src 'self'"},
        {"name": "Referrer-Policy", "value": "no-referrer"},
        {"name": "Cross-Origin-Opener-Policy", "value": "same-origin"},
        {"name": "Cross-Origin-Resource-Policy", "value": "same-origin"},
    ]
    if set_cookie_in_headers:
        headers.append({"name": "Set-Cookie", "value": "sid=x; HttpOnly; Secure; SameSite=Lax"})
    return {"log": {"version": "1.2", "entries": [{
        "request": {"method": "GET", "url": "https://a.test/", "httpVersion": "HTTP/2.0",
                    "headers": [{"name": "Host", "value": "a.test"}], "queryString": []},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/2.0",
                     "headers": headers,
                     "cookies": [{"name": "sid", "value": "x", "httpOnly": False,
                                  "secure": False, "path": "/"}],
                     "content": {"size": 0, "text": ""}},
    }]}}


def analyze(payload: dict) -> dict:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "sample.har"
        path.write_text(json.dumps(payload), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(path), "--format", "json", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-500:]
    return json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]


class TestHarCookiesArrayIsSkipped(unittest.TestCase):

    def test_cookie_rules_are_skipped_not_na(self):
        payload = analyze(_har(set_cookie_in_headers=False))
        coverage = payload["inputs"][0]["coverage"]
        for rule_id in COOKIE_RULES:
            self.assertEqual(coverage.get(rule_id), "skipped",
                             f"{rule_id} 应记 skipped（数组里有 Cookie 但没判定），实际 {coverage.get(rule_id)}")

    def test_skip_reason_names_the_cause(self):
        payload = analyze(_har(set_cookie_in_headers=False))
        # skipped 明细在 Markdown 里；这里核 notes 与 skipped 结构都存在
        notes = " ".join(payload["inputs"][0].get("notes") or [])
        self.assertIn("cookies", notes.lower())

    def test_control_case_with_set_cookie_is_not_skipped(self):
        payload = analyze(_har(set_cookie_in_headers=True))
        coverage = payload["inputs"][0]["coverage"]
        for rule_id in COOKIE_RULES:
            self.assertNotEqual(coverage.get(rule_id), "skipped",
                                f"有 Set-Cookie 头时不该记 skipped：{rule_id}={coverage.get(rule_id)}")

    def test_no_real_corpus_input_hits_this_path(self):
        """实测：3 批真实语料共 **2** 份输入走到该分支（2026-11-07 现算）。

        这个数字在第三批变了：3BOT-03/04 让「有 Set-Cookie 但解析失败」从
        not-applicable 变成 skipped，于是原本不可见的 2 份输入变得可见。
        """
        hits = 0
        for name in ("data/real", "data/wire", "data/wire-tls"):
            proc = subprocess.run(
                [sys.executable, "-m", "src.report", name, "--format", "json", "--no-timestamp"],
                cwd=str(PROJECT_ROOT), capture_output=True, text=True)
            payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
            for item in payload["inputs"]:
                coverage = item.get("coverage") or {}
                if any(coverage.get(rule) == "skipped" for rule in COOKIE_RULES):
                    hits += 1
        self.assertEqual(hits, 2,
                         f"实测应为 2 份，实际 {hits} 份——语料或判定变了，"
                         "请重算并把上面的说明改成新的实测数字")


if __name__ == "__main__":
    unittest.main()

class TestHarQueryStringArrayIsSkipped(unittest.TestCase):
    """同理：HAR 把参数放进 queryString 数组、URL 里没有 `?` 时，两条查询串规则不能算 clean。"""

    def _payload(self):
        har = _har(set_cookie_in_headers=True)
        entry = har["log"]["entries"][0]
        entry["request"]["url"] = "https://a.test/"          # 故意不带 ?
        entry["request"]["queryString"] = [{"name": "token", "value": "abc"}]
        return har

    def test_query_rules_are_skipped(self):
        payload = analyze(self._payload())
        coverage = payload["inputs"][0]["coverage"]
        for rule_id in ("request.sensitive-param-in-url", "request.duplicate-param"):
            self.assertEqual(coverage.get(rule_id), "skipped",
                             f"{rule_id} 应记 skipped（参数只在数组里），实际 {coverage.get(rule_id)}")

    def test_url_with_query_is_still_judged(self):
        har = _har(set_cookie_in_headers=True)
        har["log"]["entries"][0]["request"]["url"] = "https://a.test/?token=abc"
        coverage = analyze(har)["inputs"][0]["coverage"]
        self.assertNotEqual(coverage.get("request.sensitive-param-in-url"), "skipped",
                            "URL 自带查询串时必须真的去判，不能一律 skip")
