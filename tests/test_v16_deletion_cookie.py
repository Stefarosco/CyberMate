# -*- coding: utf-8 -*-
"""删除型 Cookie 没有可保护的对象——四条判定必须记 not-applicable，不是 clean。

起因（V2 / 2 BOT 的 C9 四格）：`Set-Cookie: sid=; Max-Age=0; Expires=1970-01-01`
仍然被判「缺 HttpOnly / 缺 Secure / 缺 SameSite」，`cache-on-sensitive` 也照样报。
对一条**让浏览器删掉同名 Cookie** 的响应头报"缺属性"是纯误报：
这枚 Cookie 不会被存下来，没有可被脚本读取或明文发送的东西。

三态语义（这一轮反复强调的）：
- `clean` = 判据前提成立、检查后未命中 → 会被读成"这枚 Cookie 合规"
- `not-applicable` = 这条规则对这枚 Cookie 没有意义 → 正确
- `skipped` = 证据不足，想看看不了 → 不是这里的情况
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARDED = ("cookie.missing-httponly", "cookie.missing-secure",
           "cookie.missing-samesite")


def _report(set_cookie, *, request_cookie=None):
    request = "GET /x HTTP/1.1\r\nHost: a.test\r\n"
    if request_cookie:
        request += f"Cookie: {request_cookie}\r\n"
    text = (request + "\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            f"Set-Cookie: {set_cookie}\r\nContent-Length: 2\r\n\r\nok")
    with tempfile.TemporaryDirectory(prefix="cm-del-") as tmp:
        path = pathlib.Path(tmp) / "c.raw"
        path.write_bytes(("# curl_url: https://a.test/\n" + text).encode("utf-8"))
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(path),
             "--no-timestamp", "--format", "json"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        payload = json.loads(proc.stdout)
        return payload["findings"], (payload["inputs"][0].get("coverage") or {})


class TestDeletionCookieIsNotApplicable(unittest.TestCase):

    def test_max_age_zero_is_not_applicable(self):
        findings, coverage = _report(
            "sid=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
        for rule_id in GUARDED:
            with self.subTest(rule=rule_id):
                self.assertEqual(coverage.get(rule_id), "not-applicable",
                                 f"{rule_id} 应是 not-applicable，实际 {coverage.get(rule_id)}")
                self.assertFalse([f for f in findings if f["rule_id"] == rule_id])

    def test_expires_in_the_past_alone_is_enough(self):
        findings, coverage = _report(
            "sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
        for rule_id in GUARDED:
            self.assertEqual(coverage.get(rule_id), "not-applicable")

    def test_value_does_not_matter_per_rfc(self):
        """RFC 6265 §5.3 第 11 步：Max-Age ≤ 0 立即过期，与 value 是什么无关。"""
        findings, coverage = _report("sid=still-here; Max-Age=0; Path=/")
        for rule_id in GUARDED:
            self.assertEqual(coverage.get(rule_id), "not-applicable",
                             "带值的 Max-Age=0 同样是删除指令")

    def test_future_expires_is_not_a_deletion(self):
        """反例：有效期在未来的 Cookie 仍然要按正常 Cookie 判。"""
        findings, coverage = _report(
            "sid=abc123; Expires=Wed, 09 Jun 2100 10:18:14 GMT; Path=/")
        for rule_id in GUARDED:
            self.assertEqual(coverage.get(rule_id), "hit",
                             f"{rule_id}：未来有效期不是删除指令")
        self.assertTrue([f for f in findings if f["rule_id"] == "cookie.missing-httponly"])

    def test_no_expiry_at_all_is_not_a_deletion(self):
        findings, coverage = _report("sid=abc123; Path=/")
        self.assertEqual(coverage.get("cookie.missing-httponly"), "hit")

    def test_cache_rule_ignores_the_deletion_cookie(self):
        """`cache-on-sensitive` 的"下发了会话 Cookie"这条触发点不该被删除指令点燃。"""
        findings, coverage = _report("sid=; Max-Age=0; Path=/")
        self.assertFalse([f for f in findings if f["rule_id"] == "header.cache-on-sensitive"],
                         "删除指令不是「下发了会话 Cookie」")
        self.assertNotEqual(coverage.get("header.cache-on-sensitive"), "hit")

    def test_request_side_trigger_still_fires(self):
        """但请求真的带着会话 Cookie 时，第 ③ 条触发点仍然要报——别修过头。"""
        findings, coverage = _report("sid=; Max-Age=0; Path=/", request_cookie="sid=abc")
        self.assertEqual(coverage.get("header.cache-on-sensitive"), "hit")
        self.assertTrue([f for f in findings if f["rule_id"] == "header.cache-on-sensitive"])


class TestOnDiskFixture(unittest.TestCase):
    """树里的受控样本也要跟着判——样本和判据分家时，样本会先烂掉。"""

    FIXTURES = PROJECT_ROOT / "data" / "v16-deletion"

    def test_fixture_still_reproduces(self):
        self.assertTrue(self.FIXTURES.is_dir(), "缺少 data/v16-deletion 受控样本")
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(self.FIXTURES),
             "--no-timestamp", "--format", "json"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        payload = json.loads(proc.stdout)
        for item in payload["inputs"]:
            for rule_id in GUARDED:
                with self.subTest(input=item.get("label"), rule=rule_id):
                    self.assertEqual(item["coverage"].get(rule_id), "not-applicable")


if __name__ == "__main__":
    unittest.main()
