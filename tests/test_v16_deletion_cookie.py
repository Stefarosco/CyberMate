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


class TestMaxAgeTakesPrecedence(unittest.TestCase):
    """RFC 6265 §5.3：两个属性同时出现时 **Max-Age 优先**，完全不看 Expires。

    V2 / 2 BOT 的反例 D：`Max-Age=3600; Expires=1970` 的 cookie **还活 1 小时**，
    按"或"关系判会把它误当删除指令、四条 finding 一起消失。
    """

    def test_future_max_age_beats_past_expires(self):
        findings, coverage = _report(
            "sid=abc; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
        for rule_id in GUARDED:
            with self.subTest(rule=rule_id):
                self.assertEqual(coverage.get(rule_id), "hit",
                                 f"{rule_id}：Max-Age=3600 说明还活着，不能按删除指令处理")
        self.assertTrue([f for f in findings if f["rule_id"] == "cookie.missing-httponly"])

    def test_zero_max_age_beats_future_expires(self):
        """反向：Max-Age=0 时即使 Expires 在很远的将来，也是删除指令。"""
        findings, coverage = _report(
            "sid=abc; Max-Age=0; Expires=Wed, 09 Jun 2100 10:18:14 GMT; Path=/")
        for rule_id in GUARDED:
            self.assertEqual(coverage.get(rule_id), "not-applicable")

    def test_unparsable_max_age_falls_back_to_expires(self):
        """Max-Age 不是整数 → 该属性按 RFC 被忽略，落到 Expires 判。"""
        findings, coverage = _report(
            "sid=abc; Max-Age=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
        for rule_id in GUARDED:
            self.assertEqual(coverage.get(rule_id), "not-applicable")


class TestDeletionVerdictIgnoresWallClock(unittest.TestCase):
    """同一输入在相差 10 年的两个基准下，删除指令的判定必须相同。

    这条让"改回 `datetime.now()`"这种退化可被外部观测到：
    只要判定读的是真实时钟，两个基准下的结论会分叉。
    """

    def _analyze_at(self, as_of_moment, raw_text):
        from datetime import datetime, timezone
        from src import analyzer as az, loader as ld
        import tempfile
        with tempfile.TemporaryDirectory(prefix="cm-asof-") as tmp:
            path = pathlib.Path(tmp) / "c.raw"
            path.write_bytes(raw_text.encode("utf-8"))
            loaded = ld.load_exchange(path)
            return az.analyze(loaded.exchange, as_of=as_of_moment)

    def test_two_baselines_agree(self):
        raw_text = ("# curl_url: https://a.test/\n"
                    "GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n"
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                    "Set-Cookie: sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/\r\n"
                    "Content-Length: 2\r\n\r\nok")
        from datetime import datetime, timezone
        early = self._analyze_at(datetime(2016, 1, 1, tzinfo=timezone.utc), raw_text)
        late = self._analyze_at(datetime(2036, 1, 1, tzinfo=timezone.utc), raw_text)
        for report in (early, late):
            coverage = report.coverage
            for rule_id in GUARDED:
                self.assertEqual(coverage.get(rule_id), "not-applicable",
                                 "删除指令的判定不许随基准时刻变化")
        self.assertEqual(sorted(early.coverage.items()), sorted(late.coverage.items()),
                         "两个基准下的覆盖率表必须逐项相同")


if __name__ == "__main__":
    unittest.main()
