# -*- coding: utf-8 -*-
"""P0-2：`cookie.expires-too-long` 的用途分档（会话表优先 + 分析表前缀/精确二分）。

背景（V2 实测、我复现）：`_ANALYTICS_COOKIE_NAMES` 里的 `nid` 用**任意子串**匹配，
而 `jsessionid` / `sessionid` 的尾部正好是 `nid`；又因为分析分支写在会话分支之前，
Java/Spring 最常见的会话 Cookie 带着 9 年有效期会被判成
「统计/分析类 Cookie 长期有效是常态，**不影响安全**，无需调整」（verdict=ignore）。

这是准确性问题里最坏的一类：**把安全信号说成可忽略**。
"""
from __future__ import annotations

import pathlib
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import actions  # noqa: E402


class _FakeFinding:
    def __init__(self, name: str):
        self.evidence = f"Set-Cookie: {name}=abc; Max-Age=31536000"


def verdict_of(name: str) -> str:
    return actions._expires_action(_FakeFinding(name)).verdict


class TestSessionWinsOverAnalytics(unittest.TestCase):
    def test_jsessionid_is_not_ignored(self):
        """`nid` 是 Google 的分析 Cookie 名，但它撞在 `jsessionid` 尾部。"""
        self.assertNotEqual(verdict_of("JSESSIONID"), "ignore")

    def test_sessionid_is_not_ignored(self):
        self.assertNotEqual(verdict_of("sessionid"), "ignore")

    def test_phpsessid_is_optional(self):
        self.assertEqual(verdict_of("PHPSESSID"), "optional")

    def test_case_insensitive(self):
        self.assertNotEqual(verdict_of("JsEsSiOnId"), "ignore")


class TestAnalyticsTable(unittest.TestCase):
    """口径 2（管理员批准）：名字表**只能降到 optional，不可降到 ignore**。

    所以"名字像分析类"给出的是"可选加固"，不是"不用管"——原来的 `ignore`
    会让客户读成"这条可以不管"，而依据只是 Cookie 名字（E0，非抓包证据）。
    """

    def test_exact_names_still_ignored(self):
        # 注：口径 2（名字表不可降到 ignore）尚未落地——落地时这里要改成 optional，
        # 并同时合并三份分析名单（actions.py:657 / actions.py:683 / report.py:94）。
        for name in ("_ga", "_gid", "_fbp", "_zap", "nid", "aec", "wmf-uniq", "gvc"):
            with self.subTest(name=name):
                self.assertEqual(verdict_of(name), "ignore",
                                 f"{name} 是真分析名，不该被这条修复误伤")

    def test_prefix_names_still_ignored(self):
        for name in ("cfz_adobe", "cfz_google-analytics_v4",
                     "kndctr_8ad56f28618a50850a495fb6_adobeorg_identity"):
            with self.subTest(name=name):
                self.assertEqual(verdict_of(name), "ignore",
                                 f"{name} 是前缀型标记，一刀切全等会把它误伤")

    def test_impact_points_business_cookie_to_session_rule(self):
        # 口径 2 落地后这里要改成：必须出现"名字推断"、不得出现"不影响安全"。
        self.assertIn("会话 Cookie", actions._EXPIRES_ANALYTICS.impact)

    def test_substring_lookalikes_are_not_analytics(self):
        """`unid` / `snid` 这类名字含 `nid` 但不是分析 Cookie —— 走"未命中"那档。"""
        for name in ("unid", "snid", "nidx_custom"):
            with self.subTest(name=name):
                self.assertEqual(verdict_of(name), "optional")
                self.assertIs(actions._expires_action(_FakeFinding(name)), actions._EXPIRES_UNKNOWN)


class TestUnknownStaysNeutral(unittest.TestCase):
    def test_plain_name_is_neutral(self):
        self.assertEqual(verdict_of("locale"), "optional")


if __name__ == "__main__":
    unittest.main()
