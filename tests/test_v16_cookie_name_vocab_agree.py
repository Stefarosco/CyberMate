"""cookie 名词表对账：analyzer 与 actions 的 CSRF／统计类判据必须一致。

为什么需要这个文件
------------------
同一个名字在两处各自判一次，任何一处改词表而另一处没跟上，客户就会看到自相矛盾的报告：

    analyzer 说「_ga 是统计类」→ 文案降到可选加固
    actions  说「_ga 不是统计类」→ 档位仍是"尽快修"

或者更坏的方向：analyzer 判成 CSRF（"不能加 HttpOnly"），actions 判成普通 cookie
（"建议补 HttpOnly"）—— 一份报告里两句相反的指令。

为什么不直接让 analyzer import actions
--------------------------------------
`python src/report.py`（脚本入口）里 `sys.path[0]` 是 `src/`，
`from src.actions import ...` 会 ModuleNotFoundError。
实测（2026-11-05）：25 份语料里 13 份"解析失败"，而 `-m src.report` 全绿 ——
**同一个程序两种入口两种结果**，只有渲染基线抓到。所以词表各自列一份，
靠本文件对账。这是"复制 + 用例守"，不是"import 强绑"，理由记在 analyzer 的注释里。

判据来源
--------
* `analyzer._is_csrf_token_cookie_name` / `_is_analytics_cookie_name`
* `actions.CSRF_COOKIE_MARKERS` + `CSRF_NAME_SUBSTRINGS`（`csrf_cookie_name` 用的就是这两张表）
  / `actions._analytics_name_hit`
"""

import pathlib
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src import actions as ac          # noqa: E402
from src import analyzer as az          # noqa: E402


def actions_says_csrf(name: str) -> bool:
    """用 actions 自己的两张表判（与 `csrf_cookie_name` 的分支一致）。"""
    lowered = name.strip().lower()
    return (lowered in ac.CSRF_COOKIE_MARKERS
            or any(part in lowered for part in ac.CSRF_NAME_SUBSTRINGS))


# 覆盖四类：真正要判对的、容易误判的、以及两表都可能有人手滑的边界
CSRF_NAMES = ("_xsrf", "XSRF-TOKEN", "csrftoken", "__Host-js_csrf", "_csrf",
              "csrf_login")
NOT_CSRF_NAMES = ("sidebar", "foo", "sessionid", "_ga", "nid", "author", "crsf_token",
                  "auth_token")   # 会话令牌 ≠ CSRF 令牌：两者都"不能加 HttpOnly"，但档位不同

ANALYTICS_NAMES = ("_ga", "_gid", "_fbp", "_zap", "nid", "aec", "gvc", "wmf-uniq",
                   "cfz_8AD5", "kndctr_ABC_AdobeOrg_identity")
NOT_ANALYTICS_NAMES = ("jsessionid", "sessionid", "sidebar", "foo", "_xsrf", "crsf_token")


class TestCsrfVocabularyAgrees(unittest.TestCase):
    def test_csrf_names_agree(self):
        for name in CSRF_NAMES:
            with self.subTest(name=name):
                self.assertTrue(actions_says_csrf(name), f"actions 认为 {name} 不是 CSRF")
                self.assertTrue(az._is_csrf_token_cookie_name(name),
                                f"analyzer 认为 {name} 不是 CSRF")

    def test_non_csrf_names_agree(self):
        for name in NOT_CSRF_NAMES:
            with self.subTest(name=name):
                self.assertFalse(actions_says_csrf(name), f"actions 把 {name} 当成 CSRF")
                self.assertFalse(az._is_csrf_token_cookie_name(name),
                                 f"analyzer 把 {name} 当成 CSRF")


class TestAnalyticsVocabularyAgrees(unittest.TestCase):
    def test_analytics_names_agree(self):
        for name in ANALYTICS_NAMES:
            with self.subTest(name=name):
                self.assertTrue(ac._analytics_name_hit(name.lower()),
                                f"actions 认为 {name} 不是统计类")
                self.assertTrue(az._is_analytics_cookie_name(name),
                                f"analyzer 认为 {name} 不是统计类")

    def test_non_analytics_names_agree(self):
        """`nid` 是精确型分析类名，而它是 `jsessionid` / `sessionid` 的尾段。

        一刀切子串匹配会把 Java/Spring 最常见的**会话** cookie 判成"分析类、
        不影响安全"——那是最坏的一种错（把凭据说成不重要的东西）。
        两边都必须拒绝子串退化，这条用例把它钉住。
        """
        for name in NOT_ANALYTICS_NAMES:
            with self.subTest(name=name):
                self.assertFalse(ac._analytics_name_hit(name.lower()),
                                 f"actions 把 {name} 当成统计类（子串退化？）")
                self.assertFalse(az._is_analytics_cookie_name(name),
                                 f"analyzer 把 {name} 当成统计类（子串退化？）")

    def test_nid_is_exact_not_substring(self):
        self.assertTrue(ac._analytics_name_hit("nid"))
        self.assertTrue(az._is_analytics_cookie_name("nid"))
        for tail in ("jsessionid", "sessionid", "PHPSESSID".lower()):
            with self.subTest(tail=tail):
                self.assertFalse(ac._analytics_name_hit(tail))
                self.assertFalse(az._is_analytics_cookie_name(tail))


class TestVocabulariesAreSameSize(unittest.TestCase):
    """词表本身的条目数也要对得上 —— 光靠名字样本会漏掉"新加了一个词但样本没覆盖"。"""

    def test_analytics_table_covers_actions_table(self):
        for marker in ac._ANALYTICS_COOKIE_NAMES:
            with self.subTest(marker=marker):
                self.assertTrue(
                    az._is_analytics_cookie_name(marker if not marker.endswith("_")
                                                 else marker + "0"),
                    f"actions 词表里有 {marker!r}，analyzer 判不出来")

    def test_csrf_markers_subset_of_each_other(self):
        for part in ac.CSRF_NAME_SUBSTRINGS:
            with self.subTest(part=part):
                self.assertIn(part, az.CSRF_NAME_MARKERS,
                              f"actions 的 CSRF 子串 {part!r} 不在 analyzer 词表里")
        for marker in az.CSRF_NAME_MARKERS:
            with self.subTest(marker=marker):
                self.assertTrue(actions_says_csrf(f"x_{marker}_y"),
                                f"analyzer 的 CSRF 词 {marker!r} 不在 actions 判据里")


if __name__ == "__main__":
    unittest.main()
