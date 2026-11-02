"""修复指引必须包含全部前提条件，否则客户照做仍然不生效。

来自 2 BOT 黑盒审查（锚 9204621）：
`cookie.prefix-violation` 的 how 只说「`__Host-` 必须带 Secure 且无 Domain」，
漏了 `Path=/`——照做后浏览器仍会拒收，客户会认为「按你说改了还是坏的」。

本文件只守「文案是否覆盖判据」，判据本身由 test_analyzer 守。
"""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import actions  # noqa: E402


class TestPrefixViolationAdvice(unittest.TestCase):

    def setUp(self):
        self.how = actions.ACTIONS["cookie.prefix-violation"].how

    def test_host_prefix_lists_all_three_conditions(self):
        """`__Host-` 的三条硬要求必须都写出来：Secure / Path=/ / 无 Domain。"""
        self.assertIn("Secure", self.how)
        self.assertIn("Path=/", self.how, "漏了 Path=/ —— 只改 Secure 和 Domain 仍然会被浏览器拒收")
        self.assertIn("Domain", self.how)

    def test_secure_prefix_still_documented(self):
        """`__Secure-` 要求的 Secure 不能被新文案挤掉。"""
        self.assertIn("__Secure-", self.how)
        self.assertIn("__Host-", self.how)

    def test_advice_keeps_escape_hatch(self):
        """必须保留「改名前缀」这条替代方案，否则老系统无法合规。"""
        self.assertIn("改名", self.how)


if __name__ == "__main__":
    unittest.main()
