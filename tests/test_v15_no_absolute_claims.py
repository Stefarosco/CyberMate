"""文案不许替客户下「已经能被利用」的结论。

来自 4 BOT 红队（锚 ee4f505）：severity 四档已经改成「处置优先级」，
但 `impact` 里仍留着无条件断言——
「攻击者能直接对号入座已知版本漏洞」「攻击者可用 window.opener …」——
同页却写着「不验证漏洞是否可被利用」。两句并排，客户只会记住前一句。

守护方式是**扫源码里的字符串常量**（不是维护一张规则清单）：
新增任何一条规则，只要文案里出现绝对化的利用断言，这里就红。
"""

import ast
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC = PROJECT_ROOT / "src"

# 绝对化断言：直接宣称「攻击者能做什么」，不带任何前提条件。
FORBIDDEN = (
    "攻击者能直接",
    "攻击者可用",
    "攻击者可以",
    "等于把登录态借给",
    "已可被利用",
    "已经可以被利用",
)


def string_constants(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.lineno, node.value


class TestNoAbsoluteExploitClaims(unittest.TestCase):

    def test_source_has_no_unconditional_claim(self):
        offenders = []
        for path in sorted(SRC.glob("*.py")):
            for lineno, text in string_constants(path):
                for phrase in FORBIDDEN:
                    if phrase in text:
                        offenders.append(f"{path.name}:{lineno}「{phrase}」→ {text[:70]}")
        self.assertEqual(offenders, [],
                         "文案替客户下了漏洞结论；改成条件式（当…时 / 取决于…），"
                         "或明确写「本工具不验证利用」：\n" + "\n".join(offenders))

    def test_cors_reflect_impact_states_the_precondition(self):
        sys.path.insert(0, str(SRC))
        import actions  # noqa: E402

        impact = actions.ACTIONS["header.cors-reflect-origin"].impact
        self.assertIn("取决于", impact, "这条影响必须写出「取决于什么」，不能一句'都能读走'")
        self.assertIn("不验证", impact)

    def test_server_version_impact_keeps_caveat(self):
        sys.path.insert(0, str(SRC))
        import actions  # noqa: E402

        impact = actions.ACTIONS["header.server-version-leak"].impact
        self.assertIn("取决于", impact, "版本泄露的影响必须带「能否被利用取决于该版本」")


if __name__ == "__main__":
    unittest.main()
