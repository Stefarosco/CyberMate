"""批次06 / 5BOT-3：对外文案的「成对性」守卫。

为什么要有这一件
----------------
`request.sensitive-param-in-url` 的 `how` 曾经是一句断掉的话：

    （Cookie / `Authorization: Bearer *** 只保留业务参数

左括号 `（` 与反引号 `` ` `` 都没闭合。这句原样进了 `docs/样例报告.md` 的对外表格，
客户看到的是一个断掉的句子。只修那一处不够——写它的人会再犯，改它的人也会再犯。
所以把「成对性」做成结构性判据，而不是靠一次人工通读。

判据
----
对 `src/actions.py` 里每个**逻辑字符串**检查四项：

  ① 全角括号 `（` `）` 成对
  ② 半角括号 `(` `)` 成对
  ③ 反引号 `` ` `` 出现次数为偶数
  ④ 直角引号 `「` `」` 成对

「逻辑字符串」= 编译器实际拼接后的值：

- 相邻字面量的隐式拼接 → 解析器已折成一个 `Constant`，无需特殊处理；
- **f-string 必须先拼接再判**：`f"（另有 {n} 份失败）"` 在 AST 里是两个 `Constant`
  （`"（另有 "` 与 `" 份失败）"`），逐片段判会得到「只有左括号」「只有右括号」两条**假红**。
  第一版就踩了这个（见 `test_fstring_parts_not_split`），所以这里显式合并。

反向锚
------
把任意一个右括号删掉 → `test_actions_strings_paired` 必须变红。
实测方式：`ACTIONS_PY=<副本路径> python -B -m unittest tests.test_actions_text_pairs`
（用环境变量指到副本，避免为了演示而改主树文件）。判据本身另有五条自检。
"""

import ast
import os
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
# 可用环境变量指向副本：反向锚要在「被改坏的同一份内容」上跑，而不是在主树里改来改去
ACTIONS = Path(os.environ.get("ACTIONS_PY") or (PROJECT_ROOT / "src" / "actions.py"))

PAIRS = (
    ("（", "）", "全角括号"),
    ("(", ")", "半角括号"),
    ("「", "」", "直角引号"),
)


def _logical_strings(tree):
    """产出 (行号, 逻辑字符串)。f-string 的片段先拼接，不单独判。"""
    fstring_parts = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.Constant):
                    fstring_parts.add(id(part))
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            buf = []
            for part in node.values:
                if isinstance(part, ast.Constant):
                    buf.append(str(part.value))
                else:
                    buf.append("X")     # FormattedValue 占位：只关心括号与反引号
            yield node.lineno, "".join(buf)
        elif (isinstance(node, ast.Constant)
              and isinstance(node.value, str)
              and id(node) not in fstring_parts):
            yield node.lineno, node.value


def unpaired(text):
    """返回不成对项的描述列表；空列表 = 成对。

    用 `str.count()` 数**出现次数**——`grep -c` 数的是行数，
    一行里出现两次会被记成 1，这类量词错误今晚已经栽过。
    """
    bad = []
    for left, right, name in PAIRS:
        n_l, n_r = text.count(left), text.count(right)
        if n_l != n_r:
            bad.append(f"{name} {left}={n_l} {right}={n_r}")
    n_tick = text.count("`")
    if n_tick % 2:
        bad.append(f"反引号 {n_tick} 个（奇数）")
    return bad


def scan(path):
    """扫描文件里所有逻辑字符串，返回 [(行号, 问题列表, 原文片段), ...]。"""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    out = []
    for lineno, text in _logical_strings(tree):
        bad = unpaired(text)
        if bad:
            out.append((lineno, bad, text[:90].replace("\n", " ")))
    return out


class TestActionsTextPairs(unittest.TestCase):
    def test_actions_strings_paired(self):
        """src/actions.py 的每一条对外文案括号/反引号都必须成对。"""
        offenders = scan(ACTIONS)
        detail = "\n".join(f"  L{ln}: {bad} ｜ {s!r}" for ln, bad, s in offenders)
        self.assertEqual(
            offenders, [],
            f"{ACTIONS} 有 {len(offenders)} 处不成对（对外文案会原样进报告）：\n{detail}",
        )

    # ---------------- 判据自检：四种括号/引号 + f-string 拼接 ----------------

    def test_checker_catches_unclosed_fullwidth(self):
        self.assertTrue(unpaired("（未闭合"))
        self.assertTrue(unpaired("未闭合）"))

    def test_checker_catches_unclosed_halfwidth(self):
        self.assertTrue(unpaired("grep -oE '(sid|token"))
        self.assertFalse(unpaired("grep -oE '(sid|token)=[^&]*'"))

    def test_checker_catches_odd_backtick(self):
        self.assertTrue(unpaired("`Authorization: Bearer ***"))
        self.assertFalse(unpaired("`Authorization: Bearer ***`"))

    def test_checker_catches_unclosed_corner_quote(self):
        self.assertTrue(unpaired("「参数名与值形态像凭据"))
        self.assertFalse(unpaired("「参数名与值形态像凭据」"))

    def test_fstring_parts_not_split(self):
        """f-string 的片段必须合起来判：分开判会把正确的句子报成两条假红。"""
        tree = ast.parse('x = f"（另有 {n} 份读取失败，未计入上面的数字）"')
        self.assertEqual([t for _, t in _logical_strings(tree)], ["（另有 X 份读取失败，未计入上面的数字）"])
        self.assertEqual(scan_logical(tree), [])

    def test_fstring_still_caught_when_broken(self):
        """合并判不能变成「看不见」：f-string 里真的缺右括号仍要红。"""
        tree = ast.parse('x = f"（另有 {n} 份读取失败"')
        self.assertTrue(scan_logical(tree))


def scan_logical(tree):
    """对已解析的 AST 做与 `scan()` 相同的判断（自检用，不读文件）。"""
    out = []
    for lineno, text in _logical_strings(tree):
        bad = unpaired(text)
        if bad:
            out.append((lineno, bad, text[:90]))
    return out


if __name__ == "__main__":
    unittest.main(verbosity=2)
