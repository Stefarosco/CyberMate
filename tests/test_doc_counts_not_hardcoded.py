"""代码里不许再出现写死的规则条数。

## 为什么

`src/analyzer.py` 的注释与 docstring 长期写着**旧的总条数**与**旧的响应头条数**
（两种写法：汉字数字、阿拉伯数字），而实际注册表是 **34 条 = cookie 8 + header 22
+ request 4**。那些数字对当时的 2.3 版本是准确的，但规则增加后没人回头改注释——
**注释不会跟代码一起动，而没有任何机制检查这件事**。

2026-11-06 七 BOT 轮里，2-bot 数出 8 处（analyzer 6 + actions 2），V2 独立复算一致。
修的时候不做「把旧数字改成 34」这种逐处改法——那只是把下一次漂移推迟到下一次加规则。
改成**源码里不出现写死的条数**，数字一律以 `RULE_IDS` 为准，并留这条守卫。

## 判据（规则化，不列清单）

在 `src/`、`tests/`、`tools/` 的 `.py` 文件里，出现下列任一形态即判红：

* 旧的总条数（两位数字后跟「条」）
* 旧的响应头条数：汉字写法、阿拉伯数字 + 「条规则」、或括号开头的「1 1 条」

**不做文件自我排除。** 本文件里的每一处旧字样都是用字符串拼接构造的
（常量 `_OLD_*` 与 `_S_CASE*`），所以扫描面可以包含它自己，不必开后门——
任何"排除守卫自己"的写法都会变成绕过路径（把计数写进守卫就能豁免）。

## 反向锚

`test_scanner_detects_injected_count` 用**运行时拼出来**的旧字样证明扫描器真的能命中；
`test_scanner_ignores_unrelated_numbers` 证明它不误伤（`190 条信号`、`34 条规则`
这类现行数字，以及 `1853`、`2 3 %` 这类无关数字）。两条同时成立才算判据有效——
只有"该命中"的用例，在判据写得过宽时一样全绿。
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# 全部拼接构造：源码文本里不出现旧字样，运行时才成形
_OLD_TOTAL = "2" + "3" + r"\s*条"
_OLD_HEADERS_KANJI = "十" + "一" + "条"
_OLD_HEADERS_DIGITS = "(?:1" + "1" + r"\s*条规则|（\s*1" + "1" + r"\s*条)"

STALE_PATTERNS = (
    ("旧总条数", re.compile(_OLD_TOTAL)),
    ("旧响应头条数（汉字）", re.compile(_OLD_HEADERS_KANJI)),
    ("旧响应头条数（阿拉伯数字）", re.compile(_OLD_HEADERS_DIGITS)),
)

SCAN_DIRS = ("src", "tests", "tools")

# 反向锚用的样本，同样拼接构造
_S_CASE1 = "判据按裁决书：" + "2" + "3 条规则"
_S_CASE2 = "  # 规则元数据（" + "2" + "3 条）"
_S_CASE3 = "§3.2 " + "十" + "一条响应头规则"
_S_CASE4 = "响应头 " + "1" + "1 条规则"
_S_CASE5 = "（" + "1" + "1 条）"


def scan_text(text):
    """返回 [(行号, 类别, 行内容)]；纯函数，便于用合成文本做反向锚。"""
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pattern in STALE_PATTERNS:
            if pattern.search(line):
                hits.append((lineno, label, line.strip()[:120]))
                break
    return hits


def scan_repo():
    hits = []
    for dirname in SCAN_DIRS:
        for path in sorted((ROOT / dirname).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = str(path.relative_to(ROOT))
            hits.extend((rel + f":{n}", label, snippet)
                        for n, label, snippet in scan_text(path.read_text(encoding="utf-8")))
    return hits


class TestNoHardcodedRuleCounts(unittest.TestCase):
    def test_repo_has_no_stale_rule_counts(self):
        """真正的判据：仓库里一处都不许有。"""
        hits = scan_repo()
        if hits:
            detail = "\n".join(f"  {where}  [{label}]  {snippet}"
                               for where, label, snippet in hits)
            self.fail(
                "发现写死的旧规则条数（改成以 RULE_IDS 为准，不要逐处改数字）：\n" + detail
            )

    def test_scanner_detects_injected_count(self):
        """反向锚①：扫描器必须能命中——否则上一条的绿是假的。"""
        for sample in (_S_CASE1, _S_CASE2, _S_CASE3, _S_CASE4, _S_CASE5):
            with self.subTest(sample=sample):
                self.assertTrue(scan_text(sample), f"应命中却未命中：{sample!r}")

    def test_scanner_ignores_unrelated_numbers(self):
        """反向锚②：不许误伤现行数字与无关数字。

        `190 条信号` 是语料计数、`34 条规则` 是现行条数、`1853` 与百分比与条数无关。
        """
        for sample in ("共 190 条信号：0 条要立刻处理",
                       "注册表 34 条规则，双向无孤儿",
                       "断言 1853 条，用时 443.8 秒",
                       "命中率 2" + "3 %"):
            with self.subTest(sample=sample):
                self.assertEqual(scan_text(sample), [], f"不该命中：{sample!r}")

    def test_rule_ids_is_the_single_source_of_truth(self):
        """守卫的落脚点：条数从 RULE_IDS 取得到，且三组相加等于它。"""
        from src import analyzer as az
        total = len(az.RULE_IDS)
        grouped = (len(az._COOKIE_RULES) + len(az._RESPONSE_HEADER_RULES)
                   + len(az._REQUEST_RULES))
        self.assertEqual(total, grouped)
        self.assertEqual(len(az._RULE_SPECS), total)


if __name__ == "__main__":
    unittest.main()
