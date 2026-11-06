"""混档排序必须按档位强弱，不许按名字母序。

回归背景（2026-11-06）：
`report._verdict_text()` 原来写
    sorted(counts.items(), key=lambda kv: (-kv[1], ac.VERDICT_RANK.get(kv[0], 9))
           if hasattr(ac, "VERDICT_RANK") else (-kv[1], kv[0]))
而 `src/actions.py` 里并没有 `VERDICT_RANK`（只有 `VERDICT_WEIGHT`），
`hasattr` 恒为假 → 永远走 `(-kv[1], kv[0])` 分支 → 同条数时按档位名字母序排：
    ignore < must-fix < optional < should-fix
这与档位强弱无关，且**程序不崩、原有用例全绿**，所以长期无人发现。
Pyright 一直报 `'VERDICT_RANK' is not a known attribute of module '..actions'`，
被当成"相对导入误报"忽略了 —— 那条诊断是对的。

本文件的断言全部是**行为级**：只给定 verdicts 字典，看输出顺序。
这样将来无论实现改成查表、枚举还是别的，判据都还成立。
"""

import unittest

from src import actions as ac
from src import report


def _row(verdicts):
    """造一条只够 _verdict_text 消费的最小 row。"""
    return {
        "verdicts": dict(verdicts),
        "verdict_representative": next(iter(verdicts), ""),
    }


def _order(text):
    """把 `"a 1 条 / b 2 条"` 还原成 ['a', 'b']。"""
    return [part.split(" ")[0] for part in text.split(" / ")]


class TestMixedVerdictOrderIsByRank(unittest.TestCase):
    def test_equal_counts_follow_rank_not_alphabet(self):
        """条数相同时，顺序必须是强弱序 —— 这一条能直接抓住 hasattr 兜底。

        字母序：ignore, must-fix, should-fix
        强弱序：must-fix, should-fix, ignore
        """
        text = report._verdict_text(_row({"ignore": 1, "must-fix": 1, "should-fix": 1}))
        self.assertEqual(_order(text), ["must-fix", "should-fix", "ignore"], text)

    def test_all_four_ranks_when_counts_equal(self):
        text = report._verdict_text(
            _row({"ignore": 1, "optional": 1, "should-fix": 1, "must-fix": 1})
        )
        self.assertEqual(
            _order(text), ["must-fix", "should-fix", "optional", "ignore"], text
        )

    def test_count_is_the_primary_key(self):
        """条数多的排前面，即使它档位更弱（这是既有语义，别在修排序时改掉）。"""
        text = report._verdict_text(_row({"should-fix": 3, "must-fix": 1}))
        self.assertEqual(_order(text), ["should-fix", "must-fix"], text)

    def test_two_way_tie_breaks_by_rank(self):
        text = report._verdict_text(_row({"optional": 2, "should-fix": 2}))
        self.assertEqual(_order(text), ["should-fix", "optional"], text)

    def test_single_verdict_stays_compact(self):
        """单档仍走"一个词"分支（不能被混档分支吞掉）。

        单档分支返回的是**显示名**（走 `actions.VERDICT_DISPLAY`），不是原始键：
        `should-fix` → 「尽快修」。
        """
        text = report._verdict_text(_row({"should-fix": 5}))
        self.assertNotIn(" / ", text)
        self.assertEqual(text, ac.VERDICT_DISPLAY["should-fix"])


class TestRankTableEdgeCases(unittest.TestCase):
    def test_unknown_verdict_sorts_last(self):
        """没在表里的档位值必须排最后，不许因为 KeyError 崩。"""
        text = report._verdict_text(_row({"should-fix": 1, "something-new": 1}))
        self.assertEqual(_order(text)[-1], "something-new", text)

    def test_actions_module_has_no_verdict_rank(self):
        """把"跑到别处找一个不存在的符号"这件事本身钉住。

        `actions` 提供的是 `VERDICT_WEIGHT`（3/2/1/0，越大越强）；
        `VERDICT_RANK`（0/1/2/3，越小越强）是 `report` 自己的表。
        两张表方向相反，谁把它们混用一次就会静默反向排序。
        """
        self.assertFalse(hasattr(ac, "VERDICT_RANK"))
        self.assertTrue(hasattr(ac, "VERDICT_WEIGHT"))
        # 方向确认：report 的 RANK 越小越急，actions 的 WEIGHT 越大越急
        self.assertLess(report.VERDICT_RANK["must-fix"], report.VERDICT_RANK["ignore"])
        self.assertGreater(ac.VERDICT_WEIGHT["must-fix"], ac.VERDICT_WEIGHT["ignore"])


if __name__ == "__main__":
    unittest.main()
