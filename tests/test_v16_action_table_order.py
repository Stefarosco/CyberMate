"""行动表（"现在就要动手"）必须与**输入文件顺序**无关。

这条守的是一个真实缺陷（2026-11-05 发现）
------------------------------------------
`decision_blocks()` 判"某条规则要不要进动手表"时，取的是**该规则命中的第一条**
finding 的档位。而 `top_actions()` 早已按"组内最高档"算好了代表值。
两者不一致的后果：

    同一条 `cookie.missing-httponly`，语料里有 17 条 should-fix + 3 条 ignore
    （那 3 条是 CSRF token cookie：加 HttpOnly 会让前端读不到 token，必须判 ignore）
    若"第一条"恰好是 ignore → **整条规则（含那 17 条）从动手表里消失**

实测（同一份 25 份语料，只把输入文件顺序倒过来）：

    正序 → 前三条 [samesite 13, secure 12, cache-on-sensitive 3]（httponly 消失）
    倒序 → 前三条 [httponly 17, samesite 13, secure 12]

也就是"报告的动手清单取决于文件名排序"。这是绝不能有的性质：
同一批抓包换个命令行写法（`*.raw` 排在 `*.har` 前或后）就会得到不同的行动建议，
而读者无从知道。

判据
----
1. 前置：语料里确实存在"同规则多种档位"的形态（否则本文件是空过）。
2. 正序与倒序得到的动手表**逐项相同**（规则名与计数）。
3. 那条混档规则在两种顺序下都必须出现。

为什么不断言具体条数
------------------
语料会变，写死 17 会随语料一改就假红。断言只锁**不变性**（顺序无关），
条数由现算得出并互相比较。
"""

import datetime
import pathlib
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src import actions as ac  # noqa: E402
from src import analyzer as az  # noqa: E402
from src import loader  # noqa: E402
from src import report as rp  # noqa: E402

AS_OF = datetime.datetime(2026, 11, 2, 12, 0, 0)
MIXED_RULE = "cookie.missing-httponly"       # 已知混档规则（混档形态本身在第 1 条断言里验证）


def _corpus_paths():
    real = PROJECT_ROOT / "data" / "real"
    return (sorted(real.glob("*.raw"))
            + sorted(real.glob("*.curl"))
            + sorted(real.glob("*.har")))


def _verdict(finding):
    action = ac.effective_action(finding)
    return action.verdict if action else "optional"


class TestActionTableOrderIndependence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.paths = _corpus_paths()
        # 走 CLI 同一条收集路径（`collect_results`），不要自己拼 —— 否则测的是
        # 一个和产品不同的对象（`az.analyze` 返回 AnalysisReport，没有 `.ok`，
        # 而 decision_blocks 要的是 InputResult）。
        cls.results, _roots = rp.collect_results([str(p) for p in cls.paths])
        cls.meta = {"summary": {"ok": sum(1 for r in cls.results if r.ok),
                                "failed": sum(1 for r in cls.results if not r.ok)}}

    def _table(self, results):
        """(规则, 计数) 序列——只比这两项，文案与措辞不参与比较。"""
        blocks = rp.decision_blocks(list(results), self.meta)
        return [(e["rule_id"], e["count"]) for e in blocks["top"]]

    # ── 1. 前置：混档形态真的存在 ──────────────────────────────────────
    def test_precondition_corpus_has_mixed_verdicts(self):
        """没有这一条，后面两条可能在"该规则根本不存在"时也通过。"""
        hits = [f for r in self.results for f in r.findings if f.rule_id == MIXED_RULE]
        self.assertGreater(len(hits), 0, f"语料里没有 {MIXED_RULE}，本文件的判据会空过")
        verdicts = {_verdict(f) for f in hits}
        self.assertIn("should-fix", verdicts)
        self.assertIn("ignore", verdicts,
                      f"{MIXED_RULE} 已不再混档 —— 本文件的场景消失了，"
                      "请换一条混档规则或删掉本文件（别让它变成空过）")

    # ── 2. 顺序无关 ───────────────────────────────────────────────────
    def test_action_table_is_independent_of_input_order(self):
        forward = self._table(self.results)
        backward = self._table(reversed(self.results))
        self.assertEqual(
            forward, backward,
            "同一份语料、只把输入顺序倒过来，动手表就变了 —— "
            "报告的行动清单取决于文件名排序，读者无法复现")

    # ── 3. 混档规则不许被"第一条"决定生死 ─────────────────────────────
    def test_mixed_rule_present_in_both_orders(self):
        self.assertIn(MIXED_RULE, [r for r, _ in self._table(self.results)])
        self.assertIn(MIXED_RULE, [r for r, _ in self._table(reversed(self.results))])

    # ── 4. 动手表里的计数必须只算动手档 ───────────────────────────────
    def test_counts_exclude_ignore_findings(self):
        """组内计数值必须等于 should-fix/must-fix 的条数，不含 ignore/optional。"""
        blocks = rp.decision_blocks(list(self.results), self.meta)
        by_rule = {}
        for r in self.results:
            for f in r.findings:
                v = _verdict(f)
                if v in ("must-fix", "should-fix"):
                    by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        for entry in blocks["top"]:
            self.assertEqual(
                entry["count"], by_rule.get(entry["rule_id"]),
                f"{entry['rule_id']} 的计数把非动手档也算进去了")


if __name__ == "__main__":
    unittest.main()
