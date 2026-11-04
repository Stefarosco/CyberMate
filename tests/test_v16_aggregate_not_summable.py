# -*- coding: utf-8 -*-
"""聚合行不许再有可被误当计数相加的 `verdict` 字段。

V2 抓的陷阱：`aggregates[].verdict` 是**组内代表值**（条数最多的那一档），
不是分桶计数。下游最直觉的写法 `sum(a["verdict"] for a in aggregates)` 会算出"组数"，
而**总数仍然自洽**（55 组 = 55 条），任何"总数对不对"的检查都抓不到 —— 静默错分桶。

修法选 C（改名）而不是 B（删字段）：保留信息，但让误用变成 KeyError 而不是错数。
聚合行一律叫 `verdict_representative`，分桶一律用 `verdicts`。
"""
from __future__ import annotations

import collections
import json
import pathlib
import subprocess
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
CORPORA = ("data/real", "data/wire", "data/wire-tls")


def _report(corpus):
    proc = subprocess.run(
        [sys.executable, "-m", "src.report", corpus,
         "--no-timestamp", "--format", "json", "--no-coverage"],
        cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-300:]
    return json.loads(proc.stdout)


class TestAggregatesAreNotSummable(unittest.TestCase):

    def test_no_verdict_key_in_aggregates(self):
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                rows = _report(corpus)["aggregates"]
                self.assertTrue(rows, f"{corpus}: 聚合行不该为空")
                for row in rows:
                    self.assertNotIn("verdict", row,
                                     f"{corpus}: 聚合行又出现了可加错的 verdict 字段：{row}")
                    self.assertIn("verdict_representative", row)
                    self.assertIn("verdicts", row)

    def test_no_verdict_key_in_top_actions(self):
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                payload = _report(corpus)
                for row in payload.get("top_actions") or []:
                    self.assertNotIn("verdict", row,
                                     f"{corpus}: top_actions 也必须用 verdict_representative")

    def test_sum_of_verdicts_equals_per_finding_counts(self):
        """真正的分桶只能由 verdicts 相加得到——这条同时抓"聚合吞数据"。"""
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                payload = _report(corpus)
                per = collections.Counter(f["verdict"] for f in payload["findings"])
                summed = collections.Counter()
                for row in payload["aggregates"]:
                    for verdict, n in (row.get("verdicts") or {}).items():
                        summed[verdict] += n
                self.assertEqual(dict(summed), dict(per),
                                 f"{corpus}: verdicts 相加 {dict(summed)} != 逐条 {dict(per)}")
                self.assertEqual(sum(summed.values()), len(payload["findings"]))
                self.assertEqual(sum(row["count"] for row in payload["aggregates"]),
                                 len(payload["findings"]))

    def test_representative_is_the_largest_bucket(self):
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                for row in _report(corpus)["aggregates"]:
                    counts = row.get("verdicts") or {}
                    if not counts:
                        continue
                    best = max(counts.values())
                    self.assertEqual(counts[row["verdict_representative"]], best,
                                     f"{corpus}/{row['rule_id']}/{row['target']}: "
                                     f"代表值不是条数最多的那一档：{counts}")


if __name__ == "__main__":
    unittest.main()
