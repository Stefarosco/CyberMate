# -*- coding: utf-8 -*-
"""must-fix 这一档必须**真的可达**，且它的证据必须是 E1（逐字可搜）。

V2 指出的结构性事实：34 条规则里静态 `must-fix` 只剩 4 条，
而这 4 条在三批 91 份语料上命中数全部为 0 —— 于是「0 条要立刻处理」不是实证结论，
而是"能说紧急的东西没被这批数据触发"。

这条用例用 `data/v16-mustfix/` 的两份受控样本证明两件事：
1. must-fix 档确实可达（不是一个永远显示 0 的计数器）；
2. must-fix 的证据是输入子串（E1）——「证据不能复核 ⇒ 不能要求立刻处理」。

样本是构造的，所以不进 `data/real`：那三批是对外样例与站点数字的来源。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "data" / "v16-mustfix"
EXPECTED_RULES = {
    "header.cors-reflect-origin",
    "request.cookie-over-http",
    "cookie.samesite-none-without-secure",
    "cookie.prefix-violation",
}


def _report():
    proc = subprocess.run(
        [sys.executable, "-m", "src.report", str(FIXTURES),
         "--no-timestamp", "--format", "json", "--no-coverage"],
        cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-300:]
    return json.loads(proc.stdout)


class TestMustFixIsReachable(unittest.TestCase):

    def test_fixtures_exist(self):
        self.assertTrue(FIXTURES.is_dir(), "缺少 data/v16-mustfix 受控样本目录")
        files = sorted(p.name for p in FIXTURES.glob("*.raw"))
        self.assertEqual(len(files), len(EXPECTED_RULES),
                         f"样本数与静态 must-fix 规则数必须一致：{files}")

    def test_must_fix_is_produced(self):
        payload = _report()
        must = [f for f in payload["findings"] if f["verdict"] == "must-fix"]
        self.assertTrue(must, "must-fix 档不可达——那一档就成了永远显示 0 的计数器")
        self.assertEqual({f["rule_id"] for f in must}, EXPECTED_RULES,
                         f"产生 must-fix 的规则变了：{sorted({f['rule_id'] for f in must})}")

    def test_must_fix_evidence_is_searchable_in_the_input(self):
        """E1：证据必须是输入文件的逐字子串（否则不许挂 must-fix）。"""
        payload = _report()
        corpus = {p.name: p.read_bytes() for p in FIXTURES.glob("*.raw")}
        for finding in payload["findings"]:
            if finding["verdict"] != "must-fix":
                continue
            needle = finding["evidence"].encode("utf-8")
            hits = [name for name, blob in corpus.items() if needle in blob]
            with self.subTest(rule=finding["rule_id"]):
                self.assertTrue(hits,
                                f"{finding['rule_id']} 的 must-fix 证据在输入里搜不到："
                                f"{finding['evidence']!r}")

    def test_every_static_must_fix_rule_is_covered(self):
        """4 条静态 must-fix 规则必须**每条**都有样本——少一条就是那个档位没被检验过。"""
        from src import actions as ac
        static_must = {rid for rid, action in ac.ACTIONS.items()
                       if action.verdict == "must-fix"}
        payload = _report()
        produced = {f["rule_id"] for f in payload["findings"]
                    if f["verdict"] == "must-fix"}
        self.assertEqual(static_must - produced, set(),
                         f"这些静态 must-fix 规则没有被任何样本触发：{sorted(static_must - produced)}")

    def test_must_fix_is_not_the_majority(self):
        """must-fix 只能给"证据够"的那几条，不许整批抬上去。"""
        payload = _report()
        total = len(payload["findings"])
        must = sum(1 for f in payload["findings"] if f["verdict"] == "must-fix")
        self.assertLess(must, total / 2,
                        f"must-fix {must}/{total}：档位失去区分度")


if __name__ == "__main__":
    unittest.main()
