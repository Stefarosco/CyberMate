# -*- coding: utf-8 -*-
"""两维规则的机器守卫：`must-fix` 数字必须钉死，改回去要红。

为什么需要这条（V2 核到代码级）：`exit_code()` **只读 severity 与解析成败，从来不读 verdict**。
也就是说 must-fix 的条数只活在 JSON 与散文里——谁把 `cookie.missing-secure` 改回
`must-fix`，或者两维规则写错，**CI 全绿，客户看到的数字从 0 变 8 没人发现**。

判据（1.6.0 P0-2 后现算）：
    real      190 = 0 / 84 / 103 / 3
    wire      418 = 0 / 210 / 208 / 0
    wire-tls  141 = 0 / 75 / 66 / 0

同时必须断 should-fix —— 只断 `must == 0`，把那 22 条删掉也能过，那是最坏的一种"通过"。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]

EXPECTED = {
    # 1.6.0 P0-2（统计类 cookie 的 httponly 降 optional）后：
    #   real     should 90→84，optional 97→103（−6 = _ga 2 + kndctr_ 2 + _zap 2）
    #   wire     should 211→210，optional 207→208（−1 = _ga 1）
    #   wire-tls should 76→75，optional 65→66（−1 = _ga 1）
    # total ×四档相加必须仍等于 190 / 418 / 141 —— 降档只搬家，不删条。
    "data/real": {"total": 190, "must-fix": 0, "should-fix": 84,
                  "optional": 103, "ignore": 3},
    "data/wire": {"total": 418, "must-fix": 0, "should-fix": 210,
                  "optional": 208, "ignore": 0},
    "data/wire-tls": {"total": 141, "must-fix": 0, "should-fix": 75,
                      "optional": 66, "ignore": 0},
}


def counts(corpus: str) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "src.report", corpus,
         "--no-timestamp", "--format", "json", "--no-coverage"],
        cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, f"{corpus}: {proc.stderr[-300:]}"
    data = json.loads(proc.stdout)
    out = {"total": len(data["findings"])}
    for finding in data["findings"]:
        out[finding["verdict"]] = out.get(finding["verdict"], 0) + 1
    for key in ("must-fix", "should-fix", "optional", "ignore"):
        out.setdefault(key, 0)
    return out


class TestMustFixRequiresTwoDimensions(unittest.TestCase):
    """must-fix = ①暴露面由证据确证 ∩ ②受影响对象已确证。三批语料一条都不满足。"""

    def test_counts_per_corpus(self):
        for corpus, expected in EXPECTED.items():
            with self.subTest(corpus=corpus):
                actual = counts(corpus)
                self.assertEqual(actual, expected,
                                 f"{corpus} 档位分布变了：{actual} != {expected}")

    def test_should_fix_absorbed_the_downgrades(self):
        """降档不是删除：must-fix 少掉的条数必须出现在 should-fix 里。

        算式：real 90-79=11（8 条 missing-secure + 3 条 token）、wire 211-203=8、tls 76-73=3，合计 22。

        1.6.0 P0-2（统计类 cookie 的 httponly 降 optional）之后，这 22 条里有 8 条又往外走了一步：
        real 6（`_ga` 2 + `kndctr_` 2 + `_zap` 2）+ wire 1 + wire-tls 1 → **22 − 8 = 14**。
        所以本用例断的是"**仍然留在** should-fix 里那 14 条"，不是"总数永远是 22"。

        另外补一条守恒：三档相加必须等于 total。降档只许搬家，不许把条数搬丢 ——
        这条断言比"should-fix 涨了"更根本，因为后者在"连续两次降档"时会打架。
        """
        base_should = {"data/real": 79, "data/wire": 203, "data/wire-tls": 73}
        absorbed = 0
        for corpus, before in base_should.items():
            actual = counts(corpus)
            delta = actual["should-fix"] - before
            self.assertGreaterEqual(delta, 0, f"{corpus}: should-fix 不该减少")
            absorbed += delta
            self.assertEqual(
                actual["should-fix"] + actual["optional"] + actual["ignore"],
                actual["total"], f"{corpus}: 三档相加 != total（降档把条数搬丢了）")
        self.assertEqual(absorbed, 14,
                         f"P0-2 后仍留在 should-fix 的增量应为 14（22 − 8），实际 {absorbed}")


class TestZeroMustFixIsExplained(unittest.TestCase):
    """数字对还不够——读者不能被"0 条要立刻处理"误导。"""

    def test_headline_explains_zero(self):
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", "data/real",
             "--no-timestamp", "--no-coverage"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        line = [ln for ln in proc.stdout.splitlines() if "条信号" in ln][0]
        self.assertIn("0 条要立刻处理", line)
        self.assertIn("不代表站点安全", line,
                      "must=0 时必须说明「这不代表站点安全」")
        self.assertIn("①", line)
        self.assertIn("②", line)


class TestSingleVerdictSource(unittest.TestCase):
    """一条规则只许有一个档位来源。

    V2 抓到 A2 分支（`missing-secure` + 分析类名字 → replace(verdict="should-fix")）：
    基档降到 should-fix 之后它变成空转，却仍然替换一次文案——这是"一条规则两个档位来源"的
    第四例。删掉它之后必须有用例拦住"下一个按名字降档又写在别处"。
    """

    class _F:
        def __init__(self, rule_id, evidence, severity="low"):
            self.rule_id = rule_id
            self.evidence = evidence
            self.severity = severity
            self.header = "Set-Cookie"
            self.where = "response"
            self.transaction = ""

    def test_missing_secure_verdict_is_name_independent(self):
        from src import actions
        base = actions.ACTIONS["cookie.missing-secure"].verdict
        for evidence in ("Set-Cookie: _ga=1; Max-Age=99999999",
                         "Set-Cookie: sid=1",
                         "Set-Cookie: locale=zh-CN",
                         "Set-Cookie: _hjid=1"):
            with self.subTest(evidence=evidence):
                action = actions.effective_action(
                    self._F("cookie.missing-secure", evidence))
                self.assertEqual(action.verdict, base,
                                 f"{evidence} 的档位被名字改写了：{action.verdict} != {base}")

    def test_no_second_replace_branch_for_missing_secure(self):
        """源码级反向锚：`effective_action` 里不许再出现针对该规则的 verdict 改写。

        判据要跨行：真实的写法是
            if finding.rule_id == "cookie.missing-secure":
                return replace(action, verdict="should-fix")
        —— 只查"同一行同时出现"会漏（第一版就是这样，变异重加分支仍然绿）。
        所以先把注释行去掉，再允许中间隔一行。
        """
        import inspect
        import re
        from src import actions
        source = inspect.getsource(actions.effective_action)
        code = "\n".join(line for line in source.splitlines()
                         if not line.strip().startswith("#"))
        hits = re.findall(r'cookie\.missing-secure[^\n]*\n\s*(?:[^\n]*\n)?\s*[^\n]*verdict=',
                          code)
        self.assertEqual(hits, [], f"又出现了第二处档位改写：{hits}")


class TestInvariantIsDocumentedAsZeroCoverage(unittest.TestCase):
    """「must-fix 只在 E1/E2」这条现在是**空过**：三批语料一条 must-fix 都没有。

    空过不是验证过。文档里必须写明这一点，否则下一个人会把它当已验证的不变量。
    """

    def test_doc_admits_zero_coverage(self):
        doc = (PROJECT_ROOT / "docs" / "1.6-口径总闸.md").read_text(encoding="utf-8")
        self.assertIn("零覆盖", doc, "口径总闸里必须写明这条不变量当前零覆盖")
        self.assertIn("空过不是验证过", doc)
        self.assertIn("E1", doc)


if __name__ == "__main__":
    unittest.main()
