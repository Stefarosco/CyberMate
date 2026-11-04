# -*- coding: utf-8 -*-
"""两维规则的机器守卫：`must-fix` 数字必须钉死，改回去要红。

为什么需要这条（V2 核到代码级）：`exit_code()` **只读 severity 与解析成败，从来不读 verdict**。
也就是说 must-fix 的条数只活在 JSON 与散文里——谁把 `cookie.missing-secure` 改回
`must-fix`，或者两维规则写错，**CI 全绿，客户看到的数字从 0 变 8 没人发现**。

判据（1.6.0，锚 cad86d1 现算）：
    real      190 = 0 / 90 / 97 / 3
    wire      418 = 0 / 211 / 207 / 0
    wire-tls  141 = 0 / 76 / 65 / 0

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
    "data/real": {"total": 190, "must-fix": 0, "should-fix": 90,
                  "optional": 97, "ignore": 3},
    "data/wire": {"total": 418, "must-fix": 0, "should-fix": 211,
                  "optional": 207, "ignore": 0},
    "data/wire-tls": {"total": 141, "must-fix": 0, "should-fix": 76,
                      "optional": 65, "ignore": 0},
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

        算式：real 90-79=11（8 条 missing-secure + 3 条 token）、wire 211-203=8、tls 76-73=3。
        """
        base_should = {"data/real": 79, "data/wire": 203, "data/wire-tls": 73}
        absorbed = 0
        for corpus, before in base_should.items():
            actual = counts(corpus)
            delta = actual["should-fix"] - before
            self.assertGreaterEqual(delta, 0, f"{corpus}: should-fix 不该减少")
            absorbed += delta
        self.assertEqual(absorbed, 22,
                         f"降档条数合计应为 22（11 + 8 + 3），实际 {absorbed}")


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


if __name__ == "__main__":
    unittest.main()
