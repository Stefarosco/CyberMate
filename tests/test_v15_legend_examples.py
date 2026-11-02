"""severity 图例里举的例子，必须是语料里真实存在的那种组合。

起因：`info` 档的说明原来举的例子是「CSP 用通配来源时，收窄白名单很便宜」。
A3/A4 之后 CSP 类在 info 档已经降成 `optional`，这个例子就不再成立了——
图例举了一个"你永远不会在报告里看到"的情况，读的人反而会怀疑整张图例。

所以这里钉两条：
1. 图例里点名的规则，必须在真实语料里真的以该档位出现过；
2. 图例里不许再出现"已经被降档"的规则名（CSP），否则说明要么图例旧了、要么档位被改回去了。
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp  # noqa: E402

CORPORA = ("data/real", "data/wire", "data/wire-tls")


def corpus_pairs():
    """(rule_id, severity, verdict) 的集合，三批语料现算。"""
    pairs = set()
    for name in CORPORA:
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", name, "--format", "json", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-400:]
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        for f in payload["findings"]:
            pairs.add((f["rule_id"], f["severity"], f["verdict"]))
    return pairs


class TestSeverityLegendExamples(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pairs = corpus_pairs()
        cls.info_text = rp.SEVERITY_MEANING["info"]

    def test_info_example_rule_really_is_info_but_actionable(self):
        self.assertIn("Referrer-Policy", self.info_text,
                      "info 图例应点名 referrer-policy 这个真实存在的 info+should-fix")
        hits = [p for p in self.pairs
                if p[0] == "header.referrer-policy-unsafe" and p[1] == "info" and p[2] == "should-fix"]
        self.assertTrue(hits, f"图例说 referrer-policy 会以 info 进动手表，但三批语料里没有这种组合："
                              f"{sorted(x for x in self.pairs if x[0].startswith('header.referrer'))}")

    def test_legend_does_not_cite_rules_that_were_downgraded(self):
        self.assertNotIn("CSP", self.info_text,
                         "CSP 类在 info 档已降 optional（A3），图例不该再举它当「仍要动手」的例子；"
                         "若你确实恢复了旧档位，请连同这条用例一起改，并说明理由")
        csp_info = [p for p in self.pairs
                    if p[0] in ("header.weak-csp", "header.csp-wildcard-allowlist")
                    and p[1] == "info" and p[2] == "should-fix"]
        self.assertEqual(csp_info, [], f"A3 已把非脚本 CSP 的 info 降 optional，实际仍有：{csp_info}")


if __name__ == "__main__":
    unittest.main()
