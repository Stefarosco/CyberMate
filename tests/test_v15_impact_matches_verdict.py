"""档位与后果必须同源：说"可选加固"的行，不许同时写"造成越权读取"。

起因（V2 复核 A4）：`header.cache-on-sensitive` 的请求侧（info）降成 optional 之后，
impact 仍是「中间的共享缓存或下一个用户可能拿到这份内容，造成越权读取」——
同一行里两套话：档位说"非必须"，后果说"已经越权"。

判据写成**通用规则**而不是清单：任何 verdict==optional 的 finding，
impact 都不许出现"越权"这种既成事实的说法。这样以后新增规则掉进同一个坑也会红。
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CORPORA = ("data/real", "data/wire", "data/wire-tls")


def all_findings():
    out = []
    for name in CORPORA:
        proc = subprocess.run([sys.executable, "-m", "src.report", name, "--format", "json",
                               "--no-timestamp"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        out.extend(payload["findings"])
    return out


class TestImpactMatchesVerdict(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.findings = all_findings()

    def test_optional_rows_do_not_claim_confirmed_impact(self):
        offenders = [(f["rule_id"], f["input"], (f.get("impact") or "")[:40])
                     for f in self.findings
                     if f["verdict"] == "optional" and "越权" in (f.get("impact") or "")]
        self.assertEqual(offenders, [],
                         f"这些行档位是「可选加固」，impact 却写成既成事实：{offenders[:5]}")

    def test_cache_rule_keeps_strong_wording_when_it_is_still_actionable(self):
        """降档的只有证据不足那一档；证据自证的 low 行不许被顺手改软。"""
        strong = [f for f in self.findings
                  if f["rule_id"] == "header.cache-on-sensitive"
                  and f["verdict"] == "should-fix"]
        self.assertTrue(strong, "语料里没有 should-fix 的 cache-on-sensitive，前置条件不成立")
        for f in strong:
            self.assertIn("越权", f.get("impact") or "",
                          f"证据自证的行不该被改软：{f['input']}")


if __name__ == "__main__":
    unittest.main()
