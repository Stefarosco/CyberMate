"""档位语义：`info` 不许和 `must-fix` 同时出现。

今晚这一族问题已经出现过三次：
- `header.weak-csp` 在 info 档却写 should-fix（A3 降 optional）；
- `header.cache-on-sensitive` 请求侧同样（A4 降 optional）；
- `request.get-with-body` 是 info + **must-fix**（真实 HAR 里第一次命中才看见）。

前两次是"报告里自相矛盾"，第三次更硬：severity 说"提示"，verdict 说"现在就要动手"。
这条用例是**规则式**的：静态扫全部规则的 (severity, verdict) 组合，再加上三批语料 +
新抓的真实 HAR 的实际输出。以后新增规则掉进同一个坑会直接红，不用等我肉眼发现。
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import actions as ac      # noqa: E402
import analyzer as az     # noqa: E402

CORPORA = ("data/real", "data/wire", "data/wire-tls")
EXTRA = ("data/real-20261102/httpbin_form_post.har",)


def live_tiers():
    rows = []
    for name in CORPORA + EXTRA:
        proc = subprocess.run([sys.executable, "-m", "src.report", name, "--format", "json",
                               "--no-timestamp"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        rows.extend((f["rule_id"], f["severity"], f["verdict"]) for f in payload["findings"])
    return rows


class TestTierSemantics(unittest.TestCase):

    def test_no_rule_is_info_and_must_fix_statically(self):
        offenders = []
        for spec in az._RULE_SPECS:
            action = ac.ACTIONS.get(spec.rule_id)
            if action is not None and spec.severity == "info" and action.verdict == "must-fix":
                offenders.append((spec.rule_id, spec.severity, action.verdict))
        self.assertEqual(offenders, [],
                         f"这些规则声明『提示』却要求『立刻动手』：{offenders}")

    def test_no_live_finding_is_info_and_must_fix(self):
        offenders = [(r, s, v) for r, s, v in live_tiers() if s == "info" and v == "must-fix"]
        self.assertEqual(offenders, [], f"实际输出里出现 info+must-fix：{offenders[:5]}")

    def test_get_with_body_is_advisory(self):
        rule = ac.ACTIONS.get("request.get-with-body")
        self.assertIsNotNone(rule)
        self.assertEqual(rule.verdict, "optional",
                         "GET 带正文没有确定的泄露后果，应归『有空再修』而不是必须立刻改")


if __name__ == "__main__":
    unittest.main()
