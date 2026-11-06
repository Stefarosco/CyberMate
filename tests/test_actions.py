"""行动建议层测试（阶段 2.4.1-M2）。

重点不是"跑通"，而是三条硬要求：

1. **规则一条不许缺**（与 `analyzer.RULE_SPECS` 对账，双向；条数以 `RULE_IDS` 为准，不写死）；
2. `how` 必须给到具体头名/属性名 + 目标值，`verify` 必须可直接照抄执行，
   `impact` 说的是"会怎样"而不是"存在风险"；
3. M1 的排序与合并：按影响而不是按 rule_id 字母序，同一规则的多条命中合并计数。
"""

import re
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import actions as ac         # noqa: E402
import analyzer as az        # noqa: E402
import http_parser as hp     # noqa: E402

LT = "\r\n"

# `how` 里必须出现的"具体东西"：头名 / 属性名 / 目标值
CONCRETE_HINTS = (
    "httponly", "secure", "samesite", "domain", "max-age", "expires",
    "strict-transport-security", "x-content-type-options", "x-frame-options",
    "content-security-policy", "access-control-allow-origin",
    "access-control-allow-credentials", "referrer-policy", "cache-control",
    "authorization", "post", "https", "nonce", "frame-ancestors", "server",
    "x-powered-by", "pragma", "400",
    "x-xss-protection", "permissions-policy",   # 2.6 新增规则
    "cross-origin-opener-policy", "cross-origin-embedder-policy",  # 2.7
    "connection", "transfer-encoding", "keep-alive",  # v1.5 h2 连接专属头
    "cross-origin-resource-policy", "x-permitted-cross-domain-policies",
)


class TestCoverage(unittest.TestCase):
    """M2 硬要求：对账全部规则，一条不许缺（条数不写死）。"""

    def test_no_missing_rule(self):
        self.assertEqual(ac.missing_rule_ids(), [],
                         f"这些规则没有处置建议：{ac.missing_rule_ids()}")

    def test_no_extra_rule(self):
        self.assertEqual(ac.extra_rule_ids(), [],
                         f"这些建议对应不到任何规则：{ac.extra_rule_ids()}")

    def test_exactly_32_actions(self):
        self.assertEqual(len(ac.ACTIONS), 34)
        self.assertEqual(len(az.RULE_IDS), 34)

    def test_every_rule_id_resolvable(self):
        for rule_id in az.RULE_IDS:
            with self.subTest(rule_id=rule_id):
                self.assertIsNotNone(ac.action_for(rule_id))

    def test_unknown_rule_returns_none(self):
        self.assertIsNone(ac.action_for("cookie.parse-error"))


class TestActionQuality(unittest.TestCase):
    """M2 硬要求：how 具体、verify 可执行、impact 说后果。"""

    def test_verdict_is_known(self):
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                self.assertIn(action.verdict, ac.VERDICTS)

    def test_who_is_known(self):
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                self.assertIn(action.who, ac.WHO_ORDER)

    def test_how_mentions_concrete_header_or_property(self):
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                lowered = action.how.lower()
                self.assertTrue(
                    any(hint in lowered for hint in CONCRETE_HINTS),
                    f"{rule_id} 的 how 没有具体头名/属性名：{action.how}",
                )

    def test_how_is_not_vague(self):
        banned = ("建议加固", "注意安全", "加强", "看情况", "酌情")
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                for word in banned:
                    self.assertNotIn(word, action.how)

    def test_verify_is_runnable_command(self):
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                self.assertTrue(
                    re.search(r"\b(curl|grep|head|sort|uniq)\b", action.verify),
                    f"{rule_id} 的 verify 不是可执行命令：{action.verify}",
                )

    def test_impact_describes_consequence(self):
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                self.assertNotIn("存在风险", action.impact)
                self.assertGreaterEqual(len(action.impact), 12)

    def test_empty_fields_rejected(self):
        with self.assertRaises(ValueError):
            ac.Action(verdict="must-fix", who="后端", how=" ", verify="x", impact="y")

    def test_unknown_verdict_rejected(self):
        with self.assertRaises(ValueError):
            ac.Action(verdict="urgent", who="后端", how="x", verify="y", impact="z")


class TestSorting(unittest.TestCase):
    """M1：按影响排序，不是按 rule_id 字母序。"""

    def test_must_fix_sorts_before_should_fix(self):
        ordered = sorted(ac.ACTIONS, key=ac.sort_key)
        verdicts = [ac.ACTIONS[rule_id].verdict for rule_id in ordered]
        ranks = [ac.VERDICT_WEIGHT[v] for v in verdicts]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_sort_is_not_alphabetical(self):
        ordered = sorted(ac.ACTIONS, key=ac.sort_key)
        self.assertNotEqual(ordered, sorted(ac.ACTIONS))

    def test_actionable_only_must_and_should(self):
        for rule_id, action in ac.ACTIONS.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(ac.actionable(rule_id),
                                 action.verdict in ("must-fix", "should-fix"))


def document(resp_headers=(), resp_body=""):
    request = "GET /x HTTP/1.1" + LT + "Host: a.example"
    response = "HTTP/1.1 200 OK"
    for name, value in resp_headers:
        response += LT + f"{name}: {value}"
    text = (
        f"{hp.REQUEST_MARKER}{LT}{request}{LT}{LT}"
        f"{hp.RESPONSE_MARKER}{LT}{response}{LT}{LT}{resp_body}"
    )
    return text.encode("latin-1")


def analyze(doc, **kwargs):
    return az.analyze(hp.parse_http_bytes(doc, encoding="latin-1",
                                          strict_markers=False,
                                          lenient_body=True), **kwargs)


class TestTopActions(unittest.TestCase):

    def findings(self):
        return analyze(document(resp_headers=[
            ("Server", "nginx/1.2.3"),
            ("Access-Control-Allow-Origin", "https://evil.example"),
            ("Access-Control-Allow-Credentials", "true"),
        ], resp_body="")).findings

    def test_only_actionable_included(self):
        for entry in ac.top_actions(self.findings()):
            self.assertEqual(ac.actionable(entry["rule_id"]), True,
                             entry["rule_id"])

    def test_limit_respected(self):
        entries = ac.top_actions(self.findings(), limit=1)
        self.assertLessEqual(len(entries), 1)

    def test_counts_merged(self):
        entries = {entry["rule_id"]: entry for entry in ac.top_actions(self.findings())}
        for entry in entries.values():
            self.assertGreaterEqual(entry["count"], 1)

    def test_entry_has_all_action_fields(self):
        for entry in ac.top_actions(self.findings()):
            for field in ("verdict_representative", "who", "how", "verify", "impact",
                          "count", "rule_id", "evidence"):
                self.assertIn(field, entry)
            # 1.6.0：聚合行的档位一律叫 verdict_representative（组内代表值，不可相加）
            self.assertNotIn("verdict", entry, "聚合行不许再有可加错的 verdict 字段")

    def test_sorted_by_impact(self):
        entries = ac.top_actions(self.findings())
        ranks = [ac.VERDICT_WEIGHT[entry["verdict_representative"]] for entry in entries]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_empty_findings_gives_empty_list(self):
        self.assertEqual(ac.top_actions([]), [])


class TestSummaryAndGroups(unittest.TestCase):

    def test_summary_mentions_inputs_and_total(self):
        findings = analyze(document(resp_headers=[("Server", "nginx/1.2.3")])).findings
        line = ac.summary_line(findings, inputs=3)
        self.assertIn("3 份报文", line)
        self.assertIn(str(len(findings)), line)

    def test_summary_for_clean_input(self):
        self.assertIn("没有发现信号", ac.summary_line([], inputs=2))

    def test_groups_cover_all_verdicts(self):
        groups = ac.group_findings([])
        self.assertEqual(set(groups), set(ac.VERDICTS))

    def test_ignorable_excludes_actionable(self):
        findings = analyze(document(resp_headers=[("Server", "nginx/1.2.3")])).findings
        for finding in ac.ignorable(findings):
            self.assertFalse(ac.actionable(finding.rule_id))

    def test_every_finding_falls_into_some_group(self):
        findings = analyze(document(resp_headers=[
            ("Server", "nginx/1.2.3"),
            ("Set-Cookie", "sid=1"),
        ], resp_body="")).findings
        groups = ac.group_findings(findings)
        total = sum(len(items) for items in groups.values())
        self.assertEqual(total, len(findings))


class TestOptionalHardeningGuard(unittest.TestCase):
    """B1 的红线：常量表里一旦混进 must-fix，就等于把它藏起来。"""

    def test_optional_rules_never_hide_must_fix(self):
        for rule_id in ac.OPTIONAL_HARDENING_RULES:
            with self.subTest(rule_id=rule_id):
                self.assertNotEqual(ac.ACTIONS[rule_id].verdict, "must-fix",
                                    f"{rule_id} 是 must-fix，不许进「可选加固」分组")

    def test_optional_admission_conditions_hold(self):
        """C1（3.0-B.1）：进「可选加固」的前提由代码写死，这里逐条守。"""
        from src import analyzer as az
        for rule_id in ac.OPTIONAL_HARDENING_RULES:
            with self.subTest(rule_id=rule_id):
                self.assertTrue(ac.optional_admitted(rule_id),
                                f"{rule_id} 不满足准入条件（verdict 必须是 optional）")
                self.assertEqual(ac.ACTIONS[rule_id].verdict, "optional")
                self.assertIn(az.RULE_SPECS[rule_id].severity, {"info", "low"},
                              f"{rule_id} 的默认 severity 必须是 info/low")

    def test_optional_rules_all_exist(self):
        for rule_id in ac.OPTIONAL_HARDENING_RULES:
            self.assertIn(rule_id, ac.ACTIONS)



if __name__ == "__main__":
    unittest.main(verbosity=2)

class TestNoStaticVerdictMasquerade(unittest.TestCase):
    """4 BOT（第 4 次显形）：任何一处读 `ACTIONS[].verdict` 冒充"这一条的档位"都会分叉。

    这里用 COEP 生效的 `missing-corp`（静态 optional → 逐条 should-fix）守三处：
    `top_actions` 行内档位 / 组内排序 / 「动手」表动作字段。
    """

    def _findings(self):
        return analyze(document(resp_headers=[
            ("Content-Type", "application/json"),
            ("Cross-Origin-Embedder-Policy", "require-corp"),
            ("Cache-Control", "no-store"),
        ], resp_body="{}")).findings

    def test_top_actions_verdict_matches_per_finding(self):
        """JSON 两处答案不许不同：top_actions[].verdict == 该规则逐条 verdict。"""
        report = type('R', (), {'findings': self._findings()})()
        rows = ac.top_actions(report.findings)
        self.assertTrue(rows, "前置：必须有动手项，否则本用例空过")
        corp = [r for r in rows if r["rule_id"] == "header.missing-corp"]
        self.assertEqual(len(corp), 1, "前置：COEP 生效时 corp 必须进动手表")
        # findings 本身不带 verdict（那是展示层算的），所以按同一条判定函数取
        per_finding = {ac.effective_action(f).verdict for f in report.findings
                       if f.rule_id == "header.missing-corp"}
        self.assertEqual(per_finding, {"should-fix"},
                         "前置：逐条档位应已被 COEP 提升")
        self.assertEqual(corp[0]["verdict_representative"], "should-fix",
                         "top_actions 行内档位必须取逐条，不许读静态表")

    def test_action_fields_never_empty(self):
        """「动手」表任一行 how/verify/impact 非空、who ∈ WHO_ORDER（空壳行当场炸）。"""
        report = type('R', (), {'findings': self._findings()})()
        rows = ac.top_actions(report.findings)
        self.assertTrue(rows, "前置：必须有动手项")
        for row in rows:
            for key in ("how", "verify", "impact"):
                self.assertTrue(str(row.get(key) or "").strip(),
                                f"{row['rule_id']} 的 {key} 不得为空（空壳行）")
            self.assertIn(row["who"], ac.WHO_ORDER,
                          f"{row['rule_id']} 的 who={row['who']!r} 不在责任方清单")

    def test_sort_order_uses_per_finding_verdict(self):
        """排序按逐条权重：COEP 下的 corp 不许被当成 optional 排到最后。"""
        report = type('R', (), {'findings': self._findings()})()
        groups = ac.group_findings(report.findings)
        self.assertIn("should-fix", groups, "前置：该组必须存在")
        self.assertTrue(any(f.rule_id == "header.missing-corp"
                            for f in groups["should-fix"]),
                        "前置：corp 必须落在 should-fix 组里")
        self.assertFalse(any(f.rule_id == "header.missing-corp"
                             for f in groups.get("optional", [])),
                         "corp 不许同时出现在 optional 组")
