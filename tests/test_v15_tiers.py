"""v1.5 模块 A：档位一致性与证据承诺。

三条来自 3 BOT 阶段一审查（主管已逐条复验）：
- A1 非 HTML 响应的缺帧保护，档位必须与 missing-corp 同场景一致（optional）
- A2 分析类 cookie 的 Secure 不得高于同批 httponly / samesite（档位差不超过一档）
- A3 HAR 的证据是重建的，必须在输入注记里写明；raw 不得出现这条注记
"""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import actions          # noqa: E402
import analyzer as az    # noqa: E402
import loader as ld     # noqa: E402

REAL = PROJECT_ROOT / "data" / "real"


def findings_for(name):
    loaded = ld.load_exchange(REAL / name)
    report = az.analyze(loaded.exchange, https_hint=True)
    return loaded, report.findings


class TestA1FrameOptionsTier(unittest.TestCase):

    def test_non_html_frame_options_is_optional(self):
        """JSON 响应缺 X-Frame-Options：info 档 → optional（以前是 should-fix）。"""
        _, findings = findings_for("py_httpbin_gzip.raw")
        rows = [f for f in findings if f.rule_id == "header.missing-frame-options"]
        self.assertTrue(rows, "这份输入应有 missing-frame-options")
        for finding in rows:
            action = actions.effective_action(finding)
            self.assertEqual(finding.severity, "info", "非 HTML 应先被判成 info")
            self.assertEqual(action.verdict, "optional",
                             "非 HTML 的帧保护是加固建议，不能进「现在就要动手」")

    def test_same_scenario_two_rules_agree(self):
        """同一条非 HTML 响应上，XFO 与 CORP 必须同档——客户会问'为什么一个急一个不急'。"""
        _, findings = findings_for("py_httpbin_gzip.raw")
        pair = {f.rule_id: actions.effective_action(f).verdict
                for f in findings
                if f.rule_id in ("header.missing-frame-options", "header.missing-corp")
                and f.severity == "info"}
        self.assertEqual(len(pair), 2,
                         f"前置条件不成立：本样本应有 XFO 与 CORP 各一条 info 档，实际 {pair}")
        self.assertEqual(pair["header.missing-frame-options"],
                         pair["header.missing-corp"],
                         "同场景两条规则档位必须一致")

    def test_html_still_should_fix(self):
        """HTML 页面缺 XFO 仍然要尽快修——这次改动只针对非 HTML。

        夹具必须真的产出 medium/high 档的 XFO；用 0 条命中的样本会让这条永远绿。
        """
        _, findings = findings_for("py_wikipedia_head.raw")
        rows = [f for f in findings if f.rule_id == "header.missing-frame-options"]
        self.assertTrue(rows, "前置条件不成立：py_wikipedia_head.raw 应有 missing-frame-options")
        strict = [f for f in rows if f.severity in ("medium", "high")]
        self.assertTrue(strict, f"前置条件不成立：本样本的 XFO 应是 medium/high，实际 {[f.severity for f in rows]}")
        for finding in strict:
            self.assertEqual(actions.effective_action(finding).verdict, "should-fix")


class TestA2AnalyticsCookieTier(unittest.TestCase):

    def test_analytics_secure_is_should_fix(self):
        """`_ga` 的 missing-secure：从 must-fix 降 should-fix（与 httponly/samesite 对齐）。"""
        _, findings = findings_for("curl_cloudflare.curl")
        rows = [f for f in findings
                if f.rule_id == "cookie.missing-secure" and "_ga" in (f.evidence or "")]
        self.assertTrue(rows, "这份输入应有 _ga 的 missing-secure")
        for finding in rows:
            self.assertEqual(actions.effective_action(finding).verdict, "should-fix")

    def test_session_cookie_secure_stays_must_fix(self):
        """1.6.0 两维规则后：缺 Secure 最高只到 should-fix。

        must-fix 需要 ①暴露面由证据确证（抓到明文链路）**且** ②受影响对象已确证
        （这枚 Cookie 确是凭据）；本工具对缺 Secure 的 Cookie 只有 ②的一半证据（靠名字）。
        这条用例改成正向锁住"不许再回到 must-fix"。
        """
        action = actions.ACTIONS["cookie.missing-secure"]
        self.assertEqual(action.verdict, "should-fix", "两维缺一，不许挂 must-fix")

    def test_tier_gap_within_one_step(self):
        """同一个 cookie 名的**三条属性规则**，档位差不超过一档。

        不含 `expires-too-long`：它问的是"这枚 cookie 该活多久"，与"属性缺没缺"
        是两个不同问题——X5 已裁定分析类 cookie 的长有效期是正常配置（ignore），
        把它和属性规则放在一起比会产生假红（本次实测就是它触发的）。
        """
        order = ["ignore", "optional", "should-fix", "must-fix"]
        _, findings = findings_for("curl_cloudflare.curl")
        by_name = {}
        for finding in findings:
            if finding.rule_id not in ("cookie.missing-secure",
                                       "cookie.missing-httponly",
                                       "cookie.missing-samesite"):
                continue
            evidence = finding.evidence or ""
            name = evidence.split(":", 1)[-1].strip().split("=", 1)[0].strip()
            verdict = actions.effective_action(finding)
            if verdict is None:
                continue
            by_name.setdefault(name, {})[finding.rule_id] = order.index(verdict.verdict)
        for name, tiers in by_name.items():
            if len(tiers) >= 2:
                self.assertLessEqual(max(tiers.values()) - min(tiers.values()), 1,
                                     f"cookie「{name}」的规则档位差超过一档：{tiers}")


class TestA3HarEvidenceNote(unittest.TestCase):

    def test_har_input_carries_rebuild_note(self):
        loaded, _ = findings_for("har_multi_2entries.har")
        self.assertEqual(loaded.source_format, "har")
        self.assertTrue(any("证据为重建" in note for note in loaded.notes),
                        "HAR 输入必须写明证据是重建的，否则读者会拿原样子串去 grep")

    def test_raw_input_has_no_rebuild_note(self):
        loaded, _ = findings_for("py_github_head.raw")
        self.assertFalse(any("证据为重建" in note for note in loaded.notes),
                         "raw 输入是原样子串，不能带这条注记")

    def test_note_reaches_the_report(self):
        """注记必须出现在报告正文里，不能只活在 loader 的返回值里。"""
        import json
        import tempfile
        import report as rp
        out = Path(tempfile.mkdtemp()) / "r.json"
        self.assertEqual(rp.main([str(REAL / "har_multi_2entries.har"), "--format", "json",
                                  "--no-timestamp", "-o", str(out)]), 0)
        payload = json.loads(out.read_text(encoding="utf-8"))
        notes = " ".join(payload["inputs"][0].get("notes") or [])
        self.assertIn("证据为重建", notes, "报告里必须能看到这条注记")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()

class TestA3NonScriptCspTier(unittest.TestCase):
    """CSP 只在非脚本类指令命中（info）→ 档位也必须降 optional。

    3 BOT 真实样本：real 13 条（weak-csp 8 + csp-wildcard 5）原本是 info+should-fix，
    而同一条规则的 Report-Only 版本是 optional——同一份报告两个口径。
    """

    def test_info_weak_csp_is_optional(self):
        _, findings = findings_for("curl_curlse.curl")
        rows = [f for f in findings if f.rule_id == "header.weak-csp" and f.severity == "info"]
        self.assertTrue(rows, "前置条件：curl_curlse.curl 应有 info 档的 weak-csp（仅 style-src 命中）")
        for finding in rows:
            self.assertEqual(actions.effective_action(finding).verdict, "optional",
                             "只命中非脚本类指令时应归入可选加固，不能进「尽快修」")

    def test_script_weak_csp_stays_should_fix(self):
        _, findings = findings_for("curl_cloudflare.curl")
        rows = [f for f in findings if f.rule_id == "header.weak-csp" and f.severity == "medium"]
        self.assertTrue(rows, "前置条件：curl_cloudflare.curl 应有 medium 档的 weak-csp（script-src 命中）")
        for finding in rows:
            self.assertEqual(actions.effective_action(finding).verdict, "should-fix",
                             "脚本类指令的弱来源不能被一起降档")

    def test_referrer_policy_unsafe_is_not_downgraded(self):
        """写错比不写更危险——这条已裁决不降档，不能被 A3 顺手带走。"""
        self.assertNotIn("header.referrer-policy-unsafe", actions.NON_SCRIPT_CSP_RULES)
        base = actions.ACTIONS["header.referrer-policy-unsafe"]
        self.assertEqual(base.verdict, "should-fix")


class TestA4CacheSensitiveTier(unittest.TestCase):
    """A4：cache-on-sensitive 的请求侧（info）降 optional，响应侧（low）不动。

    尺子：档位跟着**证据强度**走，不跟"我觉得严重不严重"走。
    - 请求侧只看得到"请求带了会话 Cookie"，看不到响应是否用户专属 → 证据不足 → optional
    - 响应侧是自证证据（下发了会话 Cookie / 正文含敏感字面量）→ 仍是 should-fix
    """

    def _verdict(self, name):
        # 走 CLI 而不是内部 API：档位是报告层的产物，直接从内部函数取等于绕过了被测路径。
        import json
        import subprocess
        path = PROJECT_ROOT / "data" / "wire" / name
        self.assertTrue(path.exists(), f"夹具不存在：{path}")
        proc = subprocess.run([sys.executable, "-m", "src.report", str(path),
                               "--format", "json", "--no-timestamp"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
        hits = [f for f in payload["findings"] if f["rule_id"] == "header.cache-on-sensitive"]
        self.assertTrue(hits, f"{name} 没有 cache-on-sensitive 命中，前置条件不成立")
        return [(f["severity"], f["verdict"]) for f in hits]

    def test_request_side_info_is_optional(self):
        got = self._verdict("wire_get_with_session_cookie.raw")
        self.assertEqual(got, [("info", "optional")], f"请求侧证据不足应降 optional，实际 {got}")

    def test_response_side_low_stays_should_fix(self):
        got = self._verdict("wire_cookie-session.raw")
        self.assertEqual(got, [("low", "should-fix")], f"响应侧证据自证，档位不该动，实际 {got}")
