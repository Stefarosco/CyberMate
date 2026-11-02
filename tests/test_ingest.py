"""3.0-A：``src/ingest.py`` 的单元测试（纯标准库 unittest）。"""

import json
import tempfile
import unittest
from pathlib import Path

from src import ingest as ig

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "external" / "humble_example.json"


def write_tmp(payload: dict) -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                         encoding="utf-8")
    json.dump(payload, handle, ensure_ascii=False)
    handle.close()
    return handle.name


class TestNormalizeAndMap(unittest.TestCase):
    def test_strips_star_prefix_and_case(self):
        self.assertEqual(ig.normalize_header(" (*) Permissions-Policy "), "permissions-policy")
        self.assertEqual(ig.normalize_header("Referrer-Policy"), "referrer-policy")

    def test_maps_all_nine(self):
        for header, rule_id in ig.HUMBLE_HEADER_MAP.items():
            with self.subTest(header=header):
                self.assertEqual(ig.map_header(header.upper()), rule_id)

    def test_permissions_policy_with_star_prefix_maps(self):
        self.assertEqual(ig.map_header("(*) Permissions-Policy"),
                         "header.missing-permissions-policy")

    def test_x_permitted_is_not_mapped(self):
        self.assertIsNone(ig.map_header("X-Permitted-Cross-Domain-Policies"))

    def test_unmapped_list_kept_as_entries(self):
        for header in ("Clear-Site-Data", "Integrity-Policy", "NEL",
                       "X-Permitted-Cross-Domain-Policies", "Cache-Control"):
            with self.subTest(header=header):
                entry = ig.build_entry(ig.HumbleEntry(header=header, details="", raw={}))
                self.assertIsNone(entry["rule_id"])
                self.assertEqual(entry["severity"], "info")
                self.assertTrue(entry["note"])


class TestBuildEntry(unittest.TestCase):
    def test_severity_comes_from_our_rule_table(self):
        entry = ig.build_entry(ig.HumbleEntry(header="Content-Security-Policy",
                                              details="", raw={}))
        self.assertEqual(entry["rule_id"], "header.csp-missing")
        self.assertEqual(entry["severity"], "medium")     # 2.6.1-G3 定级，不照抄来源

    def test_third_party_flags(self):
        entry = ig.build_entry(ig.HumbleEntry(header="NEL", details="", raw={}))
        self.assertEqual(entry["source"], "humble")
        self.assertEqual(entry["evidence_source"], "third-party")
        self.assertIsNone(entry["verified_in_input"])
        self.assertIsNone(entry["agreement"])

    def test_evidence_is_source_text_unchanged(self):
        entry = ig.build_entry(ig.HumbleEntry(header="(*) Permissions-Policy",
                                              details="", raw={}))
        self.assertEqual(entry["evidence"], "(*) Permissions-Policy")


class TestLoadHumble(unittest.TestCase):
    def test_reads_missing_section_from_real_example(self):
        entries = ig.load_humble(SAMPLE)
        self.assertGreater(len(entries), 0)
        self.assertTrue(all(entry.header for entry in entries))

    def test_unknown_structure_raises(self):
        path = write_tmp({"weird": 1})
        self.assertEqual(ig.load_humble(path), [])

    def test_non_object_json_raises(self):
        path = write_tmp([1, 2, 3])
        with self.assertRaises(ValueError):
            ig.load_humble(path)


class TestReconcile(unittest.TestCase):
    def _entries(self, *headers):
        return [ig.build_entry(ig.HumbleEntry(header=header, details="", raw={}))
                for header in headers]

    def test_both_when_rule_present(self):
        entries = self._entries("Content-Security-Policy")
        ours = [{"input": "a", "rule_id": "header.csp-missing", "severity": "medium",
                 "evidence": "HTTP/1.1 200 OK"}]
        sections = ig.reconcile(entries, ours)
        self.assertEqual(len(sections["both"]), 1)
        self.assertTrue(entries[0]["verified_in_input"])
        self.assertEqual(entries[0]["agreement"], "both")

    def test_third_party_only_when_we_miss_it(self):
        entries = self._entries("Cross-Origin-Opener-Policy")
        sections = ig.reconcile(entries, [])
        self.assertEqual(len(sections["third_party_only"]), 1)
        self.assertFalse(entries[0]["verified_in_input"])
        self.assertEqual(entries[0]["agreement"], "third-party-only")

    def test_unmapped_entries_never_join_reconciliation(self):
        entries = self._entries("NEL")
        sections = ig.reconcile(entries, [])
        self.assertEqual(sections["both"], [])
        self.assertEqual(sections["third_party_only"], [])
        self.assertIsNone(entries[0]["agreement"])

    def test_ours_only_is_scoped_to_reconciled_input(self):
        """B1（3.0-A.1 裁决）：三节同分母，只含 humble 分析过的那份输入。

        旧名 test_ours_only_is_global_scope 断的正是被推翻的行为——名字也要改，
        否则下一个人会以为这条用例还在保护"全局"这个不变量。
        """
        entries = self._entries("Content-Security-Policy")
        scoped = [{"input": "a", "rule_id": "header.csp-missing", "severity": "medium",
                   "evidence": "x"}]
        all_ours = scoped + [{"input": "b", "rule_id": "cookie.missing-httponly",
                              "severity": "low", "evidence": "y"}]
        sections = ig.reconcile(entries, scoped, all_ours)
        self.assertEqual(sections["ours_only"], [])
        self.assertEqual([item["rule_id"] for item in sections["out_of_scope"]],
                         ["cookie.missing-httponly"])

    def test_out_of_scope_holds_the_rest(self):
        payload = ig.ingest(str(SAMPLE), ["data/real/"])
        self.assertEqual(len(payload["out_of_scope_section"]["items"]),
                         payload["summary"]["out_of_scope"]["findings"])


class TestIngestPayload(unittest.TestCase):
    def test_without_input_fields_are_null(self):
        payload = ig.ingest(str(SAMPLE))
        self.assertFalse(payload["summary"]["reconciled"])
        for entry in payload["entries"]:
            self.assertIsNone(entry["verified_in_input"])
            self.assertIsNone(entry["agreement"])
        self.assertIn("未提供 --input", payload["note"])

    def test_summary_keys_complete(self):
        payload = ig.ingest(str(SAMPLE), ["data/real/"])
        for key in ("entries", "mapped", "unmapped", "both", "third_party_only",
                    "ours_only", "verified", "unverified"):
            self.assertIn(key, payload["summary"])
        summary = payload["summary"]
        self.assertIn("units", summary)
        self.assertIn("ours_matched_by_rule", summary)
        # B1：同分母——in_scope 的两个数相加等于 in_scope.ours_findings
        self.assertEqual(summary["in_scope"]["ours_only"]
                         + summary["in_scope"]["ours_matched_by_rule"],
                         summary["in_scope"]["ours_findings"])
        self.assertEqual(summary["ours_only"], summary["in_scope"]["ours_only"])
        # 范围内 + 范围外 = 全部：out_of_scope 的数字必须是推出来的，不许随手写
        self.assertEqual(
            summary["in_scope"]["ours_findings"] + summary["out_of_scope"]["findings"],
            summary["ours_findings"],
            "B1：in_scope 的 finding 数 + out_of_scope 的 finding 数 必须等于全局 ours_findings")
        self.assertEqual(summary["mapped"] + summary["unmapped"], summary["entries"])
        self.assertEqual(summary["both"] + summary["third_party_only"],
                         summary["verified"] + summary["unverified"])

    def test_sections_are_three_and_separate(self):
        payload = ig.ingest(str(SAMPLE), ["data/real/"])
        self.assertEqual(set(payload["sections"]),
                         {"both", "third_party_only", "ours_only"})
        self.assertEqual(payload["sections"]["both"]["unit"], "humble-entry")
        self.assertEqual(payload["sections"]["ours_only"]["unit"], "our-finding")
        self.assertIsInstance(payload["sections"]["both"]["items"], list)

    def test_markdown_has_three_headings(self):
        text = ig.build_markdown(ig.ingest(str(SAMPLE), ["data/real/"]))
        for heading in ("## 双方一致", "## 仅第三方", "## 仅我们自己"):
            self.assertIn(heading, text)

    def test_failed_inputs_counted_separately(self):
        payload = ig.ingest(str(SAMPLE), ["data/real/", "no_such_file_30.txt"])
        self.assertGreaterEqual(payload["summary"]["inputs_failed"], 1)


class TestHttpsHintFromScheme(unittest.TestCase):
    """3.0-A 对账的正确性依赖 https_hint：HAR/curl 必须由 scheme 推出，否则 HSTS 全 skip。"""

    def test_hsts_is_not_skipped_on_https_har(self):
        from src import loader as ld, analyzer as az

        path = "data/real/har_httpbin_post.har"
        loaded = ld.load_exchange(path)
        self.assertEqual(loaded.scheme, "https")
        # 裸 analyze 会 skip（没有 scheme 信息）——这就是必须走 collect_results 的原因
        self.assertEqual(az.analyze(loaded.exchange).coverage.get("header.missing-hsts"),
                         "skipped")
        # ingest 走的路径（collect_results + https_hint=auto）必须真的判
        from src import report as rp
        results, _roots = rp.collect_results([path], https_hint="auto")
        rules = {finding.rule_id for finding in results[0].findings}
        self.assertIn("header.missing-hsts", rules,
                      "3.0-A：HAR 的 scheme=https 必须转成 https_hint，HSTS 不能被 skip")

    def test_ingest_reports_hsts_on_that_input(self):
        """对账里 HSTS 不许因为少传参数而落进 third_party_only。"""
        payload = ig.ingest(str(SAMPLE), ["data/real/har_multi_2entries.har"])
        rules = {item["rule_id"] for item in payload["sections"]["ours_only"]["items"]}
        both = {item["rule_id"] for item in payload["sections"]["both"]["items"]}
        self.assertIn("header.missing-hsts", rules | both,
                      "HSTS 必须在我们的结果里出现（否则对账会把它误判成仅第三方）")


class TestSectionsShareDenominator(unittest.TestCase):
    """B1：三节只装范围内，第四节装范围外；三条判据必须同时成立。"""

    def payload(self):
        return ig.ingest(str(SAMPLE), ["data/real/"])

    def test_three_sections_are_in_scope_only(self):
        payload = self.payload()
        summary = payload["summary"]
        self.assertEqual(len(payload["sections"]["ours_only"]["items"]),
                         summary["in_scope"]["ours_only"])

    def test_fourth_section_matches_out_of_scope(self):
        payload = self.payload()
        self.assertEqual(len(payload["out_of_scope_section"]["items"]),
                         payload["summary"]["out_of_scope"]["findings"])

    def test_in_scope_plus_out_of_scope_equals_all(self):
        summary = self.payload()["summary"]
        self.assertEqual(summary["in_scope"]["ours_findings"]
                         + summary["out_of_scope"]["findings"],
                         summary["ours_findings"])

    def test_markdown_has_four_sections(self):
        text = ig.build_markdown(self.payload())
        for heading in ("## 双方一致", "## 仅第三方", "## 仅我们自己", "## 范围外"):
            self.assertIn(heading, text)


class TestThirdPartyOnlyHasCauses(unittest.TestCase):
    """N1：third_party_only 分支必须有真实覆盖，否则修了没人知道对不对。"""

    SAMPLE = Path(__file__).resolve().parent.parent / "data" / "external" / "humble_third_party_only.json"

    def test_synthetic_sample_produces_third_party_only(self):
        payload = ig.ingest(str(self.SAMPLE), ["data/real/"])
        items = payload["sections"]["third_party_only"]["items"]
        self.assertGreaterEqual(len(items), 1,
                                "自造样本必须产出 ≥1 条 third-party-only")
        for item in items:
            causes = item.get("unverified_causes") or []
            self.assertGreaterEqual(len(causes), 2,
                                    f"N1：原因候选至少两个，实际 {causes}")


class TestExitCodesAndFixedKeys(unittest.TestCase):
    """V2/V3：rc 三档 + 顶层键集不随情形变形。"""

    FIXED_KEYS = {"source", "humble_file", "entries", "deprecated_known",
                  "reconciled_input", "sections", "out_of_scope_section",
                  "summary", "note", "contradictions", "equivalent_entries"}

    def _out_path(self, name: str) -> str:
        """输出写进临时目录。

        坑：`data/reports/` 被 `.gitignore` 排除，新 worktree / 新克隆里**不存在**，
        直接往里写会 FileNotFoundError，三个 rc 用例一起变 errors=3，
        看起来像"偶发"，其实是环境依赖（主树里那个历史目录存在才不会红）。
        """
        tmp = tempfile.TemporaryDirectory(prefix="cm_rc_")
        self.addCleanup(tmp.cleanup)
        return str(Path(tmp.name) / name)

    def test_rc_zero_on_success(self):
        self.assertEqual(ig.main(["humble", str(SAMPLE), "--input", "data/real/",
                                  "-o", self._out_path("_rc0.json")]), 0)

    def test_rc_one_on_partial_failure(self):
        code = ig.main(["humble", str(SAMPLE), "--input", "data/real/",
                        "--input", "no_such_32.txt", "-o", self._out_path("_rc1.json")])
        self.assertEqual(code, 1, "部分失败应 rc=1")

    def test_rc_two_when_nothing_read(self):
        code = ig.main(["humble", str(SAMPLE), "--input", "/nonexistent",
                        "-o", self._out_path("_rc2.json")])
        self.assertEqual(code, 2, "一份都没读进来应 rc=2")

    def test_keys_are_fixed_in_all_cases(self):
        payloads = [
            ig.ingest(str(SAMPLE)),
            ig.ingest(str(SAMPLE), ["/nonexistent"]),
            ig.ingest(str(SAMPLE), ["data/real/"]),
        ]
        for payload in payloads:
            self.assertEqual(set(payload), self.FIXED_KEYS)

    def test_unreconciled_has_empty_sections_not_missing(self):
        payload = ig.ingest(str(SAMPLE), ["/nonexistent"])
        for section in ("both", "third_party_only", "ours_only"):
            self.assertIn(section, payload["sections"])
            self.assertEqual(payload["sections"][section]["items"], [])
            self.assertIn("unit", payload["sections"][section])
        # V1：未对账 + 0 份输入 → reconciled=false 且 third_party_only=0
        self.assertFalse(payload["summary"]["reconciled"])
        self.assertEqual(payload["summary"]["third_party_only"], 0)


if __name__ == "__main__":
    unittest.main()
