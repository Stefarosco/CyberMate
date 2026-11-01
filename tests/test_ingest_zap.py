"""3.1 ZAP 接入的判据（按真实字段，不按旧规格猜）。"""

import json
import unittest
from pathlib import Path

from src import ingest as ig

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "external" / "zap_example.json"


def load():
    payload = json.loads(SAMPLE.read_text(encoding="utf-8"))
    instances = sum(len(alert.get("instances") or [])
                    for site in payload.get("site") or []
                    for alert in site.get("alerts") or [])
    return payload, instances


class TestZapEntries(unittest.TestCase):
    def test_entries_equal_instances_total(self):
        """1. entries 数 == 样本里 instances 总数（不是 alert 数、不是 count 之和）。"""
        _payload, instances = load()
        entries, unmapped = ig.load_zap(SAMPLE)
        self.assertEqual(len(entries) + len(unmapped), instances)

    def test_missing_alertref_falls_back_to_pluginid(self):
        """2. 10010 / 10021 没有 alertRef，键回落到 pluginid，不 KeyError。"""
        entries, unmapped = ig.load_zap(SAMPLE)
        by_pid = {entry["zap_pluginid"]: entry for entry in entries + unmapped}
        for pid in (10010, 10021):
            self.assertIn(pid, by_pid, f"ZAP 样本应含 pluginid={pid}")
            self.assertEqual(by_pid[pid]["zap_key"], str(pid))

    def test_riskdesc_is_not_parsed(self):
        """5. riskdesc 被改成乱码后结果不变（我们只读 riskcode / confidence）。"""
        payload, _ = load()
        baseline = ig.load_zap(SAMPLE)
        for site in payload.get("site") or []:
            for alert in site.get("alerts") or []:
                alert["riskdesc"] = "???"
        tmp = Path("data/reports/_zap_mutated.json")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        mutated = ig.load_zap(tmp)
        tmp.unlink()
        self.assertEqual(len(baseline[0]), len(mutated[0]))
        self.assertEqual([(e["riskcode"], e["confidence"]) for e in baseline[0]],
                         [(e["riskcode"], e["confidence"]) for e in mutated[0]])

    def test_unmapped_not_dropped(self):
        """4. 10036 / 10049 进 unmapped，不静默丢。"""
        entries, unmapped = ig.load_zap(SAMPLE)
        pids = {entry["zap_pluginid"] for entry in unmapped}
        self.assertTrue(pids & {10036, 10049}, f"unmapped 应含 10036/10049，实际 {pids}")
        for entry in unmapped:
            self.assertIsNone(entry["rule_id"])
            self.assertTrue(entry["note"])

    def test_criterion_note_present_for_differing_rules(self):
        """判据不同的规则必须带说明（ZAP 判头有无 vs 我们判生效策略）。"""
        entries, _ = ig.load_zap(SAMPLE)
        for entry in entries:
            if entry["rule_id"] in ("header.missing-frame-options",
                                    "header.missing-nosniff",
                                    "cookie.missing-httponly"):
                self.assertIn("criterion_note", entry)


class TestZapMultiSite(unittest.TestCase):
    def test_two_sites_are_both_parsed(self):
        """6. site 是数组：两个 host 都要解析（不能只取 [0]）。"""
        payload, _ = load()
        sites = payload.get("site") or []
        self.assertGreaterEqual(len(sites), 1, "样本至少一个 site")
        # 复制第一个 site 造第二个 host，验证两边都解析
        second = json.loads(json.dumps(sites[0]))
        second["@name"] = "second.example.com"
        payload["site"] = [sites[0], second]
        tmp = Path("data/reports/_zap_two_sites.json")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        one = len(ig.load_zap(SAMPLE)[0]) + len(ig.load_zap(SAMPLE)[1])
        two = len(ig.load_zap(tmp)[0]) + len(ig.load_zap(tmp)[1])
        tmp.unlink()
        self.assertEqual(two, one * 2, "两个 site 应解析出两倍的条目")


class TestZapVerification(unittest.TestCase):
    def test_verified_does_not_rely_on_evidence(self):
        """3. 缺失类 alert 的 evidence 为空，仍必须能判 verified（按 rule_id 而非证据匹配）。"""
        payload = ig.ingest_zap(str(SAMPLE), ["data/real/"])
        checked = [e for e in payload["entries"] if e.get("rule_id")]
        self.assertTrue(checked)
        for entry in checked:
            self.assertIsNotNone(entry.get("verified_in_input"),
                                 "verified_in_input 不能是 None（必须判过）")
        # 至少有一条 evidence 为空、但仍给出了判定
        empties = [e for e in checked if not e.get("evidence")]
        self.assertTrue(empties, "样本里应有 evidence 为空的缺失类条目")
        for entry in empties:
            self.assertIsInstance(entry["verified_in_input"], bool)


class TestZapContract(unittest.TestCase):
    def test_summary_shape(self):
        payload = ig.ingest_zap(str(SAMPLE))
        for key in ("entries", "mapped", "unmapped", "both", "third_party_only"):
            self.assertIn(key, payload["summary"])
        self.assertEqual(payload["summary"]["source"], "zap")

    def test_entries_track_instances_not_count_field(self):
        """count 是 alert 级字段，entries 必须按 instances 数生成（两者口径不同）。"""
        payload, _ = load()
        entries, unmapped = ig.load_zap(SAMPLE)
        produced = entries + unmapped
        for site in payload.get("site") or []:
            for alert in site.get("alerts") or []:
                pid = int(alert.get("pluginid"))
                got = [e for e in produced if e["zap_pluginid"] == pid
                       and (e.get("zap_key") == (alert.get("alertRef") or str(pid)))]
                self.assertEqual(len(got), len(alert.get("instances") or []),
                                 f"pluginid={pid} 的条目数应等于 instances 数")


if __name__ == "__main__":
    unittest.main()
