"""3.0-A 黑盒：humble 接入（第三方结果 → 我们的 finding 模型 + 一致性对账）。

纪律（与本项目前几个阶段一致）：
- **只读规格** `docs/3.0-A-规格.md`，不读 `src/ingest.py` 实现；
- 全部断言走 **CLI**（`python -m src.ingest`），不 import 内部函数——契约是 CLI + JSON；
- 每个正例自带**前置断言**（先证明样本确实含该形态，否则是空过）；
- 判据只钉机制与字段语义，不绑具体措辞（除规格明文要求的那几句）。

规格要点（§三/§四/§五/§六）：
- 映射表 9 条；匹配前去掉 `(*)` 前缀与首尾空白，大小写不敏感；
- 不映射的 5 条**必须保留条目**且 `rule_id=null`，不许静默丢弃；
- `evidence` 必须是**来源原文**（humble 的 `Header` 值），不改写不补全；
- 三种 agreement：both / third-party-only / null（不给 `--input`）；
- 报告三节分开：`双方一致` / `仅第三方` / `仅我们自己`，不许合并成总条数；
- `failed`（没读进来）与 `verified_in_input=false`（读进来了但对不上）必须分开。
"""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MISSING_SECTION = "[2. Missing HTTP Security Headers]"
DEPRECATED_SECTION = "[4. Deprecated HTTP Response Headers/Protocols and Insecure Values]"
INFO_SECTION = "[0. Info]"

# 规格 §四 映射表（逐条钉，不从实现反射取）
MAPPING = {
    "Strict-Transport-Security": "header.missing-hsts",
    "X-Frame-Options": "header.missing-frame-options",
    "X-Content-Type-Options": "header.missing-nosniff",
    "Referrer-Policy": "header.missing-referrer-policy",
    "(*) Permissions-Policy": "header.missing-permissions-policy",
    "Content-Security-Policy": "header.csp-missing",
    "Cross-Origin-Opener-Policy": "header.missing-coop",
    "Cross-Origin-Embedder-Policy": "header.missing-coep",
    "Cross-Origin-Resource-Policy": "header.missing-corp",
}

# 规格 §四 明确不映射的 5 条
UNMAPPED_HEADERS = (
    "Clear-Site-Data",
    "Integrity-Policy",
    "(*) NEL",
    "X-Permitted-Cross-Domain-Policies",
    "Cache-Control",
)


def make_humble(missing=(), deprecated=(), info=None):
    """按调研文档记录的真实 humble 结构（键名带序号）拼一份 JSON。"""
    payload = {
        INFO_SECTION: info if info is not None else {
            "Generator": "humble",
            "URL": "https://example.com",
            "File": "har_multi_2entries.har",
        },
    }
    if missing:
        payload[MISSING_SECTION] = [
            {"Header": header, "Details": "humble 认为该头缺失", "References": []}
            for header in missing
        ]
    if deprecated:
        payload[DEPRECATED_SECTION] = [
            {"Issue": issue, "Details": ["humble 认为取值不当"], "References": []}
            for issue in deprecated
        ]
    return payload


# 一份"我们自己的分析"会报 Referrer-Policy / X-Frame-Options / XCTO 缺失，
# 但 CSP 已存在（所以 csp-missing 不该报）的抓包。
CAPTURE = (
    "========== REQUEST ==========\r\n"
    "GET / HTTP/1.1\r\n"
    "Host: example.com\r\n"
    "\r\n"
    "========== RESPONSE ==========\r\n"
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Security-Policy: default-src 'self'\r\n"
    "\r\n"
)


class IngestCase(unittest.TestCase):
    """公共脚手架：CLI 驱动 + 临时目录隔离（每个用例自建，禁止共用固定路径）。"""

    maxDiff = None

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    # ---- 输入构造 ----
    def write_humble(self, payload, name="humble.json"):
        path = self.dir / name
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return path

    def write_capture_dir(self, document=CAPTURE, name="cap.raw"):
        folder = self.dir / "captures"
        folder.mkdir(exist_ok=True)
        (folder / name).write_bytes(document.encode("latin-1"))
        return folder

    # ---- CLI ----
    def run_cli(self, *args, expect_rc=0):
        proc = subprocess.run(
            [sys.executable, "-m", "src.ingest", *[str(a) for a in args]],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180)
        if expect_rc is not None:
            self.assertEqual(
                proc.returncode, expect_rc,
                f"3.0-A：`src.ingest {' '.join(str(a) for a in args)}` 期望 rc={expect_rc}，"
                f"实际 rc={proc.returncode}\nstdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}")
        return proc

    def ingest_json(self, *args, expect_rc=0):
        proc = self.run_cli(*args, "--format", "json", expect_rc=expect_rc)
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:  # pragma: no cover - 明确的失败信息
            self.fail(f"3.0-A：--format json 的输出不是合法 JSON：{exc}\n"
                      f"stdout={proc.stdout[:800]!r}\nstderr={proc.stderr[:400]!r}")

    # ---- 断言小工具 ----
    def entries(self, payload):
        for key in ("entries", "findings", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        self.fail(f"3.0-A：JSON 里找不到条目列表，顶层键={sorted(payload)}")

    def by_header(self, payload, header):
        for entry in self.entries(payload):
            raw = entry.get("raw") or {}
            if raw.get("Header") == header:
                return entry
        self.fail(f"3.0-A：条目里找不到 Header={header!r} 的那一条；"
                  f"实际 Header 列表={sorted({(e.get('raw') or {}).get('Header') for e in self.entries(payload)})}")


# ===========================================================================
# §四 映射表：9 条逐条
# ===========================================================================
class TestMappingTable(IngestCase):
    """规格 §四：9 条映射必须逐条对上，含 `(*)` 前缀、大小写、首尾空白。"""

    def test_each_mapping_entry(self):
        humble = self.write_humble(make_humble(missing=list(MAPPING)))
        payload = self.ingest_json("humble", humble)
        self.assertEqual(len(self.entries(payload)), len(MAPPING),
                         "前置：9 条 humble 条目应一条不少地进入结果")
        for header, rule_id in MAPPING.items():
            with self.subTest(header=header):
                entry = self.by_header(payload, header)
                self.assertEqual(entry.get("rule_id"), rule_id,
                                 f"3.0-A §四：`{header}` 应映射到 `{rule_id}`，"
                                 f"实际 {entry.get('rule_id')!r}")

    def test_parenthesis_prefix_is_stripped(self):
        """`(*) Permissions-Policy` 的 `(*)` 前缀必须去掉后才能匹配。"""
        humble = self.write_humble(make_humble(missing=["(*) Permissions-Policy"]))
        payload = self.ingest_json("humble", humble)
        entry = self.by_header(payload, "(*) Permissions-Policy")
        self.assertEqual(entry.get("rule_id"), "header.missing-permissions-policy",
                         f"3.0-A §四：`(*)` 前缀必须被去掉，实际 {entry.get('rule_id')!r}")
        # 反向：前缀不能把"证据原文"也一起洗掉
        self.assertIn("(*) Permissions-Policy", entry.get("evidence", ""),
                      f"3.0-A §三：evidence 必须是来源原文（含 `(*)`），实际 {entry.get('evidence')!r}")

    def test_matching_is_case_insensitive(self):
        humble = self.write_humble(make_humble(missing=["x-frame-options", "REFERRER-POLICY"]))
        payload = self.ingest_json("humble", humble)
        self.assertEqual(self.by_header(payload, "x-frame-options").get("rule_id"),
                         "header.missing-frame-options",
                         "3.0-A §四：匹配必须大小写不敏感")
        self.assertEqual(self.by_header(payload, "REFERRER-POLICY").get("rule_id"),
                         "header.missing-referrer-policy",
                         "3.0-A §四：匹配必须大小写不敏感")

    def test_surrounding_whitespace_is_trimmed(self):
        humble = self.write_humble(make_humble(missing=["  Referrer-Policy  "]))
        payload = self.ingest_json("humble", humble)
        entry = self.by_header(payload, "  Referrer-Policy  ")
        self.assertEqual(entry.get("rule_id"), "header.missing-referrer-policy",
                         "3.0-A §四：首尾空白必须被去掉")

    def test_prefix_and_case_combined(self):
        humble = self.write_humble(make_humble(missing=["  (*)   permissions-policy  "]))
        payload = self.ingest_json("humble", humble)
        entry = self.by_header(payload, "  (*)   permissions-policy  ")
        self.assertEqual(entry.get("rule_id"), "header.missing-permissions-policy",
                         "3.0-A §四：前缀 + 空白 + 大小写三者要能同时处理")


# ===========================================================================
# §四 不映射的 5 条：必须保留条目
# ===========================================================================
class TestUnmappedEntriesAreKept(IngestCase):
    """规格 §四：不映射的条目 `rule_id=null`，但**必须保留**，不许静默丢弃。"""

    def test_unmapped_entries_survive_with_null_rule_id(self):
        humble = self.write_humble(make_humble(missing=list(UNMAPPED_HEADERS)))
        payload = self.ingest_json("humble", humble)
        self.assertEqual(len(self.entries(payload)), len(UNMAPPED_HEADERS),
                         f"3.0-A §四：5 条未映射条目必须全部保留，实际只有 "
                         f"{len(self.entries(payload))} 条")
        for header in UNMAPPED_HEADERS:
            with self.subTest(header=header):
                entry = self.by_header(payload, header)
                self.assertIsNone(entry.get("rule_id"),
                                  f"3.0-A §四：`{header}` 必须 rule_id=null，"
                                  f"实际 {entry.get('rule_id')!r}")

    def test_x_permitted_is_never_hard_mapped(self):
        """`X-Permitted-Cross-Domain-Policies` 尤其不能硬映射。

        humble 判"缺失"，我们判"值不是 none" —— 语义不同。
        硬映射会在对账时产生**假一致**（看起来双方都报了，其实是两件事）。
        """
        humble = self.write_humble(make_humble(missing=["X-Permitted-Cross-Domain-Policies"]))
        payload = self.ingest_json("humble", humble)
        entry = self.by_header(payload, "X-Permitted-Cross-Domain-Policies")
        self.assertIsNone(entry.get("rule_id"),
                          "3.0-A §四：X-Permitted 必须 rule_id=null（语义不同，硬映射会造假一致）")
        self.assertNotEqual(entry.get("rule_id"), "header.cross-domain-policies-not-none",
                            "3.0-A §四：不许把 humble 的「缺失」硬映射到我们的「值不是 none」")

    def test_unmapped_entries_are_labelled_in_output(self):
        """未映射条目要标"来源建议，本工具未覆盖"，不能看起来像我们认了这条。"""
        humble = self.write_humble(make_humble(missing=["Clear-Site-Data"]))
        proc = self.run_cli("humble", humble)
        text = proc.stdout
        self.assertIn("Clear-Site-Data", text, "3.0-A：未映射条目必须出现在人读输出里")
        self.assertTrue(
            any(word in text for word in ("未覆盖", "来源建议", "未映射")),
            f"3.0-A §四：未映射条目必须标明「本工具未覆盖」，实际输出片段 {text[:600]!r}")

    def test_mapped_and_unmapped_split_in_summary(self):
        humble = self.write_humble(make_humble(
            missing=list(MAPPING) + list(UNMAPPED_HEADERS)))
        payload = self.ingest_json("humble", humble)
        summary = payload.get("summary") or {}
        self.assertEqual(summary.get("entries"), len(MAPPING) + len(UNMAPPED_HEADERS),
                         f"3.0-A：summary.entries 应等于全部条目数，实际 {summary.get('entries')}")
        self.assertEqual(summary.get("mapped"), len(MAPPING),
                         f"3.0-A：summary.mapped 应为 9，实际 {summary.get('mapped')}")
        self.assertEqual(summary.get("unmapped"), len(UNMAPPED_HEADERS),
                         f"3.0-A：summary.unmapped 应为 5，实际 {summary.get('unmapped')}")
        self.assertEqual(summary.get("mapped", 0) + summary.get("unmapped", 0),
                         summary.get("entries"),
                         "3.0-A：mapped + unmapped 必须等于 entries（可复算）")


# ===========================================================================
# §三 evidence 必须是来源原文
# ===========================================================================
class TestEvidenceIsThirdPartyText(IngestCase):
    """规格 §三/§六：evidence 是来源工具的原文片段，不许改写、不许补全。"""

    def test_evidence_equals_source_header_value(self):
        header = "(*) Permissions-Policy"
        humble = self.write_humble(make_humble(missing=[header]))
        payload = self.ingest_json("humble", humble)
        entry = self.by_header(payload, header)
        self.assertIn(header, entry.get("evidence", ""),
                      f"3.0-A §三：evidence 必须保留来源原文（含 `(*)`），"
                      f"实际 {entry.get('evidence')!r}")
        self.assertEqual(entry.get("evidence_source"), "third-party",
                         "3.0-A §三：evidence_source 固定为 third-party")

    def test_evidence_is_not_our_own_evidence(self):
        """不许把我们自己抓到的证据行塞进第三方条目。"""
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        capture_dir = self.write_capture_dir()
        payload = self.ingest_json("humble", humble, "--input", capture_dir)
        entry = self.by_header(payload, "Referrer-Policy")
        evidence = entry.get("evidence") or ""
        self.assertNotIn("HTTP/1.1 200 OK", evidence,
                         f"3.0-A §六：第三方条目的 evidence 不得塞我们的证据行，实际 {evidence!r}")
        self.assertNotIn("=====", evidence,
                         f"3.0-A §六：evidence 不得包含抓包标记行，实际 {evidence!r}")

    def test_raw_is_preserved(self):
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        payload = self.ingest_json("humble", humble)
        entry = self.by_header(payload, "Referrer-Policy")
        self.assertIn("raw", entry, "3.0-A §三：必须保留 raw 原始条目以便追溯")
        self.assertEqual(entry["raw"].get("Header"), "Referrer-Policy",
                         "3.0-A §三：raw.Header 必须是来源原值")


# ===========================================================================
# §五 三种 agreement
# ===========================================================================
class TestAgreementModes(IngestCase):
    """规格 §五：both / third-party-only / null（不给 --input）。"""

    def test_no_input_means_unverified_and_null_agreement(self):
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        payload = self.ingest_json("humble", humble)
        for entry in self.entries(payload):
            with self.subTest(header=(entry.get("raw") or {}).get("Header")):
                self.assertIsNone(entry.get("verified_in_input"),
                                  "3.0-A §五：不给 --input 时 verified_in_input 必须是 null")
                self.assertIsNone(entry.get("agreement"),
                                  "3.0-A §五：不给 --input 时 agreement 必须是 null")

    def test_no_input_output_says_not_reconciled(self):
        """输出里必须写明"未与输入对账"，否则读者会以为已经核过。"""
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        proc = self.run_cli("humble", humble)
        self.assertIn("未与输入对账", proc.stdout,
                      f"3.0-A §五：无 --input 时必须写明未对账，实际输出 {proc.stdout[:600]!r}")

    def test_both_when_we_also_report_the_rule(self):
        """我们自己的分析也报 Referrer-Policy 缺失 -> both / verified=true。"""
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        capture_dir = self.write_capture_dir()
        payload = self.ingest_json("humble", humble, "--input", capture_dir)
        entry = self.by_header(payload, "Referrer-Policy")
        self.assertIs(entry.get("verified_in_input"), True,
                      f"3.0-A §五：双方都报应 verified_in_input=true，实际 {entry.get('verified_in_input')!r}")
        self.assertEqual(entry.get("agreement"), "both",
                         f"3.0-A §五：双方都报应 agreement=both，实际 {entry.get('agreement')!r}")

    def test_third_party_only_when_we_do_not_report_it(self):
        """抓包里已有 CSP，我们不会报 csp-missing -> third-party-only / verified=false。"""
        humble = self.write_humble(make_humble(missing=["Content-Security-Policy"]))
        capture_dir = self.write_capture_dir()
        payload = self.ingest_json("humble", humble, "--input", capture_dir)
        entry = self.by_header(payload, "Content-Security-Policy")
        self.assertIs(entry.get("verified_in_input"), False,
                      "3.0-A §五：我们对不上时应 verified_in_input=false")
        self.assertEqual(entry.get("agreement"), "third-party-only",
                         f"3.0-A §五：应 agreement=third-party-only，实际 {entry.get('agreement')!r}")

    def test_summary_counts_agree_with_entries(self):
        humble = self.write_humble(make_humble(
            missing=["Referrer-Policy", "Content-Security-Policy"]))
        capture_dir = self.write_capture_dir()
        payload = self.ingest_json("humble", humble, "--input", capture_dir)
        summary = payload.get("summary") or {}
        both = sum(1 for e in self.entries(payload) if e.get("agreement") == "both")
        third = sum(1 for e in self.entries(payload) if e.get("agreement") == "third-party-only")
        self.assertEqual(summary.get("both"), both,
                         f"3.0-A：summary.both 必须由条目复算，实际 {summary.get('both')} vs {both}")
        self.assertEqual(summary.get("third_party_only"), third,
                         f"3.0-A：summary.third_party_only 必须由条目复算，"
                         f"实际 {summary.get('third_party_only')} vs {third}")


# ===========================================================================
# §五 报告三节必须分开
# ===========================================================================
class TestThreeSectionsAreSeparate(IngestCase):
    """规格 §五：`双方一致` / `仅第三方` / `仅我们自己` 三节分开，不许合并成总条数。"""

    def render(self, humble_payload, with_input=True):
        humble = self.write_humble(humble_payload)
        if with_input:
            capture_dir = self.write_capture_dir()
            return self.run_cli("humble", humble, "--input", capture_dir).stdout
        return self.run_cli("humble", humble).stdout

    def test_all_three_sections_present(self):
        text = self.render(make_humble(missing=["Referrer-Policy"]))
        for section in ("双方一致", "仅第三方", "仅我们自己"):
            self.assertIn(section, text,
                          f"3.0-A §五：报告必须有「{section}」这一节，实际输出缺它")

    def test_ours_only_section_is_not_always_empty(self):
        """必须有"只报我们"的样本，否则那一节永远是空的，等于没验。

        抓包缺 Referrer-Policy / X-Frame-Options / XCTO 等多个头，
        而 humble 只报 1 条 —— 我们独有的信号一定非空。
        """
        text = self.render(make_humble(missing=["Referrer-Policy"]))
        start = text.index("仅我们自己")
        tail = text[start:start + 1200]
        numbers = [int(token) for token in __import__("re").findall(r"\d+", tail[:200])]
        self.assertTrue(numbers, f"3.0-A §五：仅我们自己 一节必须给出条数，实际 {tail[:200]!r}")
        self.assertGreater(max(numbers), 0,
                           f"3.0-A §五：仅我们自己 必须有内容（否则该节等于没验），实际 {tail[:200]!r}")

    def test_third_party_only_section_lists_the_entry(self):
        text = self.render(make_humble(missing=["Content-Security-Policy"]))
        start = text.index("仅第三方")
        tail = text[start:start + 800]
        self.assertIn("Content-Security-Policy", tail,
                      f"3.0-A §五：仅第三方 一节必须列出该条目，实际 {tail[:400]!r}")

    def test_sections_are_not_merged_into_one_total(self):
        """三节各有各的条数，不能只给一个合并总数。"""
        text = self.render(make_humble(missing=["Referrer-Policy"]))
        positions = [text.index(name) for name in ("双方一致", "仅第三方", "仅我们自己")]
        self.assertEqual(positions, sorted(positions),
                         "3.0-A §五：三节应按固定顺序出现")
        self.assertGreater(len(set(positions)), 2,
                           "3.0-A §五：三节必须是三个独立小节，不能合并")


# ===========================================================================
# §六 failed 与 verified=false 不许混
# ===========================================================================
class TestFailedIsNotUnverified(IngestCase):
    """规格 §六：`failed` 是"没读进来"，`verified_in_input=false` 是"读进来了但对不上"。"""

    def test_broken_humble_json_is_a_failure_not_unverified(self):
        broken = self.dir / "broken.json"
        broken.write_text("{ this is not json", encoding="utf-8")
        proc = self.run_cli("humble", broken, expect_rc=None)
        self.assertNotEqual(proc.returncode, 0,
                            "3.0-A §六：humble JSON 读不进来时必须非零退出，"
                            f"实际 rc={proc.returncode}")
        self.assertIn("失败", proc.stdout + proc.stderr,
                      "3.0-A §六：读不进来必须报「失败」，而不是当成「对不上」")

    def test_verified_false_records_no_failure(self):
        """读进来了但对不上 -> failed=0，只是 verified_in_input=false。"""
        humble = self.write_humble(make_humble(missing=["Content-Security-Policy"]))
        capture_dir = self.write_capture_dir()
        payload = self.ingest_json("humble", humble, "--input", capture_dir)
        summary = payload.get("summary") or {}
        self.assertEqual(summary.get("failed", 0), 0,
                         f"3.0-A §六：对不上不是读失败，summary.failed 必须为 0，"
                         f"实际 {summary.get('failed')}")
        entry = self.by_header(payload, "Content-Security-Policy")
        self.assertIs(entry.get("verified_in_input"), False,
                      "3.0-A §六：对不上应体现在 verified_in_input=false 上")

    def test_unreadable_input_is_not_reported_as_third_party_only(self):
        """抓包目录读不进来时，条目不能记成 `third-party-only`。

        规格 §六 的红线：`failed`（没读进来）与 `verified_in_input=false`（读进来了但对不上）
        必须分开。若一份输入都没读到，却把 humble 的每条都标成"仅第三方"，
        读者会以为"我们查了、但没报" —— 那是把"没查"说成"没报"，
        与本项目从 2.5 起一直在防的 not-applicable / clean 混用是同一个错误。
        """
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        missing_dir = self.dir / "no_such_dir"
        payload = self.ingest_json("humble", humble, "--input", missing_dir, expect_rc=None)
        summary = payload.get("summary") or {}
        # 前置：确实一份输入都没读进来（否则这条用例测的不是这个场景）
        self.assertGreaterEqual(summary.get("inputs_failed", 0), 1,
                                f"3.0-A §六：读失败必须被计数，实际 summary={summary}")
        self.assertEqual(summary.get("inputs_ok", 0), 0,
                         f"前置：本场景应一份输入都没读成功，实际 {summary.get('inputs_ok')}")
        self.assertFalse(summary.get("reconciled"),
                         "3.0-A §六：一份输入都没读进来，却声称已对账（reconciled=true）")
        for entry in self.entries(payload):
            with self.subTest(header=(entry.get("raw") or {}).get("Header")):
                self.assertNotEqual(
                    entry.get("agreement"), "third-party-only",
                    "3.0-A §六：读不进来不等于「我们没报」。"
                    f"该条目被标成 third-party-only（{entry.get('agreement')}），"
                    "把 failed 混成了 verified_in_input=false")

    def test_unreadable_input_still_reports_failure(self):
        """读失败必须被明确报出来（这一半实现已经做到，钉住防退）。"""
        humble = self.write_humble(make_humble(missing=["Referrer-Policy"]))
        missing_dir = self.dir / "no_such_dir"
        payload = self.ingest_json("humble", humble, "--input", missing_dir, expect_rc=None)
        summary = payload.get("summary") or {}
        self.assertGreaterEqual(summary.get("inputs_failed", 0), 1,
                                f"3.0-A §六：summary 必须给出 inputs_failed，实际 {summary}")


# ===========================================================================
# 3.0-A.2 裁决（`1e6d890`）：V1 读失败语义 / V2 退出码三档 / V3 结构不许随情形消失
#
# V1  inputs_ok==0 → reconciled=false 且 third_party_only==0
#     （`third-party-only` 的意思是我们**查了没报**；一份输入都没读进来时是**没查**）
# V2  rc：全部成功 0 / 部分失败 1 / 一份都没读进来 2（与 2.4 的零输入 rc=2 对齐）
# V3  顶层键集合固定，未对账时 sections.* 是空列表而不是缺键；Markdown 必须写
#     "本次 0 份输入被读取，本节不代表我们漏报"
#
# 结构随情形变形是本项目栽过的坑（`coverage` 键曾经二选一），下游只能靠 KeyError 发现。
# ===========================================================================
REQUIRED_TOP_LEVEL = (
    "source", "humble_file", "entries", "deprecated_known", "reconciled_input",
    "sections", "out_of_scope_section", "summary",
    # 3.0-A.3-W2：`contradictions` 永远存在（可以为空数组），不是可选键
    "contradictions",
    # 未对账/读失败时的说明键；要求它在**所有**情形都在（内容可空）
    "note",
)
REQUIRED_SECTIONS = ("both", "third_party_only", "ours_only")


class IngestV2Case(IngestCase):
    """V2/V3 的公共脚手架：四种输入情形（无 --input / 全成功 / 部分失败 / 全失败）。"""

    def humble_path(self):
        return self.write_humble(make_humble(missing=["Referrer-Policy"]))

    def good_dir(self):
        return self.write_capture_dir()

    def mixed_dir(self):
        folder = self.dir / "mixed"
        folder.mkdir(exist_ok=True)
        (folder / "a.raw").write_bytes(CAPTURE.encode("latin-1"))
        (folder / "b.raw").write_bytes(b"this is not a capture at all\n")
        return folder

    def empty_dir(self):
        folder = self.dir / "empty"
        folder.mkdir(exist_ok=True)
        return folder

    def missing_dir(self):
        return self.dir / "no_such_dir"

    def run_case(self, *args):
        return self.run_cli("humble", self.humble_path(), "--format", "json", *args,
                            expect_rc=None)


class TestExitCodes(IngestV2Case):
    """V2：退出码三档，与 2.4 的约定一致。"""

    def test_all_inputs_ok_is_zero(self):
        proc = self.run_case("--input", self.good_dir())
        self.assertEqual(proc.returncode, 0,
                         f"V2：全部输入读成功应 rc=0，实际 {proc.returncode}")

    def test_partial_failure_is_one(self):
        """部分失败：有读成功的、也有读失败的 → rc=1。"""
        proc = self.run_case("--input", self.mixed_dir())
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
        summary = payload.get("summary") or {}
        self.assertGreaterEqual(summary.get("inputs_failed", 0), 1,
                                f"前置：该样本必须真的有一份读失败，实际 summary={summary}")
        self.assertGreaterEqual(summary.get("inputs_ok", 0), 1,
                                "前置：该样本必须至少有一份读成功")
        self.assertEqual(proc.returncode, 1,
                         f"V2：部分失败应 rc=1，实际 {proc.returncode}")

    def test_no_input_read_is_two(self):
        """一份都没读进来 → rc=2（与 2.4 的「零输入 rc=2」同语义：根本没检查成）。"""
        proc = self.run_case("--input", self.missing_dir())
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
        summary = payload.get("summary") or {}
        self.assertEqual(summary.get("inputs_ok", None), 0,
                         f"前置：本场景应一份输入都没读成功，实际 {summary}")
        self.assertEqual(proc.returncode, 2,
                         f"V2：一份都没读进来应 rc=2（不是 0，也不是 1），实际 {proc.returncode}")

    def test_without_input_flag_is_zero(self):
        """不给 --input 不是失败：那是"没对账"，不是"对账出错"。"""
        proc = self.run_case()
        self.assertEqual(proc.returncode, 0,
                         f"V2：未指定 --input 应 rc=0，实际 {proc.returncode}")


class TestOutputStructureIsFixed(IngestV2Case):
    """V3：四种情形下顶层键集合必须一致，`sections` 不许消失。"""

    def payloads(self):
        cases = {
            "无 --input": (),
            "全成功": ("--input", self.good_dir()),
            "部分失败": ("--input", self.mixed_dir()),
            "一份没读到": ("--input", self.missing_dir()),
        }
        for label, args in cases.items():
            proc = self.run_case(*args)
            self.assertTrue(proc.stdout.strip(),
                            f"V3：{label} 情形下必须仍产出 JSON（结构不许塌成只剩 stderr）")
            yield label, json.loads(proc.stdout)

    def test_required_keys_present_in_every_case(self):
        for label, payload in self.payloads():
            with self.subTest(case=label):
                missing = [key for key in REQUIRED_TOP_LEVEL if key not in payload]
                self.assertEqual(missing, [],
                                 f"V3：{label} 情形缺顶层键 {missing}（键集合必须固定）")

    def test_sections_has_three_lists_in_every_case(self):
        for label, payload in self.payloads():
            with self.subTest(case=label):
                sections = payload.get("sections")
                self.assertIsInstance(sections, dict,
                                      f"V3：{label} 情形下 sections 必须是 dict，实际 {type(sections)}")
                for name in REQUIRED_SECTIONS:
                    self.assertIn(name, sections,
                                  f"V3：{label} 情形下 sections 缺 {name!r}（未对账时应为空列表）")
                    self.assertIsInstance(sections[name], (list, dict),
                                          f"V3：{label} 情形下 sections[{name!r}] 应是列表")

    def test_key_sets_are_identical_across_cases(self):
        """四种情形的顶层键集合必须**完全相同**（不是包含关系）。"""
        sets = {label: set(payload) for label, payload in self.payloads()}
        baseline = sets["全成功"]
        for label, keys in sets.items():
            with self.subTest(case=label):
                self.assertEqual(keys, baseline,
                                 f"V3：{label} 与「全成功」的顶层键集合不一致："
                                 f"多={sorted(keys - baseline)} 少={sorted(baseline - keys)}")

    def test_sections_unit_field_present(self):
        """V3：`sections.*` 的 `unit` 字段也要在（读者要知道"条"还是"项"）。

        缺 sections 时给明确失败信息，而不是让用例 KeyError —— 报错和断言红
        对排查的指向完全不同：前者像是"测试写错"，后者才是"契约不合"。
        """
        for label, payload in self.payloads():
            with self.subTest(case=label):
                sections = payload.get("sections")
                self.assertIsInstance(sections, dict,
                                      f"V3：{label} 情形下 sections 缺失，无法检查 unit")
                for name in REQUIRED_SECTIONS:
                    section = sections.get(name)
                    self.assertIsNotNone(section,
                                         f"V3：{label} 情形下 sections[{name!r}] 缺失")
                    if isinstance(section, dict):
                        self.assertIn("unit", section,
                                      f"V3：sections[{name!r}] 必须带 unit 字段")

    # V3 要求的是**逐字**判据（裁决 3.0-A.2 原文），不是"意思到了就行"：
    #   本次 0 份输入被读取，本节不代表我们漏报
    # 放在「仅第三方」节标题下面第一行；对账成功时这句**不出现**。
    # 主管明确：如果实现给的字不一样，报上去让一边改，不要自己改断言。
    NO_INPUT_SENTENCE = "本次 0 份输入被读取，本节不代表我们漏报"
    REQUIRED_MD_SECTIONS = ("双方一致", "仅第三方", "仅我们自己", "范围外")

    def unreconciled_markdown(self):
        proc = self.run_cli("humble", self.humble_path(), "--input", self.missing_dir(),
                            expect_rc=None)
        return proc.stdout

    def section_body(self, markdown, title):
        """取某个 `## 标题` 下的正文（到下一个 `## ` 为止）。"""
        lines = markdown.splitlines()
        start = None
        for index, line in enumerate(lines):
            if line.startswith("## ") and title in line:
                start = index + 1
                break
        self.assertIsNotNone(start, f"V3：Markdown 缺「{title}」这一节，实际输出：{markdown[:600]}")
        body = []
        for line in lines[start:]:
            if line.startswith("## "):
                break
            body.append(line)
        return chr(10).join(body)

    def test_four_sections_rendered_when_unreconciled(self):
        """未对账时四节都要渲染（不是整段消失）——JSON 键集合修好不代表人读输出也修好。"""
        markdown = self.unreconciled_markdown()
        for title in self.REQUIRED_MD_SECTIONS:
            with self.subTest(section=title):
                # 只要求“以某一级标题渲染”，不绑 # 的层数 —— 绑层数会在改版时假红
                self.assertRegex(markdown, rf'(?m)^#{{2,4}}\s*{title}',
                                 f"V3：未对账时「{title}」节必须仍然渲染，实际输出 {markdown[:600]!r}")

    def test_verbatim_no_input_sentence_under_third_party_section(self):
        """逐字断言：该句必须在「仅第三方」节标题下面（节体内）。"""
        markdown = self.unreconciled_markdown()
        body = self.section_body(markdown, "仅第三方")
        self.assertIn(self.NO_INPUT_SENTENCE, body,
                      f"V3：该句必须逐字出现在「仅第三方」节内，实际节内容 {body[:300]!r}")

    def test_header_line_reports_zero_inputs(self):
        """表头要有一行 `- 我们的输入：0 份（ok 0 / failed 1）` 的等价事实。"""
        markdown = self.unreconciled_markdown()
        self.assertRegex(markdown, r"我们的输入[:：]\s*0\s*份",
                         f"V3：表头必须写明我们的输入为 0 份，实际输出 {markdown[:400]!r}")
        self.assertRegex(markdown, r"ok\s*0",
                         f"V3：表头必须给出 ok 计数，实际输出 {markdown[:400]!r}")
        self.assertRegex(markdown, r"failed\s*1",
                         f"V3：表头必须给出 failed 计数，实际输出 {markdown[:400]!r}")

    def test_sentence_absent_when_reconciled(self):
        """反向：对账成功时不得出现该句（否则读者会以为又没读到输入）。"""
        proc = self.run_cli("humble", self.humble_path(), "--input", self.good_dir(),
                            expect_rc=None)
        self.assertNotIn(self.NO_INPUT_SENTENCE, proc.stdout,
                         "V3 反向：对账成功时该句不应出现")

class TestReadFailureIsNotThirdPartyOnly(IngestV2Case):
    """V1：`inputs_ok==0` 时不得记 `third-party-only`，也不得声称已对账。"""

    def test_summary_zeroes_third_party_only(self):
        proc = self.run_case("--input", self.missing_dir())
        payload = json.loads(proc.stdout)
        summary = payload["summary"]
        self.assertEqual(summary.get("inputs_ok"), 0,
                         f"前置：本场景一份输入都没读成功，实际 {summary}")
        self.assertFalse(summary.get("reconciled"),
                         "V1：一份输入都没读进来却声称已对账")
        self.assertEqual(summary.get("third_party_only"), 0,
                         "V1：读失败不等于「我们查了没报」，third_party_only 必须为 0")
        self.assertEqual(summary.get("verified"), 0,
                         "V1：没读过任何输入，verified 必须为 0")

    def test_entries_are_not_agreement_third_party_only(self):
        proc = self.run_case("--input", self.missing_dir())
        payload = json.loads(proc.stdout)
        for entry in self.entries(payload):
            with self.subTest(header=(entry.get("raw") or {}).get("Header")):
                self.assertNotEqual(entry.get("agreement"), "third-party-only",
                                    "V1：读不进来不等于「我们没报」")

    def test_partial_failure_may_still_label_third_party_only(self):
        """反向：只要至少有一份输入读成功，"仅第三方"就是合法结论（不能一刀切禁掉）。"""
        proc = self.run_case("--input", self.mixed_dir())
        payload = json.loads(proc.stdout)
        self.assertGreaterEqual(payload["summary"].get("inputs_ok", 0), 1,
                                "前置：本场景应至少有一份输入读成功")
        # 不限定具体条数，只要求这种情形下允许出现 third_party_only（不强制为 0）
        self.assertIn("third_party_only", payload["summary"],
                      "V1 反向：部分成功时该字段仍须存在")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
