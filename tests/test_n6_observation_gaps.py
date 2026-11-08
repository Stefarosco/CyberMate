"""N6：把「观测缺失」形态扩到 E2 的两类之外，把边界钉死。

## E2 留下的空白

台账 E2 自己写着：「只覆盖这两类形态（无响应 / 无请求），不等于全部输入空间」。
本批补了 5 种新形态，并且**发现了一个新缺陷（N10）**。

## 本文件钉的三件事

1. **安全形态确实安全**：通道缺失时，相关规则不得给 `clean` / `hit`。
   `A0`（头块完整但零个头）、`B`（正文 0 字节）、`C`（chunked 截断）、`G`（无 URL 行）都成立。
2. **对照组证明判据不是「一律不许 hit」**：`A0` 与 `A` 字节只差一个空行，
   但 `A0` 的 `hit` 是**对的**（服务器确实没发头），`A` 的 `hit` 是**错的**（抓包被截断）。
   把两者一起钉住，才说明判据抓的是"证据有没有"，不是"结果符不符合预期"。
3. **N10 的现状锚**：`A` 当前有 9 条规则给出确定性结论，本文件把它们逐个写死。
   **修好 N10 之后，这条用例会红**——那时的正确做法是把它改成断言 `ok` 并记一笔，
   而不是删掉它。

## 天然歧义不判通过

`D`（第二笔无响应）、`E`（HAR 缺 response 键）、`F`（HAR 头数组为空）三种，
"观测没记下来"和"确实没有"在数据里长得一样。本文件断言它们被标成 `ambiguous`，
**不许**被当成 ok。
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "probes"))

import probe_n6_gaps as probe  # noqa: E402


def run_all():
    results = {}
    for name, spec in probe.FIXTURES.items():
        results[name] = probe.run_case(name, spec["data"], spec["missing"], spec["ambiguous"])
    results["E_HAR缺response"] = probe.run_case(
        "E_HAR缺response", probe.json.dumps(probe.HAR_NO_RESPONSE).encode("utf-8"),
        {"response_headers", "set_cookie"}, True, ".har")
    results["F_HAR头为空数组"] = probe.run_case(
        "F_HAR头为空数组", probe.json.dumps(probe.HAR_EMPTY_HEADERS).encode("utf-8"),
        {"response_headers", "set_cookie"}, True, ".har")
    return results


class TestObservationGaps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_all()

    def test_safe_forms_have_no_confident_verdict(self):
        safe = ["A0_零头但头块完整", "B_正文0字节", "C_chunked截断", "G_无URL行"]
        for name in safe:
            with self.subTest(form=name):
                self.assertEqual(self.results[name]["verdict"], "ok",
                                 f"{name} 出现确定性结论：{self.results[name]['offending']}")

    def test_zero_headers_with_terminated_block_is_correctly_hit(self):
        """对照组：头块完整 + 零个头 → 判 hit 是对的。"""
        cov = probe.coverage_of(probe.FIXTURES["A0_零头但头块完整"]["data"])[0]
        self.assertEqual(cov["header.missing-nosniff"], "hit")

    def test_truncated_header_block_is_the_known_gap_n10(self):
        """N10 现状锚：头块未终止时，9 条规则给了确定性结论。

        修好 N10 后本用例会红 —— 请改成断言 ok 并把 N10 从台账划掉，别删用例。
        """
        offending = {row["rule"]: row["state"] for row in self.results["A_头块未终止"]["offending"]}
        self.assertEqual(offending, {
            "header.cache-on-sensitive": "clean",
            "header.csp-missing": "hit",
            "header.missing-coep": "hit",
            "header.missing-coop": "hit",
            "header.missing-frame-options": "hit",
            "header.missing-nosniff": "hit",
            "header.missing-permissions-policy": "hit",
            "header.missing-referrer-policy": "hit",
            "header.server-version-leak": "clean",
        })

    def test_ambiguous_forms_are_labelled_not_passed(self):
        for name in ("D_第二笔无响应", "E_HAR缺response", "F_HAR头为空数组"):
            with self.subTest(form=name):
                self.assertEqual(self.results[name]["verdict"], "ambiguous",
                                 f"{name} 被当成通过 —— 观测缺失不等于真的没有")

    def test_total_rule_count_is_stable(self):
        """任何形态下规则总数都应是 34 —— 少了说明有规则没参与判分。"""
        for name, row in self.results.items():
            with self.subTest(form=name):
                self.assertEqual(row.get("rules"), 34)


if __name__ == "__main__":
    unittest.main()
