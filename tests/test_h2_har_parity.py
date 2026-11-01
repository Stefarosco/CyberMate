"""格式无关性：同一批真实头，raw 入口与 HTTP/2 HAR 入口必须得到同样的判定。

为什么这条比"再抓一批 h2 语料"更重要：

* 本工具**不解析帧层/HPACK**，真抓 h2 帧没有增量信息；
* 客户最常见的输入是浏览器导出的 HAR，而 Chrome 在 h2 站点上写 `"httpVersion": "h2"`；
* 所以真正要证明的是：**换一个容器（HAR）与版本串（h2），判据不变形。**

判据：两份输入的 `(rule_id, where)` 集合必须完全相等——不是"都有结果"，是**一模一样**。
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import analyzer as az          # noqa: E402
import loader as ld            # noqa: E402

WIRE = PROJECT_ROOT / "data" / "wire"
H2 = PROJECT_ROOT / "data" / "formats" / "h2"
PAIRS = (
    ("wire_csp-two-headers.raw", "wire_csp-two-headers.h2.har"),
    ("wire_xfo-allow-from.raw", "wire_xfo-allow-from.h2.har"),
    ("wire_cookie-samesite-empty.raw", "wire_cookie-samesite-empty.h2.har"),
)


def verdicts_of(path: Path):
    loaded = ld.load_exchange(path)
    report = az.analyze(loaded.exchange, https_hint=True)
    return {(finding.rule_id, finding.where) for finding in report.findings}, loaded


class TestRawAndHttp2HarAgree(unittest.TestCase):

    def test_fixtures_exist(self):
        for _, har_name in PAIRS:
            self.assertTrue((H2 / har_name).exists(),
                            f"缺少 h2 语料 {har_name}（跑 python tools/gen_h2_har.py）")

    def test_same_findings_from_both_containers(self):
        for raw_name, har_name in PAIRS:
            raw_set, _ = verdicts_of(WIRE / raw_name)
            har_set, loaded = verdicts_of(H2 / har_name)
            self.assertTrue(raw_set, f"前置：{raw_name} 必须至少有 1 条 finding，否则本用例空过")
            self.assertEqual(
                har_set, raw_set,
                f"{raw_name} 的 raw 与 h2-HAR 判定不一致：仅 raw 有 {raw_set - har_set}，"
                f"仅 HAR 有 {har_set - raw_set}")
            self.assertIn("h2", loaded.canonical_text.lower(),
                          "版本串必须被归一进规范化文本（否则上面的相等可能是两条都空）")

    def test_har_version_alias_noted(self):
        """归一必须留痕：读者要知道工具对版本串做了什么。"""
        _, loaded = verdicts_of(H2 / PAIRS[0][1])
        joined = " ".join(loaded.notes)
        self.assertIn("h2", joined.lower(), f"notes 里应写明版本串归一：{loaded.notes}")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
