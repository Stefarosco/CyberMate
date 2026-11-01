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
            # 不能用 `"h2" in text` 当反空过守卫：原文状态行就是 `h2 200`，
            # 哪怕归一被整段删掉它也满足。必须要求**归一后的**版本串出现。
            self.assertIn("HTTP/2.0", loaded.canonical_text,
                          "规范化文本里必须有归一后的 HTTP/2.0（否则上面的相等可能是两条都空）")

    def test_har_version_alias_reaches_the_reader(self):
        """归一必须留痕，**而且读者要看得到**。

        3BOT：这条原来的断言只查到 `loaded.notes`（loader 层），而 docstring 写的是
        "读者要知道"——**断言比它的承诺短了一层**。而当时那条 note 根本不进报告。
        所以这里把断言推到最后一层：渲染出来的 Markdown 里必须能找到它。
        """
        import report as rp
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "r.md"
            self.assertEqual(rp.main([str(H2 / PAIRS[0][1]), "--no-timestamp",
                                      "-o", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
        self.assertIn("输入注记", text, "报告里必须有输入注记这一行")
        self.assertRegex(text, r"归一为 HTTP/2\.0", "读者必须能看到版本串被归一过")
        # 注记说"归一"，证据就不能印原文：否则同一份报告自相矛盾
        self.assertIn("HTTP/2.0 200", text, "证据行必须写归一后的版本串")
        self.assertNotIn("`h2 200`", text, "证据行不许残留未归一的 `h2 200`")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
