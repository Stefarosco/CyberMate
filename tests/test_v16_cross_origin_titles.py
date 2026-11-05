# -*- coding: utf-8 -*-
"""标题必须分形态：头就在包里，就不许说「缺少」。

为什么单独盯 title：它比 rationale 更容易被搬走——报告目录、`--format json` 的
`title` 字段、客户转发截图，取的都是它。正文说清楚了、标题还在撒谎，等于没改。

真实语料里已确认 4 条假 title（两个 cloudflare curl 包 + 两个 wire 构造），
形态都是 `Cross-Origin-Opener-Policy: unsafe-none`：头在包里，标题却写「缺少」。

写法跟随 test_v16_hsts_invalid：**经由 CLI 跑一份真文件**。
直接 analyzer.analyze(parse_http_transactions(...)) 会拿到 0 条 finding
（交易对象不是 analyze 要的 HttpExchange），测出来全绿但什么都没验。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _findings(headers) -> list:
    """把一份 HTML 响应喂给工具，返回 findings（JSON 形态）。"""
    response = ["HTTP/1.1 200 OK", "Content-Type: text/html; charset=utf-8"]
    response += [f"{name}: {value}" for name, value in headers]
    text = ("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
            + "\r\n".join(response) + "\r\nContent-Length: 1\r\n\r\nx")
    with tempfile.TemporaryDirectory(prefix="cm-coop-") as tmp:
        path = pathlib.Path(tmp) / "case.raw"
        path.write_bytes(("# curl_url: https://a.test/\n" + text).encode("utf-8"))
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(path),
             "--no-timestamp", "--format", "json"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        return json.loads(proc.stdout)["findings"]


def _titles(findings, rule_id):
    return [f["title"] for f in findings if f["rule_id"] == rule_id]


class TestCoopTitleMatchesForm(unittest.TestCase):

    def test_absent_header_says_not_declared(self):
        titles = _titles(_findings([("X-Thing", "1")]), "header.missing-coop")
        self.assertEqual(len(titles), 1, "前置：缺 COOP 应有一条信号")
        self.assertNotIn("缺少", titles[0], f"缺头时也不用「缺少」这种口语：{titles[0]!r}")
        self.assertIn("未声明", titles[0])

    def test_unsafe_none_does_not_claim_missing(self):
        titles = _titles(_findings([("Cross-Origin-Opener-Policy", "unsafe-none")]),
                         "header.missing-coop")
        self.assertEqual(len(titles), 1)
        self.assertNotIn("缺少", titles[0],
                         f"头就在包里（unsafe-none），标题不许说「缺少」：{titles[0]!r}")
        self.assertNotIn("未声明", titles[0])
        self.assertIn("unsafe-none", titles[0])
        self.assertIn("关闭", titles[0])

    def test_unsafe_none_with_parameters(self):
        """unsafe-none; report-to=... 这种带参数的写法也要认。"""
        titles = _titles(
            _findings([("Cross-Origin-Opener-Policy", 'unsafe-none; report-to="default"')]),
            "header.missing-coop")
        self.assertEqual(len(titles), 1)
        self.assertNotIn("缺少", titles[0])
        self.assertIn("unsafe-none", titles[0])

    def test_empty_value_is_its_own_form(self):
        titles = _titles(_findings([("Cross-Origin-Opener-Policy", "")]),
                         "header.missing-coop")
        self.assertEqual(len(titles), 1)
        self.assertNotIn("缺少", titles[0], "头存在但值为空，不是「缺少」")
        self.assertIn("空", titles[0])

    def test_effective_value_is_clean(self):
        titles = _titles(_findings([("Cross-Origin-Opener-Policy", "same-origin")]),
                         "header.missing-coop")
        self.assertEqual(titles, [], "same-origin 是生效值，不该报")

    def test_coep_title_also_matches_form(self):
        titles = _titles(_findings([("Cross-Origin-Embedder-Policy", "unsafe-none")]),
                         "header.missing-coep")
        self.assertEqual(len(titles), 1)
        self.assertNotIn("缺少", titles[0])
        self.assertIn("unsafe-none", titles[0])


class TestRationaleFirstSentenceMatchesForm(unittest.TestCase):
    """title 改对了还不够：正文首句也是"第一句"。

    `_CROSS_ORIGIN_HEADERS` 的 why 文案是给「头不存在」写的，开头就是「COOP 缺失：」；
    头存在但写 unsafe-none 时，正文五行之后才说「该头写的是 …」——
    读的人只看第一句，就得到和事实相反的信息。
    """

    def test_unsafe_none_rationale_does_not_start_with_missing(self):
        findings = _findings([("Cross-Origin-Opener-Policy", "unsafe-none")])
        coop = [f for f in findings if f["rule_id"] == "header.missing-coop"][0]
        first = coop["rationale"].split("。")[0]
        self.assertNotIn("缺失", first, f"首句仍在说缺失：{first!r}")
        # 1.6.0 P0-1：首句不仅要"不说缺失"，还要**明确承认已声明**。
        # 原断言钉的是「存在但未生效」——那句只说"存在"，读者要读到第三个从句
        # 才知道"这个头我配了、只是值等于关闭"。现在把它提前到首句。
        self.assertIn("已声明", first)
        self.assertIn("unsafe-none", first)

    def test_empty_value_rationale_says_empty_not_missing(self):
        findings = _findings([("Cross-Origin-Opener-Policy", "")])
        coop = [f for f in findings if f["rule_id"] == "header.missing-coop"][0]
        first = coop["rationale"].split("。")[0]
        self.assertNotIn("缺失", first, f"首句仍在说缺失：{first!r}")
        self.assertIn("值", first)

    def test_absent_header_keeps_missing_wording(self):
        findings = _findings([("X-Thing", "1")])
        coop = [f for f in findings if f["rule_id"] == "header.missing-coop"][0]
        self.assertIn("缺失", coop["rationale"].split("。")[0],
                      "头真的不在时，说「缺失」是对的，别把这条也改没了")


if __name__ == "__main__":
    unittest.main()
