# -*- coding: utf-8 -*-
"""§7.13：标题里的形态断言必须与本规则的前提同源（条件式判据，不是禁词表）。

为什么要条件式：`header.missing-corp` 的门是 `if is_2xx and not is_html`，
而三条跨域头共用 `_emit_cross_origin_missing()`，旧版 helper 在"缺头"分支里写死
`f"HTML 响应未声明 {header_name}"` → CORP 的每条 title 都断言"本响应是 HTML"，
与它自己的门槛**互斥**（不是措辞不准）。真实语料 `data/real` 上 9 条全是这句。

为什么不用禁词表：子串判据 `"HTML 响应" in title` 会把修好后的正确措辞
「**非 HTML 响应**未声明 …」一起误杀。所以改成"先把否定式折叠掉，再判形态"，
并且**门从 `analyzer.CROSS_ORIGIN_TITLE_TYPE` 取**，不在测试里另写一份——
两边各写一份时会在同时出错的情况下互相背书。

写法跟随 test_v16_cross_origin_titles：经由 CLI 跑一份真文件
（直接 `analyze(parse_http_transactions(...))` 会拿到 0 条 finding，测出来全绿但什么都没验）。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import analyzer  # noqa: E402

GATE = {rule_id: gate for rule_id, (gate, _word) in analyzer.CROSS_ORIGIN_TITLE_TYPE.items()}


def type_claim(title: str) -> str:
    """把 title 归到 html / non-html / none 三类。

    先折叠否定式再判，否则「非 HTML 响应」会被判成 html（真实假绿）。
    `none` = 没提类型，永远合法。
    """
    s = (title or "").replace("非 HTML", "非HTML").replace("非 文档", "非文档")
    if "非HTML" in s or "非文档" in s:
        return "non-html"
    if "HTML" in s or "文档" in s or "网页" in s:
        return "html"
    return "none"


def _findings(headers, content_type="text/html; charset=utf-8", status="200 OK") -> list:
    response = [f"HTTP/1.1 {status}"]
    if content_type is not None:
        response.append(f"Content-Type: {content_type}")
    response += [f"{name}: {value}" for name, value in headers]
    text = ("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
            + "\r\n".join(response) + "\r\nContent-Length: 1\r\n\r\nx")
    with tempfile.TemporaryDirectory(prefix="cm-tt-") as tmp:
        path = pathlib.Path(tmp) / "case.raw"
        path.write_bytes(("# curl_url: https://a.test/\n" + text).encode("utf-8"))
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(path),
             "--no-timestamp", "--format", "json", "--redact"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-400:]
        out = proc.stdout
        return json.loads(out[out.find("{"):])["findings"]


def _titles(findings, rule_id):
    return [f["title"] for f in findings if f["rule_id"] == rule_id]


class TestTypeClaimClassifier(unittest.TestCase):
    """七条反向锚：每一条都对应一个真实假红/假绿。"""

    CASES = (
        ("HTML 响应未声明 CORP", "html"),               # 旧 CORP 标题：该红
        ("非 HTML 响应未声明 CORP", "non-html"),         # 子串禁词表会在这里误杀
        ("非 HTML 资源未声明 CORP", "non-html"),         # 现行 spec.title
        ("未声明 CORP", "none"),                        # 没提类型 = 合法
        ("COOP 缺失或被显式关闭", "none"),
        ("文档型响应未声明 X-Frame-Options", "html"),
        ("非文档响应不需要帧保护", "non-html"),
    )

    def test_seven_reverse_anchors(self):
        for title, want in self.CASES:
            with self.subTest(title=title):
                self.assertEqual(type_claim(title), want)

    def test_gate_table_is_complete(self):
        self.assertEqual(set(GATE), {"header.missing-coop", "header.missing-coep",
                                     "header.missing-corp"})
        self.assertTrue(set(GATE.values()) <= {"html", "non-html"})
        self.assertEqual(GATE["header.missing-corp"], "non-html")


class TestCorpTitleMatchesGate(unittest.TestCase):

    def test_non_html_response_never_claims_html(self):
        """真实复现：JSON 响应下 CORP 必命中，且标题不许说自己 HTML。"""
        titles = _titles(_findings([("X-Thing", "1")], content_type="application/json"),
                         "header.missing-corp")
        self.assertEqual(len(titles), 1, "前置：非 HTML 的 2xx 响应缺 CORP 应有一条信号")
        claim = type_claim(titles[0])
        self.assertIn(claim, ("none", GATE["header.missing-corp"]),
                      "标题断言了本规则前提禁止的形态：%r → %s" % (titles[0], claim))

    def test_html_response_is_not_judged_for_corp(self):
        """对照：HTML 响应根本不判 CORP（门槛在，标题就不该出现）。"""
        titles = _titles(_findings([("X-Thing", "1")], content_type="text/html"),
                         "header.missing-corp")
        self.assertEqual(titles, [], "HTML 响应不在 CORP 的判定范围内")

    def test_coop_still_claims_html(self):
        """对照：COOP 的门确实是 HTML，标题说 HTML 是对的。"""
        titles = _titles(_findings([("X-Thing", "1")], content_type="text/html"),
                         "header.missing-coop")
        self.assertEqual(len(titles), 1, "前置：缺 COOP 应有一条信号")
        self.assertEqual(type_claim(titles[0]), "html")


if __name__ == "__main__":
    unittest.main()
