# -*- coding: utf-8 -*-
"""P0-3：`header.missing-hsts` 的语义 = 「HSTS 保护是否生效」，而不是「头在不在」。

起因（V2 实测、我复现）：`Strict-Transport-Security: max-age=abc`、空值、只写
`includeSubDomains` 三种写法下，`missing-hsts` 停在 `checked` → 覆盖率读成 `clean`
（"检查过、没问题"），而兄弟规则 `hsts-short-max-age` 同时被 `skipped`——两个自家
结论互相打架。RFC 6797 §6.1 要求 UA 忽略不合规的策略头，等同没有下发 HSTS。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _run(text: str):
    """把一份 HTTPS 响应喂给工具，返回 (findings, coverage)。"""
    with tempfile.TemporaryDirectory(prefix="cm-hsts-") as tmp:
        path = pathlib.Path(tmp) / "case.raw"
        path.write_bytes(("# curl_url: https://a.test/\n" + text).encode("utf-8"))
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(path),
             "--no-timestamp", "--format", "json"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-300:]
        data = json.loads(proc.stdout)
        coverage = (data["inputs"][0].get("coverage") or {})
        return data["findings"], coverage


def _resp(sts: str) -> str:
    return ("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            f"{sts}Content-Length: 1\r\n\r\nx")


class TestInvalidHstsIsNotClean(unittest.TestCase):
    """三种"头存在但无效"必须出信号，不许停在 clean。"""

    def test_non_numeric_max_age(self):
        findings, cov = _run(_resp("Strict-Transport-Security: max-age=abc\r\n"))
        self.assertEqual(cov.get("header.missing-hsts"), "hit")
        self.assertTrue(any(f["rule_id"] == "header.missing-hsts" for f in findings))

    def test_empty_value(self):
        findings, cov = _run(_resp("Strict-Transport-Security: \r\n"))
        self.assertEqual(cov.get("header.missing-hsts"), "hit")

    def test_missing_max_age_directive(self):
        findings, cov = _run(_resp("Strict-Transport-Security: includeSubDomains\r\n"))
        self.assertEqual(cov.get("header.missing-hsts"), "hit")

    def test_evidence_is_the_header_line(self):
        findings, _ = _run(_resp("Strict-Transport-Security: max-age=abc\r\n"))
        hit = [f for f in findings if f["rule_id"] == "header.missing-hsts"][0]
        self.assertIn("max-age=abc", hit["evidence"])

    def test_title_is_not_lying_about_absence(self):
        """V2 的核心判据：`title` 是唯一会被单独截取展示的字段，
        三种"存在但无效"的形态里不许出现"缺少"。"""
        cases = {
            "max-age=abc": "HSTS 已声明但无效（无可解析的 max-age）",
            "": "HSTS 已声明但无效（无可解析的 max-age）",
            "includeSubDomains": "HSTS 已声明但无效（无可解析的 max-age）",
            "max-age=0": "HSTS 被显式关闭（max-age=0）",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                findings, _ = _run(_resp(f"Strict-Transport-Security: {value}\r\n"))
                hit = [f for f in findings if f["rule_id"] == "header.missing-hsts"]
                self.assertTrue(hit, f"{value!r} 应出信号")
                title = hit[0]["title"]
                self.assertNotIn("缺少", title)
                self.assertEqual(title, expected)


class TestAbsentHstsTitle(unittest.TestCase):
    def test_absent_uses_declared_wording(self):
        findings, cov = _run(_resp(""))
        self.assertEqual(cov.get("header.missing-hsts"), "hit")
        hit = [f for f in findings if f["rule_id"] == "header.missing-hsts"][0]
        self.assertIn("未声明", hit["title"])
        self.assertNotIn("缺少", hit["title"])


class TestValidFormsStayClean(unittest.TestCase):
    """护栏：七种合法写法一律 clean，不许被这条修复误伤。"""

    VALID = (
        "max-age=31536000",
        "max-age=31536000; includeSubDomains",
        "max-age=31536000; includeSubdomains; preload",
        "max-age=15552000; includeSubDomains",
        "max-age=106384710; includeSubDomains; preload",
        "max-age=60",                       # 短但合法：由 hsts-short-max-age 负责
        "max-age=\"31536000\"; includeSubDomains",
    )

    def test_valid_forms_are_clean(self):
        for value in self.VALID:
            with self.subTest(value=value):
                findings, cov = _run(_resp(f"Strict-Transport-Security: {value}\r\n"))
                self.assertEqual(cov.get("header.missing-hsts"), "clean",
                                 f"{value} 是合法写法，不该被报成未生效")
                self.assertFalse(
                    [f for f in findings if f["rule_id"] == "header.missing-hsts"])

    def test_short_max_age_keeps_its_own_rule(self):
        findings, cov = _run(_resp("Strict-Transport-Security: max-age=60\r\n"))
        self.assertEqual(cov.get("header.missing-hsts"), "clean")
        self.assertTrue(any(f["rule_id"] == "header.hsts-short-max-age" for f in findings))


if __name__ == "__main__":
    unittest.main()
