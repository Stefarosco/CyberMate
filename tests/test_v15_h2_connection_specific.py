"""HTTP/2 的连接专属头：纯文本头就能判的协议违规（RFC 9113 §8.2.2）。

为什么值得单独一条规则：这是本工具在 HTTP/2 上**唯一不需要帧层语义**就能拿真证据的判据。
其余 HTTP/2 能力（HPACK、多路复用、SETTINGS）明确不做。

四条边界必须都守：
1. h2 响应里出现 connection / keep-alive / transfer-encoding … → 报，证据取该头原文；
2. 同样的头出现在 HTTP/1.1 响应里 → 不报（那是合法用法）；
3. h2 里的 `te: trailers` → 不报（唯一允许的取值）；
4. h2 里缺这些头 → 本条记为 clean（看过且正确），不能记成「没评估」。
"""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import analyzer as az    # noqa: E402
import http_parser as hp  # noqa: E402

RULE = "header.h2-connection-specific"


def analyze(text: bytes):
    """走 loader（raw 容器）→ analyzer，跟 CLI 的路径一致。"""
    import tempfile

    import loader as ld

    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "sample.raw"
        path.write_bytes(text)
        loaded = ld.load_exchange(path)
    return az.analyze(loaded.exchange, https_hint=True)


def response_only(version: str, headers: str) -> bytes:
    return (f"{version} 200 OK\r\n{headers}\r\n").encode("latin-1")


class TestH2ConnectionSpecific(unittest.TestCase):

    def test_h2_with_connection_header_is_reported(self):
        report = analyze(response_only(
            "HTTP/2",
            "content-type: text/html\r\nconnection: keep-alive\r\ntransfer-encoding: chunked\r\n",
        ))
        rows = [f for f in report.findings if f.rule_id == RULE]
        self.assertEqual(len(rows), 2, f"应报 2 条，实际 {[f.evidence for f in rows]}")
        evidences = {f.evidence for f in rows}
        self.assertIn("connection: keep-alive", evidences)
        self.assertIn("transfer-encoding: chunked", evidences)
        for finding in rows:
            self.assertEqual(finding.severity, "low")
            self.assertIn("RFC 9113", finding.rationale)
            self.assertIn("取决于", finding.rationale,
                          "影响必须写成条件式，不能断言「一定出问题」")
        import actions  # noqa: E402
        self.assertIn("不等于存在漏洞", actions.ACTIONS[RULE].impact,
                      "impact 必须显式否认「就是漏洞」这一读法")

    def test_http1_is_not_reported(self):
        report = analyze(response_only(
            "HTTP/1.1",
            "content-type: text/html\r\nconnection: keep-alive\r\n",
        ))
        self.assertEqual([f for f in report.findings if f.rule_id == RULE], [],
                         "HTTP/1.1 里的 connection 是合法用法，不能报")
        self.assertNotEqual(report.coverage.get(RULE), "clean",
                            "非 h2 输入不该把这条记成 clean——那会让人以为看过")

    def test_te_trailers_is_allowed(self):
        report = analyze(response_only("HTTP/2", "content-type: text/html\r\nte: trailers\r\n"))
        self.assertEqual([f for f in report.findings if f.rule_id == RULE], [],
                         "`te: trailers` 是 RFC 9113 唯一允许的取值")

    def test_te_gzip_is_reported(self):
        report = analyze(response_only("HTTP/2", "content-type: text/html\r\nte: gzip\r\n"))
        self.assertEqual(len([f for f in report.findings if f.rule_id == RULE]), 1)

    def test_clean_h2_without_forbidden_headers(self):
        report = analyze(response_only("HTTP/2", "content-type: text/html\r\n"))
        self.assertEqual([f for f in report.findings if f.rule_id == RULE], [])
        self.assertEqual(report.coverage.get(RULE), "clean",
                         "h2 且没有禁用头 → 记 clean（确实看过），不是 not-applicable")

    def test_rule_is_registered_everywhere(self):
        import actions  # noqa: E402

        self.assertIn(RULE, az.RULE_IDS)
        self.assertIn(RULE, actions.ACTIONS)
        self.assertIn(RULE, az._RESPONSE_HEADER_RULES)


if __name__ == "__main__":
    unittest.main()
