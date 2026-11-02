"""A5：通道线索的两种收口。

① 抓包判出通道、用户显式 `--https-hint` 与它相反时：**以抓包为准**，且必须出一条
   message_warnings（不许静默）。
② 通道判不出的输入里，响应头含 STS / Alt-Svc:443 的数量要在报告里现算并写出来，
   并写明它**不是传输层证据**（可见化，不改判定）。
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import loader as ld      # noqa: E402
import report as rp      # noqa: E402

REAL = PROJECT_ROOT / "data" / "real"
CAPTURE_HTTPS = REAL / "curl_curlse.curl"     # URL 前缀 https:// → 抓包证据
CAPTURE_UNKNOWN = REAL / "py_github_head.raw"  # origin-form raw：判不出
NO_CLUE = REAL / "py_httpbin_gzip.raw"        # 响应头既无 STS 也 Alt-Svc

SENTENCE_HEAD = "；其中 "
SENTENCE_TAIL = ("项响应头含 `Strict-Transport-Security` 或 `Alt-Svc`（含 :443），"
                 "可作为你判断通道的线索，但不是传输层证据")


def analyze(name, hint="auto"):
    path = name if isinstance(name, Path) else REAL / name
    return rp.analyze_input(path, Path(path).name, https_hint=hint)


def render(args):
    import io
    from contextlib import redirect_stdout
    out = Path(tempfile.mkdtemp()) / "r.md"
    with redirect_stdout(io.StringIO()):
        rc = rp.main([*args, "--no-timestamp", "--format", "markdown", "-o", str(out)])
    assert rc == 0, f"报告生成失败 rc={rc}"
    return out.read_text(encoding="utf-8")


def clue_count_from_disk():
    """独立复算 M：数「通道未判定 + 响应头有线索」的输入（不调报告层函数）。"""
    count = 0
    for path in sorted(REAL.glob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        try:
            loaded = ld.load_exchange(path)
        except Exception:                                   # noqa: BLE001
            continue
        if loaded.scheme:
            continue
        has_sts = has_alt = False
        for tx in loaded.exchange.transactions:
            if tx.response is None:
                continue
            if tx.response.headers.get_all("Strict-Transport-Security"):
                has_sts = True
            for name, value in tx.response.headers.pairs:
                if name.strip().lower() == "alt-svc" and ":443" in value:
                    has_alt = True
        if has_sts or has_alt:
            count += 1
    return count


class TestHintConflict(unittest.TestCase):

    def test_capture_wins_and_warns(self):
        res = analyze(CAPTURE_HTTPS, "no")
        self.assertEqual(res.scheme, "https", "报告里写的通道必须是抓包判出的那个")
        self.assertEqual(res.coverage.get("header.missing-hsts"), "clean",
                         "判定层也必须按抓包算；写成 not-applicable 就是没改")
        warnings = [w.get("warning", "") for w in res.message_warnings]
        hits = [w for w in warnings if "抓包里的协议是 https" in w]
        self.assertTrue(hits, f"冲突必须留一条 message_warnings，实际 {warnings}")
        self.assertIn("HSTS 类规则按 https 判定", hits[0])
        self.assertIn("--https-hint no", hits[0])

    def test_no_warning_when_capture_cannot_tell(self):
        res = analyze(CAPTURE_UNKNOWN, "no")
        warnings = [w.get("warning", "") for w in res.message_warnings]
        self.assertFalse([w for w in warnings if "抓包里的协议是" in w],
                         "抓包判不出通道时不存在冲突，不该报警")
        self.assertEqual(res.scheme, "http", "判不出时仍按用户声明显示（既有行为）")

    def test_hint_matching_capture_is_silent(self):
        res = analyze(CAPTURE_HTTPS, "yes")
        warnings = [w.get("warning", "") for w in res.message_warnings]
        self.assertFalse([w for w in warnings if "抓包里的协议是" in w])
        self.assertEqual(res.coverage.get("header.missing-hsts"), "clean")


class TestClueVisibility(unittest.TestCase):

    def test_sentence_counts_from_data(self):
        text = render([str(REAL)])
        expected = clue_count_from_disk()
        self.assertGreater(expected, 0, "前置条件不成立：语料里没有带线索的输入")
        needle = f"{SENTENCE_HEAD}{expected} {SENTENCE_TAIL}"
        self.assertIn(needle, text, f"报告里没有算出 M={expected} 的那句话")

    def test_count_is_computed_not_hardcoded(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(REAL / CAPTURE_UNKNOWN.name, tmp)
            shutil.copy(REAL / NO_CLUE.name, tmp)
            text = render([tmp])
            self.assertIn(f"{SENTENCE_HEAD}1 {SENTENCE_TAIL}", text,
                          "两份输入里只有一份带线索，必须写 1")
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(REAL / NO_CLUE.name, tmp)
            text = render([tmp])
            self.assertNotIn(SENTENCE_TAIL, text, "没有线索时不许凭空写出这句话")

    def test_sentence_says_not_transport_evidence(self):
        text = render([str(REAL)])
        line = [l for l in text.splitlines() if "通道未判定" in l]
        self.assertTrue(line)
        self.assertIn("但不是传输层证据", line[0])
        self.assertIn("没报不代表没问题", line[0], "原有那句必须保留")


if __name__ == "__main__":                              # pragma: no cover
    unittest.main()
