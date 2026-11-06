"""静态样例不许过期。

`docs/样例报告.md` 与 `docs/样例报告-含第三方.md` 是给人看的产物，不是自动生成的：
它们曾经停留在 `工具版本：unknown / 13 条要立刻处理、83 条尽快修…`，
而当时的代码早就跑出 11 / 90 / 36 / 36 / 17——客户对着样例跑工具，会发现两回事。

这条用例把样例的结论句钉在"当前代码现算出来的那句话"上：
**样例一过期就红**，不需要谁记得去重出。
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp     # noqa: E402

SAMPLE_MD = PROJECT_ROOT / "docs" / "样例报告.md"
THIRD_PARTY_MD = PROJECT_ROOT / "docs" / "样例报告-含第三方.md"

HEADLINE = re.compile(r"(\d+) 份报文共 (\d+) 条信号：([^。]+)")


def live_headline() -> str:
    """现跑一次 data/real，取结论句（不带时间戳，保证可比）。"""
    out = subprocess.run([sys.executable, "-m", "src.report", "data/real", "--no-timestamp"],
                         cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert out.returncode == 0, out.stderr[-300:]
    for line in out.stdout.splitlines():
        match = HEADLINE.search(line)
        if match:
            return f"{match.group(1)} 份报文共 {match.group(2)} 条信号：{match.group(3)}"
    raise AssertionError("现跑的报告里找不到结论句")


def sample_headline(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    match = HEADLINE.search(text)
    assert match, f"{path.name} 里找不到结论句"
    return f"{match.group(1)} 份报文共 {match.group(2)} 条信号：{match.group(3)}"


class TestStaticSamplesAreFresh(unittest.TestCase):

    def test_sample_report_matches_live_output(self):
        self.assertEqual(
            sample_headline(SAMPLE_MD), live_headline(),
            "docs/样例报告.md 的结论句与当前代码不一致 → 重出：\n"
            "  python -m src.report data/real --redact --no-timestamp -o docs/样例报告.md\n"
            "  ⚠ 必须带 --redact：不带会把 304 处 Cookie/凭据原文写进对外件"
            "（2026-11-06 实测：不带时与现产物差 8 行，全是被遮的值）")

    def test_third_party_sample_agrees_on_counts(self):
        """含第三方的那份，输入与上面完全相同，因此四类数字必须一致。"""
        self.assertEqual(sample_headline(THIRD_PARTY_MD).split("：", 1)[1],
                         live_headline().split("：", 1)[1],
                         "docs/样例报告-含第三方.md 的结论句过期 → 重出：\n"
                         "  python -m src.ingest zap data/external/zap_example.json "
                         "--input data/real -o agree.json\n"
                         "  python -m src.report data/real --redact --no-timestamp "
                         "--third-party data/external/agree_example.json "
                         "-o docs/样例报告-含第三方.md\n"
                         "  ⚠ 同样必须带 --redact（理由同上）")

    def test_samples_do_not_claim_unknown_version(self):
        for path in (SAMPLE_MD, THIRD_PARTY_MD):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("工具版本：unknown", text,
                             f"{path.name} 还写着 unknown 版本——那是没有 __version__ 的时代")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
