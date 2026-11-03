"""`_eol_pin` 只数 `--eol` 输出的**列**，不数路径（4 BOT 报的 token 污染）。

为什么这条重要：`_eol_pin` 的返回值会被塞进 `git -c core.autocrlf=<值>`，
它决定「工作区 CRLF、索引 LF」算不算改动。数错了不是文案难看，是**干净树被判脏**
（锚点三态全错）。所以这条判据必须钉在**制表符之前的那一段**上。
"""

import pathlib
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

import gitinfo  # noqa: E402


def _fake(stdout):
    return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")


class TestEolPinCountsColumnsNotPaths(unittest.TestCase):
    def test_path_named_like_a_token_is_not_counted(self):
        # 一行 w/lf，一行 w/crlf；第二行的**路径本身**叫 `w/crlf`。
        # 整行 split() 会把路径也当一个 token → crlf=2 > lf=1 → 错判 "true"。
        out = (
            "i/lf    w/lf    attr/                 \talpha.txt\n"
            "i/lf    w/crlf  attr/                 \tw/crlf\n"
        )
        with mock.patch.object(gitinfo, "git", lambda *a, **k: _fake(out)):
            self.assertEqual(gitinfo._eol_pin(pathlib.Path(".")), "false")

    def test_mostly_crlf_still_pins_true(self):
        out = (
            "i/lf    w/lf    attr/                 \talpha w/lf.txt\n"
            "i/lf    w/crlf  attr/                 \tbeta.txt\n"
            "i/lf    w/crlf  attr/                 \tgamma.txt\n"
        )
        with mock.patch.object(gitinfo, "git", lambda *a, **k: _fake(out)):
            self.assertEqual(gitinfo._eol_pin(pathlib.Path(".")), "true")

    def test_git_unavailable_falls_back_to_false(self):
        with mock.patch.object(gitinfo, "git", lambda *a, **k: None):
            self.assertEqual(gitinfo._eol_pin(pathlib.Path(".")), "false")


if __name__ == "__main__":
    unittest.main()
