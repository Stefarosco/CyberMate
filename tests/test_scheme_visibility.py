"""通道（http / https / 未知）必须在报告里可见。

起因：94 份语料里 67 份 `scheme` 判不出来，而报告默认 `https_hint=auto` 时
HSTS 类规则对这些输入**整条不报**——但报告里没有一行说明"这条没检查"。
一份纯 HTTP 抓包与一份 HTTPS 抓包在报告里长得一样，这是可见性问题，不是误报问题。

三条要求：
1. 判不出来 → 写明"未检查"，不是只写"未知"；
2. 显式 `--https-hint yes/no` 时按指定值显示（那种情况下规则确实判过）；
3. 输入明细里逐份可见。
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp     # noqa: E402

UNKNOWN = PROJECT_ROOT / "data" / "real" / "py_github_head.raw"


def render(args, fmt="markdown"):
    out = Path(tempfile.mkdtemp()) / f"r.{fmt}"
    with redirect_stdout(io.StringIO()):
        rc = rp.main([*args, "--no-timestamp", "--format", fmt, "-o", str(out)])
    assert rc == 0, f"报告生成失败 rc={rc}"
    return out.read_text(encoding="utf-8")


def payload(args):
    out = Path(tempfile.mkdtemp()) / "r.json"
    with redirect_stdout(io.StringIO()):
        rc = rp.main([*args, "--no-timestamp", "--format", "json", "-o", str(out)])
    assert rc == 0
    return json.loads(out.read_text(encoding="utf-8"))


class TestSchemeVisibility(unittest.TestCase):

    def test_unknown_scheme_says_rules_were_not_checked(self):
        text = render([str(UNKNOWN)])
        self.assertIn("通道未判定", text, "判不出通道时必须出声")
        self.assertIn("HSTS 类规则", text, "要写清后果：哪些规则没检查")
        self.assertIn("没报不代表没问题", text, "不许让读者把'没报'读成'没问题'")

    def test_explicit_hint_is_shown_as_scheme(self):
        yes = render([str(UNKNOWN), "--https-hint", "yes"])
        self.assertIn("- 通道：https", yes)
        no = render([str(UNKNOWN), "--https-hint", "no"])
        self.assertIn("- 通道：http（明文）", no)

    def test_unknown_is_counted_in_summary(self):
        data = payload([str(UNKNOWN)])
        self.assertEqual(data["summary"]["scheme_unknown"], 1)
        self.assertEqual(data["inputs"][0]["scheme"], "unknown")

    def test_known_scheme_is_not_counted(self):
        data = payload([str(UNKNOWN), "--https-hint", "yes"])
        self.assertEqual(data["summary"]["scheme_unknown"], 0)
        self.assertEqual(data["inputs"][0]["scheme"], "https")

    def test_html_shows_it_too(self):
        text = render([str(PROJECT_ROOT / "data" / "real")], fmt="html")
        self.assertIn("通道未判定", text, "HTML 报告同样要写出未判定的通道")

    def test_per_input_line_in_details(self):
        text = render([str(UNKNOWN)])
        self.assertIn("通道：未判定——HSTS 类规则对本输入未检查", text,
                      "输入明细要逐份写明通道")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
