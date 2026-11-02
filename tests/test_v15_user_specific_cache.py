"""V2 的成对反例：正文里有真实用户数据却比"多写一个 token=" 更轻。

反例构造（两个输入只差一个 `token=` 字面量）：
- A：响应正文写真实邮箱 + 余额，没有 password/token/secret 字面量
  → 只命中③（带 Cookie 的 GET）→ 曾经 info，A4 之后被降 optional；
- B：同样内容 + 一行 `token=abc`
  → 命中②（正文字面量）→ low + should-fix。
明细更弱的那份反而更严，尺子是反的。

现行判据（本文件钉住）：
- 正文里出现**用户专属数据**（邮箱 / 大陆手机号 / 余额）→ ③ 提到 low，进动手表；
- 正文里只有普通内容 → ③ 仍是 info，A4 降 optional（证据确实不足）。
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REQUEST = (
    "GET /account HTTP/1.1\r\n"
    "Host: 127.0.0.1\r\n"
    "Cookie: sid=abc\r\n"
    "Accept: */*\r\n"
    "\r\n"
)


def raw_capture(body: str) -> str:
    return REQUEST + (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body.encode('utf-8'))}\r\n"
        "\r\n"
        + body
    )


def verdicts_for(body: str):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "cap.raw"
        path.write_text(raw_capture(body), encoding="utf-8", newline="")
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(path), "--format", "json", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-400:]
    payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
    return [(f["severity"], f["verdict"]) for f in payload["findings"]
            if f["rule_id"] == "header.cache-on-sensitive"]


class TestUserSpecificDataRaisesTier(unittest.TestCase):

    def test_email_and_balance_is_not_optional(self):
        got = verdicts_for("<p>张三 email: zhang.san@example.com 余额: 12800.00 元</p>")
        self.assertEqual(got, [("low", "should-fix")],
                         f"正文有真实邮箱+余额，必须与'正文字面量'同档（low/should-fix），实际 {got}")

    def test_bare_token_literal_is_same_tier(self):
        # 这条会同时命中②（正文字面量）和③（带 Cookie 的 GET + 正文有用户数据），
        # 所以条数可以是 1 或 2；关键是**档位一致**，不能一份更严一份更松。
        got = verdicts_for("<p>张三 email: zhang.san@example.com 余额: 12800.00 元 token=abc</p>")
        self.assertTrue(got, "成对反例的另一半没有任何命中，前置条件不成立")
        self.assertEqual(set(got), {("low", "should-fix")},
                         f"成对反例的两侧档位必须一致，实际 {got}")

    def test_plain_body_stays_info_and_optional(self):
        got = verdicts_for("<p>welcome back</p>")
        self.assertEqual(got, [("info", "optional")],
                         f"正文没有用户专属数据时，证据不足应维持 info+optional，实际 {got}")

    def test_phone_number_counts_too(self):
        got = verdicts_for("<p>绑定手机 13812345678</p>")
        self.assertEqual(got, [("low", "should-fix")], f"手机号也算用户专属数据，实际 {got}")


if __name__ == "__main__":
    unittest.main()
