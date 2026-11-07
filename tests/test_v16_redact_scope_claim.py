"""`--redact` 的射程必须写在报告里，且必须与行为一致。

为什么需要这条
--------------
`--redact` 存在的意义是"这份报告可以对外发"。但它只做了**一部分**：
遮蔽 Cookie / `Authorization` 凭据的**值**，**不做站点匿名化**，
也**不遮 URL 查询参数的值**（决策 ①-②：那是证据主体，遮了不可复核）。
读者拿到的第一份报告若没有这句，会把"已遮蔽"读成"已匿名化"，
然后带着域名和完整 URL 直接转发出去。

口径总闸 §5 就是这么要求的：`SCOPE_LINES` 必须加一句
「`--redact` 只遮蔽 Cookie 值，**不做站点匿名化**」。

三类断言，缺一不可
------------------
1. **承诺在**：md / html 两份产物里必须出现这句（否则等于没写）。
2. **承诺与行为一致**（这一条才是关键）：
   - 遮值不遮名：`token=SECRETVALUE` → `token=REDACTED`，"token=" 仍在
   - 文件名不匿名化：输入的文件名在 `--redact` 产物里仍是原文
3. **铁律不许被"顺手遮掉"**：**不带** `--redact` 时，值必须逐字保留
   （`evidence` 是输入子串这条铁律靠它守住）。

为什么第 2 条不能省
------------------
只断第 1 条的话，一个"把所有东西都遮掉"的改法会让它全绿 —— 承诺还在、
行为已经变了，而且没有任何测试会红。反过来，谁将来真做了站点匿名化，
第 2 条会红，逼他把那句话改掉而不是留着假承诺。

已知局限（本文件不断言）
----------------------
`--format json` 不走 `SCOPE_LINES`，所以 JSON 消费方看不到这句射程声明。
这是既有设计（json 没有 scope 段），改它要动 schema，另开一笔处理。
本文件不断言 JSON 里**没有**这句 —— 将来真要加进去是改进，不该被测试拦住。
"""

import pathlib
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
CLAIM = "不做站点匿名化"
SECRET = "SECRETVALUE-9f3ac1b2"

REQUEST = (
    "GET /api/user?token={secret}&id=7 HTTP/1.1\r\n"
    "Host: shop.example.com\r\n"
    "Accept: */*\r\n"
    "\r\n"
).format(secret=SECRET)

RESPONSE = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Set-Cookie: sess={secret}; Path=/; HttpOnly\r\n"
    "\r\n"
    "hello\n"
).format(secret=SECRET)


class TestRedactScopeClaim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(cls.tmp.name)
        cls.req = root / "req.raw"
        cls.resp = root / "resp.raw"
        # 写字节：不让平台换行改写 CRLF，否则走另一条解析路径
        cls.req.write_bytes(REQUEST.encode())
        cls.resp.write_bytes(RESPONSE.encode())
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _render(self, fmt, *, redact):
        cmd = [sys.executable, "-m", "src.report",
               str(self.req), str(self.resp), "--format", fmt]
        if redact:
            cmd.append("--redact")
        out = subprocess.run(cmd, cwd=str(PROJECT_ROOT),
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0,
                         f"{fmt} redact={redact} 跑失败：{out.stderr[-800:]}")
        return out.stdout

    # ── 1. 承诺在 ──────────────────────────────────────────────────────
    def test_claim_present_in_human_readable_outputs(self):
        for fmt in ("markdown", "html"):
            text = self._render(fmt, redact=True)
            self.assertIn(CLAIM, text,
                          f"{fmt} 里没有「{CLAIM}」这句 —— 读者会把已遮蔽读成已匿名化")
            self.assertIn("--redact", text, f"{fmt} 里没点明是哪个开关")

    def test_claim_present_without_redact_too(self):
        """射程声明是常驻的：不该只在遮罩时才告诉读者它遮了什么。"""
        text = self._render("markdown", redact=False)
        self.assertIn(CLAIM, text)

    # ── 2. 承诺与行为一致 ─────────────────────────────────────────────
    def test_redact_masks_cookie_value_but_keeps_name(self):
        """遮值不遮名：属性与名字正是规则判的东西，遮了报告就成废纸。"""
        text = self._render("markdown", redact=True)
        self.assertNotIn("sess=" + SECRET, text, "Cookie 值没被遮住")
        self.assertIn("sess=REDACTED", text,
                      "Cookie 名必须留着，否则读者不知道被遮的是哪个 Cookie")

    def test_url_param_value_deliberately_unmasked_and_declared(self):
        """决策 ①-②：URL 查询参数的值**不遮**，且必须写明。

        这条与上一条方向相反，两条必须同时在：只留"该遮的遮了"，
        一个"见值就遮"的改法会全绿，而它把 URL 里的证据也擦掉了。
        """
        text = self._render("markdown", redact=True)
        self.assertIn("token=" + SECRET, text,
                      "URL 参数值被遮了 —— 与决策 ①-② 相反，证据将不可复核")
        self.assertIn("URL 查询参数的值不专门遮", text,
                      "行为是「不遮」，却没在产物里说明")

    def test_redact_does_not_anonymize_filenames(self):
        """「不做站点匿名化」的行为侧证据：文件名仍是原文。

        这条是那句承诺的反向锚 —— 谁真去做了匿名化，这里会红，
        逼他把句子改掉，而不是留着一句与行为相反的承诺。
        """
        text = self._render("markdown", redact=True)
        self.assertIn("req.raw", text, "输入文件名被改掉了 —— 那就是匿名化，与本句承诺矛盾")
        self.assertIn("resp.raw", text)

    # ── 3. 铁律：默认不改写 ───────────────────────────────────────────
    def test_plain_output_keeps_values_verbatim(self):
        """不带 `--redact` 时值必须逐字保留 —— 「证据是输入子串」靠这条守。"""
        text = self._render("markdown", redact=False)
        self.assertIn(SECRET, text,
                      "默认就把值遮了 —— 证据将不再是输入子串，铁律当场变假")
        self.assertIn("token=" + SECRET, text)


if __name__ == "__main__":
    unittest.main()
