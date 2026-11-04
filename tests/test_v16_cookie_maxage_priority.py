"""RFC 6265 §5.3：Max-Age 优先于 Expires —— 用四组对照钉住"或"判这个错法。

为什么这组必须存在
------------------
"删除型 Cookie"判定要回答一个问题：这枚 Set-Cookie 是不是让浏览器删掉它？
RFC 6265 §5.3 规定 **Max-Age 存在时以 Max-Age 为准，Expires 被忽略**。

最常见的错写是把两个属性判成"任一过期即删除"（`or`）。它不报错，只**少报**：

    某接口同时下发 `Max-Age=3600` 与 `Expires=<1970>`
    → 按 `or` 判 = 删除指令 → 四条 cookie 判定一起记 not-applicable
    → 用户看到的报告"这枚 cookie 没问题"，而它确实缺 Secure/HttpOnly/SameSite

语料里 `Max-Age` 与 `Expires` 并存是常态，所以这不是理论风险。

四组对照只改 Set-Cookie，其余响应模板逐字相同
----------------------------------------------
    A 活 cookie（无 Max-Age/Expires）          → hit        （基线：判定确实在工作）
    B Max-Age=3600 + Expires=1970              → hit        ← 本文件的核心：Max-Age 胜
    C Max-Age=0 + 值非空                        → not-applicable（值不参与判定）
    D Max-Age=abc + Expires=1970               → not-applicable（非整数被我方忽略，落 Expires）

B 与 D 必须**结论相反**：两者都同时含 `Max-Age` 与过期 `Expires`，
只有 Max-Age 的**值**是否合法能区分它们。若把 B 也判成删除，
"或"判就混进来了；若把 D 判成 hit，"忽略非法 Max-Age"这条 RPC 规定就没了。

A 与 C 也必须**结论相反**：只断 C 的话，"所有 cookie 一律不判"这种坏改法全绿。
"""

import datetime
import pathlib
import sys
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src import analyzer as az  # noqa: E402
from src import loader  # noqa: E402

AS_OF = datetime.datetime(2026, 11, 2, 12, 0, 0)

# 四条在删除型 Cookie 上会一起改判定的规则
DELETION_RULES = (
    "cookie.missing-secure",
    "cookie.missing-httponly",
    "cookie.samesite-none-without-secure",
    "cookie.prefix-violation",
)

TEMPLATE = (
    "HTTP/1.1 200 OK\r\n"
    "Date: Mon, 02 Nov 2026 10:00:00 GMT\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Content-Length: 12\r\n"
    "Set-Cookie: {cookie}\r\n"
    "\r\n"
    "hello there\n"
)

CASES = {
    "A_活cookie": "sid=abc; Path=/",
    "B_MaxAge正_Expires过期": "sid=abc; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
    "C_MaxAge0_值非空": "sid=still-here; Max-Age=0; Path=/",
    "D_MaxAge非整数_落Expires": "sid=abc; Max-Age=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
}


class TestCookieMaxAgePriority(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(cls.tmp.name)
        cls.files = {}
        for name, cookie in CASES.items():
            p = root / f"{name}.http"
            # 写字节：别让平台换行改写 CRLF，否则响应头解析会走另一条路径
            p.write_bytes(TEMPLATE.format(cookie=cookie).encode())
            cls.files[name] = p
        cls._cache = {}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _report(self, name):
        if name not in self._cache:
            loaded = loader.load_exchange(self.files[name])
            self._cache[name] = az.analyze(loaded.exchange, as_of=AS_OF)
        return self._cache[name]

    def _coverage(self, name):
        cov = dict(self._report(name).coverage)
        return {k: cov.get(k) for k in DELETION_RULES}

    def _cookie_findings(self, name):
        return sorted(f.rule_id for f in self._report(name).findings
                      if f.rule_id.startswith("cookie."))

    # ── 基线：判定确实在工作 ────────────────────────────────────────────
    def test_A_live_cookie_is_judged(self):
        """A：活 cookie 必须被判定 —— 没有这一组，后面三组"不适用"可能只是整族被跳过。"""
        cov = self._coverage("A_活cookie")
        self.assertEqual(cov["cookie.missing-secure"], "hit")
        self.assertEqual(cov["cookie.missing-httponly"], "hit")
        self.assertIn("cookie.missing-secure", self._cookie_findings("A_活cookie"))
        self.assertIn("cookie.missing-httponly", self._cookie_findings("A_活cookie"))

    # ── 核心：Max-Age 优先于 Expires ───────────────────────────────────
    def test_B_max_age_wins_over_expired_expires(self):
        """B：Max-Age=3600 + Expires=1970 → 仍是活 cookie。

        这是本文件存在的理由。写成"任一过期即删除"的话，这枚 cookie 会被
        静默当成删除指令，四条判定一起消失，报告上"没有问题"。
        """
        cov = self._coverage("B_MaxAge正_Expires过期")
        for rule in DELETION_RULES:
            self.assertNotEqual(
                cov[rule], "not-applicable",
                f"{rule} 被误判为删除型 —— Max-Age 有效时不得看 Expires")
        self.assertEqual(cov["cookie.missing-secure"], "hit")
        self.assertEqual(cov["cookie.missing-httponly"], "hit")
        found = self._cookie_findings("B_MaxAge正_Expires过期")
        self.assertIn("cookie.missing-secure", found)
        self.assertIn("cookie.missing-httponly", found)

    # ── 删除型：值不参与判定 ───────────────────────────────────────────
    def test_C_max_age_zero_deletes_regardless_of_value(self):
        """C：Max-Age=0 → 删除，即使值还在（值不参与判定）。"""
        self.assertEqual(self._coverage("C_MaxAge0_值非空"),
                         {r: "not-applicable" for r in DELETION_RULES})
        self.assertEqual(self._cookie_findings("C_MaxAge0_值非空"), [])

    # ── 非法 Max-Age 回落到 Expires ────────────────────────────────────
    def test_D_non_integer_max_age_falls_back_to_expires(self):
        """D：Max-Age=abc 不是合法整数 → 忽略它，按 Expires=1970 判删除。

        B 与 D 必须结论相反：两者都同时含 Max-Age 与过期 Expires，
        只有 Max-Age 的值是否合法能区分。D 判 hit 说明"忽略非法 Max-Age"没了。
        """
        self.assertEqual(self._coverage("D_MaxAge非整数_落Expires"),
                         {r: "not-applicable" for r in DELETION_RULES})
        self.assertEqual(self._cookie_findings("D_MaxAge非整数_落Expires"), [])

    # ── 反向锚：四组不是同一件事的重复计数 ─────────────────────────────
    def test_opposite_pairs_are_actually_opposite(self):
        """B vs D、A vs C 必须结论相反 —— 否则四组退化成同一条断言。

        这挡的是两种一刀切改法：
          · 把所有 cookie 判成删除 → A 与 B 会变 not-applicable，A/B 红
          · 把 Max-Age 一律忽略   → B 会变 not-applicable（落 Expires），B 红
        """
        b = self._coverage("B_MaxAge正_Expires过期")
        d = self._coverage("D_MaxAge非整数_落Expires")
        self.assertNotEqual(b["cookie.missing-secure"], d["cookie.missing-secure"],
                            "B 与 D 结论相同说明 Max-Age 的值没被检查")
        a = self._coverage("A_活cookie")
        c = self._coverage("C_MaxAge0_值非空")
        self.assertNotEqual(a["cookie.missing-secure"], c["cookie.missing-secure"],
                            "A 与 C 结论相同说明删除判定没有生效")


if __name__ == "__main__":
    unittest.main()
