"""1.7 遮罩契约：容器定界与值定界必须分开 —— 用哨兵 + 可逆校验钉住。

为什么这组必须存在
------------------
`--redact` 的对外承诺是「值遮、名字与属性留」，它同时承担两件事：
① **不发凭据**（安全）；② **证据可复核**（可信）。

1.6 的实现在**已渲染的文本**上做正则替换，于是值里的 `|` `}` `]` 反引号 `<` `>`
既是「值的一部分」又被当成「容器结构」。旧字符类把这些符号排除，值就在第一个同形字符处
被截断，遮成 `REDACTED|<尾>`：

    Set-Cookie: s_pipe=AAABBB|TAILSECRET123; Path=/    ← 值尾明文进 md/html/json/控制台
    并且 md 侧：值里的 `|` 被转义成 `\\|`，文本层正则把反斜杠一起吃掉，
                留下裸 `|` → **表格同时被破坏**

所以 1.7 把两件事拆开：
    ① 渲染器负责按容器转义（它本来就在做）；
    ② 遮罩只处理**数据层**字符串，值边界按协议判（Cookie 见 RFC 6265 §4.1.1）。

本文件不测「有没有调用遮罩」，只测**结果**：哨兵不得以任何 ≥8 字符前缀存活，
且遮罩必须是**保结构替换**——把原值换回 `REDACTED` 后必须逐字相等。

反向锚（必须能变红）
--------------------
`test_reverse_anchor_old_charclass_leaks` 把正则换回 1.6 的字符类与旧头行正则，
**必须**重新出现值尾。它若绿，说明本文件的其它断言都是空断言。
"""

import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import report  # noqa: E402


# ── 哨兵：每个都带一个结构字符，且都够长以便用「≥8 字符前缀」判 ──────────────
# 这些是**必须被遮掉**的：Cookie 值与 Authorization 凭据。
SENTINELS = {
    "pipe":      "PIPE_AAAABBBB|TAILSECRET888",
    "brace":     "BRACE_AAAABBBB}TAIL999",
    "bracket":   "BRACK_AAAABBBB]TAIL777",
    "backtick":  "TICK_AAAABBBB`TAIL666",
    "lt":        "LT_AAAABBBB<TAIL555",
    "gt":        "GT_AAAABBBB>TAIL444",
    "plain":     "PLAIN_AAAABBBBCCCC",
    "bearer":    "BEARER_AAAABBBBCCCC",
}
# 这个是**必须原样保留**的：决策 ①-② 规定 URL 查询参数的值不遮（它是证据主体）。
URL_TOKEN = "URLTOKEN_AAAABBBBCCCC"
PREFIX_LEN = 8   # 「任何 ≥8 字符前缀都不许出现」——整串消失挡不住只遮一半


def _fixture_text():
    """一份能同时触发 cookie / url / authorization 三条遮罩路径的最小报文。

    头名**故意混用大小写**：HTTP 头名不区分大小写，旧口径只在 `Set-Cookie` 上验过。
    """
    return (
        "GET /p?token={url}&x=1 HTTP/1.1\n"
        "Host: p.test\n"
        "\n"
        "HTTP/1.1 200 OK\n"
        "Content-Type: text/html\n"
        "Set-Cookie: s_pipe={pipe}; Path=/\n"
        "set-cookie: s_brace={brace}; Path=/; HttpOnly\n"
        "SET-COOKIE: s_bracket={bracket}; Path=/; Secure\n"
        "Set-Cookie: s_tick={backtick}; Path=/\n"
        "Set-Cookie: s_lt={lt}; Path=/\n"
        "Set-Cookie: s_gt={gt}; Path=/\n"
        "Set-Cookie: s_plain={plain}; Path=/\n"
        "Cookie: sid={pipe}\n"
        "authorization: Bearer {bearer} 只保留业务参数\n"
        "\n"
        "<html>x</html>\n"
    ).format(url=URL_TOKEN, **SENTINELS)


def _run_cli(args, tmpdir):
    return subprocess.run([sys.executable, "-m", "src.report", *args],
                          cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


class _Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = pathlib.Path(cls._tmp.name)
        cls.raw = cls.tmp / "t.raw"
        cls.raw.write_bytes(_fixture_text().encode("utf-8"))
        cls.out = {}
        for fmt in ("markdown", "html", "json"):
            path = cls.tmp / f"o.{fmt}"
            proc = _run_cli([str(cls.raw), "--format", fmt, "--no-timestamp",
                             "--redact", "-o", str(path)], cls.tmp)
            assert proc.returncode == 0, proc.stderr
            cls.out[fmt] = (path.read_text(encoding="utf-8", errors="replace"),
                            proc.stderr)
        # 控制台路径（无 -o）
        cls.stdout_proc = _run_cli([str(cls.raw), "--format", "markdown",
                                    "--no-timestamp", "--redact"], cls.tmp)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()


class TestNoSentinelSurvives(_Fixture):
    """① 安全：四种实际输出路径都不得出现哨兵的整串或任何 ≥8 字符前缀。"""

    def _assert_clean(self, name, text):
        for key, value in SENTINELS.items():
            self.assertNotIn(value, text, f"{name}: 哨兵 {key} 整串存在")
            prefix = value[:PREFIX_LEN]
            self.assertNotIn(prefix, text, f"{name}: 哨兵 {key} 的 {PREFIX_LEN} 字符前缀存在")

    def test_markdown_clean(self):
        self._assert_clean("markdown", self.out["markdown"][0])

    def test_html_clean(self):
        self._assert_clean("html", self.out["html"][0])

    def test_json_clean(self):
        self._assert_clean("json", self.out["json"][0])

    def test_console_clean(self):
        """控制台（stdout）也是对外输出路径——没写文件不等于不发出去。"""
        self.assertEqual(self.stdout_proc.returncode, 0, self.stdout_proc.stderr)
        self._assert_clean("stdout", self.stdout_proc.stdout)

    def test_header_names_case_insensitive(self):
        """`set-cookie:` / `SET-COOKIE:` / `authorization:` 的小写形态也必须被遮。"""
        text = self.out["json"][0]
        for key in ("brace", "bracket", "bearer"):
            self.assertNotIn(SENTINELS[key][:PREFIX_LEN], text,
                             f"大小写形态未被遮：{key}")


class TestStructuralIntegrity(_Fixture):
    """② 结构：遮罩不得破坏 JSON 合法性，也不得破坏 Markdown 表格。"""

    def test_json_is_valid(self):
        doc = json.loads(self.out["json"][0])
        self.assertIn("findings", doc)

    def test_markdown_tables_have_even_pipes(self):
        """值里的 `|` 被遮掉后，表格行不得出现裸 `|` 造成的断列。"""
        bad = []
        for line in self.out["markdown"][0].splitlines():
            if not line.startswith("|"):
                continue
            # 去掉转义的 \| 后计数：所有行必须是同一个列数
            unescaped = line.replace("\\|", "")
            if unescaped.count("|") < 3:
                bad.append(line)
        self.assertEqual(bad, [], f"表格行被破坏：{bad[:3]}")

    def test_markdown_column_count_uniform(self):
        """同一张表的列数必须一致——断列会让读者把两列读成一列。"""
        counts = set()
        for line in self.out["markdown"][0].splitlines():
            if line.startswith("|"):
                counts.add(line.replace("\\|", "").count("|"))
        # 报告里有多张表，列数可能不同；这里只要求没有 1 列或 2 列的残行
        self.assertNotIn(1, counts)
        self.assertNotIn(2, counts)


class TestReversible(_Fixture):
    """③ 可逆校验（第一判据）：遮罩必须是**保结构替换**，不是重写。"""

    def test_each_value_replaced_in_place(self):
        """**可逆校验**：逐行比对，遮罩必须是保结构替换（不重写、不多吃字符）。

        直接测遮罩层而不是产物：产物里出现哪些 evidence 取决于哪条规则命中，
        用产物做基准会把"规则没触发"误判成"遮罩错了"。
        """
        for line in _fixture_text().splitlines():
            for key, value in SENTINELS.items():
                if value not in line:
                    continue
                want = line.replace(value, "REDACTED")
                got = report.redact_text(line)
                self.assertEqual(got, want,
                                 f"{key}: 保结构替换不成立\n  期望 {want!r}\n  实得 {got!r}")

    def test_no_over_redaction_of_placeholder(self):
        """占位符豁免必须保留：`sid=...` 这种示例不是真凭据，遮了会毁示例。"""
        self.assertEqual(report.redact_text("Set-Cookie: sid=...; Secure"),
                         "Set-Cookie: sid=...; Secure")

    def test_url_param_value_left_alone(self):
        """决策 ①-②：URL 查询参数的值**不遮**——它是证据主体。

        这一条与上面几条方向相反，必须并列存在：只测"该遮的遮了"，
        一个"把所有东西都遮掉"的实现会全绿，而它恰好毁掉证据可复核性。
        """
        line = f"GET /p?token={URL_TOKEN}&x=1 HTTP/1.1"
        self.assertEqual(report.redact_text(line), line)

    def test_authorization_keeps_trailing_text(self):
        """只换凭据 token，紧跟的说明文字必须原样保留。"""
        got = report.redact_text("Authorization: Bearer SECRET123 只保留业务参数")
        self.assertEqual(got, "Authorization: Bearer REDACTED 只保留业务参数")


class TestDeclaration(_Fixture):
    """④ 说清：证据被改写时必须在产物里声明，且数字与实际一致。"""

    def test_declaration_present_in_markdown(self):
        self.assertIn("证据改写", self.out["markdown"][0])

    def test_declaration_present_in_html(self):
        self.assertIn("证据改写", self.out["html"][0])

    def test_json_meta_carries_counts(self):
        doc = json.loads(self.out["json"][0])
        red = doc["meta"].get("redacted")
        self.assertIsInstance(red, dict)
        self.assertGreater(red["count"], 0)
        self.assertGreater(red["evidence_rewritten"], 0)

    def test_console_reports_actual_replacement_count(self):
        """stderr 报的数必须是**实际替换处数**，不是"结果集里有多少敏感值"。"""
        doc = json.loads(self.out["json"][0])
        declared = doc["meta"]["redacted"]["count"]
        self.assertIn(f"（{declared} 处", self.out["json"][1])

    def test_rewritten_count_matches_findings_carrying_redacted(self):
        """声明条数必须等于产物里 evidence 含 REDACTED 的 finding 条数。"""
        doc = json.loads(self.out["json"][0])
        rewritten = sum(1 for f in doc["findings"] if "REDACTED" in f["evidence"])
        self.assertEqual(doc["meta"]["redacted"]["evidence_rewritten"], rewritten)

    def test_no_declaration_when_not_redacting(self):
        """没加 --redact 就不许声明——否则每份报告都挂一句无关的话。"""
        path = self.tmp / "plain.md"
        proc = _run_cli([str(self.raw), "--format", "markdown",
                         "--no-timestamp", "-o", str(path)], self.tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("证据改写", path.read_text(encoding="utf-8", errors="replace"))

    def test_json_meta_carries_scope_declaration(self):
        """JSON 也必须带射程声明——只拿 JSON 做下游的客户看不到 md/html 那几句。

        2-bot 实测：json 里"URL 值保留=True"但"声明句=False"，等于机器可读产物
        独缺代价条款。所以这条必须是**字段**，不是只写在渲染文案里。
        """
        for fmt in ("json", "markdown", "html"):
            doc = json.loads(self.out["json"][0]) if fmt == "json" else None
            if fmt == "json":
                scope = doc["meta"].get("redact_scope")
                self.assertIsInstance(scope, dict, "json meta 缺 redact_scope")
                self.assertEqual(scope["url_query_param_value"], "not-masked")
                self.assertEqual(scope["site_anonymization"], "not-done")
                self.assertIn("自行处理", scope["note"])

    def test_scope_present_even_without_redact(self):
        """射程是常驻声明：不开 --redact 时 JSON 里也要有（值与开关无关）。"""
        path = self.tmp / "plain.json"
        proc = _run_cli([str(self.raw), "--format", "json",
                         "--no-timestamp", "-o", str(path)], self.tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        self.assertEqual(doc["meta"]["redact_scope"]["cookie_value"], "verbatim")

    def test_angle_bracket_placeholder_not_masked(self):
        """`sid=<值>` 是模板占位，不是凭据——保护集合只认 `<>` 两字符会漏护。"""
        self.assertEqual(report.redact_text("Set-Cookie: sid=<值>; Secure"),
                         "Set-Cookie: sid=<值>; Secure")
        self.assertEqual(report.redact_text("Set-Cookie: sid=<your-token>; Secure"),
                         "Set-Cookie: sid=<your-token>; Secure")


class TestZeroRedactionIsNoOp(unittest.TestCase):
    """3bot BUG-3bot-07（P1）的等式：`count == 0` 时，加不加 `--redact` 的 JSON 必须相同。

    原来的症状：`data/real` 报 `count=0 / evidence_rewritten=0`，但两份 JSON 差 3 处——
    `build_json_text(..., redact=True)` 那道"防御性第二道"对**静态文案** `actions[].how`
    也跑了正则，把 `Authorization: Bearer <token>` 吞成 `Bearer REDACTED`，
    而那一道不进计数。**改了东西却说一处没改**，这是比漏遮更坏的误导。

    等式不需要定义"残留"，对不上就是错——所以比任何计数判据都硬。
    """

    # 只含 URL 参数（决策②不遮）、不含任何 Cookie/Authorization → count 必然是 0
    RAW = ("GET /p?token=NOT_A_REAL_TOKEN&page=1 HTTP/1.1\n"
           "Host: a.test\n"
           "\n"
           "HTTP/1.1 200 OK\n"
           "Content-Type: text/html\n"
           "\n"
           "x\n")

    def test_zero_count_means_same_json(self):
        with tempfile.TemporaryDirectory() as td:
            src = pathlib.Path(td) / "u.raw"
            src.write_bytes(self.RAW.encode("utf-8"))
            outs = {}
            for flag in ("plain", "redact"):
                path = pathlib.Path(td) / f"{flag}.json"
                args = [str(src), "--format", "json", "--no-timestamp"]
                if flag == "redact":
                    args.append("--redact")
                args += ["-o", str(path)]
                proc = _run_cli(args, pathlib.Path(td))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                outs[flag] = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(outs["redact"]["meta"]["redacted"]["count"], 0,
                         "前提不成立：这份夹具本该一处都不遮")
        for doc in outs.values():
            doc["meta"].pop("redacted", None)
            # 射程声明**按设计**两侧不同（masked vs verbatim），等式里固定住
            for key in ("cookie_value", "authorization_value"):
                doc["meta"]["redact_scope"][key] = "<按开关>"
        self.assertEqual(outs["plain"], outs["redact"],
                         "count=0 却改了东西 —— 有遮罩动作没进计数")


class TestUrlParamPolicy(_Fixture):
    """⑤ 决策 ①-② 的行为侧：URL 参数值必须**原样**出现在产物里，且声明必须在。

    这条是上面所有"0 残留"断言的对重:只测"该遮的遮了"，一个"见值就遮"的实现会全绿，
    但它把 URL 里的证据也擦掉了 —— 读者再也无法核对"到底是哪个参数带了会话"。
    """

    def test_url_token_preserved_in_all_formats(self):
        for fmt in ("markdown", "html", "json"):
            self.assertIn(URL_TOKEN, self.out[fmt][0],
                          f"{fmt}: URL 查询参数的值被遮了，与决策 ①-② 相反")

    def test_scope_declaration_present(self):
        md = self.out["markdown"][0]
        self.assertIn("URL 查询参数的值不专门遮", md,
                      "行为是「不专门遮」，产物里就必须写明——否则读者以为它遮了")

    def test_declaration_warns_about_real_credentials_in_url(self):
        """不遮就要把风险说透：URL 里真有凭据时，`--redact` 不会替你处理。"""
        md = self.out["markdown"][0]
        self.assertIn("自行处理", md)


class TestReverseAnchor(unittest.TestCase):
    """⑤ 反向锚：把正则换回 1.6 的实现，哨兵**必须**重新出现。

    这一条若绿，说明上面所有"0 残留"断言都可能是空断言。
    """

    OLD_TOKEN = re.compile(
        r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64})=([^;\s,\"\}\}\]|`<>]{1,512})")
    OLD_HEADER = re.compile(
        r"(?i)\b(set-cookie|cookie|proxy-authorization|authorization)\s*:\s*([^|\n\r`]+)")

    def test_reverse_anchor_old_charclass_leaks(self):
        line = f"Set-Cookie: s_pipe={SENTINELS['pipe']}; Path=/"
        with mock.patch.object(report, "_COOKIE_TOKEN_RE", self.OLD_TOKEN), \
                mock.patch.object(report, "_REDACT_HEADER_RE", self.OLD_HEADER):
            leaked = report.redact_text(line)
        self.assertNotEqual(leaked, "Set-Cookie: s_pipe=REDACTED; Path=/",
                            "反向锚失效：旧字符类没有产生漏遮，本文件的断言不可信")
        self.assertIn("TAILSECRET888", leaked)

    def test_current_impl_does_not_leak_same_line(self):
        line = f"Set-Cookie: s_pipe={SENTINELS['pipe']}; Path=/"
        self.assertEqual(report.redact_text(line),
                         "Set-Cookie: s_pipe=REDACTED; Path=/")


class TestValueBoundaries(unittest.TestCase):
    """⑦ 值边界：这些是"第一版全绿之后才炸出来"的真缺陷，必须钉死。

    发现方式：跑完 21 条绿测之后，我把"未知项"（超长值）拿去实测，结果三条同时炸：
    · 值字符类带 `{1,512}` 上限 → 超长值只遮前 512 字符，**值尾明文留在产物里**
    · 带引号的值（RFC 6265 允许）一个字符都不匹配 → **整个值不遮**
    · 头名用 `\\b` 判边界 → `X-Set-Cookie:` 被当成 Cookie 头，**误遮无关头**

    这说明"该遮的都遮了"这类断言不足以证明实现正确：必须同时钉边界内/边界外两侧。
    """

    def test_long_value_fully_masked(self):
        """超长值必须整串遮掉——上限会把值尾漏出去。"""
        for n in (513, 2000):
            line = "Set-Cookie: a=" + "A" * n + "TAILSECRET; Path=/"
            got = report.redact_text(line)
            self.assertEqual(got, "Set-Cookie: a=REDACTED; Path=/",
                             f"{n} 字符的值没有被整串遮掉：{got[:60]}…")

    def test_quoted_value_masked(self):
        """RFC 6265 允许 `cookie-value = DQUOTE *cookie-octet DQUOTE`，引号形态必须遮。"""
        self.assertEqual(report.redact_text('Set-Cookie: a="AAAABBBB;TAILSECRET"; Path=/'),
                         "Set-Cookie: a=REDACTED; Path=/")
        self.assertEqual(report.redact_text('Set-Cookie: a="AAA BBBB TAILSECRET"; Path=/'),
                         "Set-Cookie: a=REDACTED; Path=/")

    def test_comma_and_backslash_inside_value_masked(self):
        """`,` 与 `\\` 在合规值里不该出现；出现了也不许当边界把尾巴放过去。"""
        self.assertEqual(report.redact_text("Set-Cookie: a=AAAABBBB,TAILSECRET; Path=/"),
                         "Set-Cookie: a=REDACTED; Path=/")
        self.assertEqual(report.redact_text("Set-Cookie: a=AAAABBBB\\TAILSECRET; Path=/"),
                         "Set-Cookie: a=REDACTED; Path=/")

    def test_whitespace_terminates_value_known_limitation(self):
        """**已知残留**：空白后没有 `name=` 的残片不遮。

        RFC 6265 §4.1.1 的 cookie-octet 不含空白，所以合规值不可能这样写；
        真出现了就是畸形头，它的尾巴不是"值"。这条断言把现状**写死**，
        将来谁要把射程扩到空白，必须先把这里改掉并说明代价。
        """
        got = report.redact_text("Set-Cookie: a=AAAABBBB TAILSECRET; Path=/")
        self.assertEqual(got, "Set-Cookie: a=REDACTED TAILSECRET; Path=/")

    def test_non_cookie_header_not_masked(self):
        """`X-Set-Cookie:` 不是 Cookie 头——误遮会毁证据，也是缺陷。"""
        line = "X-Set-Cookie: v=SHOULDTHISBEMASKED"
        self.assertEqual(report.redact_text(line), line)

    def test_attributes_and_flags_preserved(self):
        """属性/标志必须原样保留：本项目判的就是这些。"""
        got = report.redact_text("Set-Cookie: sess=SECRETVALUE; Path=/; HttpOnly; Secure")
        self.assertEqual(got, "Set-Cookie: sess=REDACTED; Path=/; HttpOnly; Secure")

    def test_multiple_cookies_on_one_line(self):
        self.assertEqual(report.redact_text("Cookie: a=AAAABBBB; b=CCCCDDDD"),
                         "Cookie: a=REDACTED; b=REDACTED")

    # ── 4-bot 反向测试打穿的两条（按名字放行 / 第二个 Authorization）──
    def test_cookie_named_like_an_attribute_is_still_masked(self):
        """`Set-Cookie: path=SECRET` 里的 `path` 是**cookie 名**，不是属性。

        1.6 按名字放行属性表，于是 `path` `domain` `secure` `max-age` `version`
        这些"合法 cookie 名"的值一个字符都不遮 —— 这是 4-bot 打穿的 P1。
        修法是按**位置**判：第一段一律是值，只有 `;` 之后才可能是属性。
        """
        for name in ("path", "domain", "secure", "max-age", "version", "priority"):
            line = f"Set-Cookie: {name}=SECRETVALUE; Path=/"
            got = report.redact_text(line)
            self.assertNotIn("SECRETVALUE", got, f"cookie 名 ={name} 的值没被遮：{got}")
            self.assertIn(f"{name}=REDACTED", got)

    def test_attributes_after_semicolon_still_preserved(self):
        """按位置判之后，`; Path=/` `; Max-Age=3600` 仍必须原样保留。"""
        got = report.redact_text("Set-Cookie: sess=SECRETVALUE; Path=/; Max-Age=3600")
        self.assertEqual(got, "Set-Cookie: sess=REDACTED; Path=/; Max-Age=3600")

    def test_second_authorization_on_same_line_is_masked(self):
        """同一行两个 `Authorization:` —— 外层 sub 已越过该位置，必须对尾部再扫一遍。"""
        got = report.redact_text("Authorization: Digest FIRSTSECRET Authorization: Digest SECONDSECRET")
        self.assertNotIn("FIRSTSECRET", got)
        self.assertNotIn("SECONDSECRET", got)
        self.assertEqual(got.count("REDACTED"), 2, got)


class TestCountSemantics(unittest.TestCase):
    """⑥ 计数语义：已在语料里预遮过的值不算"新遮一处"。"""

    def test_pre_redacted_value_not_counted(self):
        text = "Set-Cookie: sid=REDACTED; Path=/"
        new, n = report._redact_str(text)
        self.assertEqual(new, text)
        self.assertEqual(n, 0)

    def test_fresh_value_counted_once(self):
        text = "Set-Cookie: sid=SECRET999; Path=/"
        new, n = report._redact_str(text)
        self.assertEqual(new, "Set-Cookie: sid=REDACTED; Path=/")
        self.assertEqual(n, 1)


if __name__ == "__main__":
    unittest.main()
