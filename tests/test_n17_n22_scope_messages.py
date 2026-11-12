"""N17（拼接件丢数据）与 N22（失败文案自相矛盾）的判据。

## N17：一份文件里拼了两份材料

现状（改前）：
```
raw(有 CL) + Burp 导出   → 事务 1，只报「其后还有 173 字节未被消费」← 说了数量，没说是什么
raw(无 CL) + Burp 导出   → 事务 1，只有通用那句            ← 一个字都不说
Burp 导出 + raw         → AdapterError「XML 解析失败（junk after document element）」
                          ← 把"两份材料拼在一起"说成"你的 XML 有语法错"
```
改后：有 CL 时报出剩余字节**并描述形态**；无 CL 时讲明正文按"到文件尾"处理、
拼接件会被算进正文；Burp 后拼接时报"第一个 XML 文档之后还有内容，像两份材料被拼进同一个文件"。

## N22：文案与事实相反

改前所有 Burp 失败都写「但不是合法 XML」。可 `<?php ?><items><item><url>x</url></item></items>`
**是**合法 XML——只是没有可用的 `<item>`（缺 `<request>`/`<response>`）。
前半句与括号里的原因互相打架，读者会被引去查 XML 语法。

## 反向锚

* 去掉 `_describe_leftover` 的调用 → 形态断言红；
* 去掉无 CL 那条 note → `test_no_content_length_says_body_runs_to_eof` 红；
* 把 `reason` 分档删掉（退回一律「但不是合法 XML」）→ `test_valid_xml_without_usable_item` 红。
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import loader  # noqa: E402

SEP = chr(13) + chr(10)
BURP = ('<?xml version="1.0"?>' + SEP
        + "<items><item><request><![CDATA[GET /b HTTP/1.1" + SEP + "Host: b.test" + SEP + SEP
        + "]]></request><response><![CDATA[HTTP/1.1 200 OK" + SEP + SEP + "ok]]></response></item></items>")
RAW_CL = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
          + SEP.join(["HTTP/1.1 200 OK", "Content-Length: 5", "", "hello"]))
RAW_NOCL = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
            + SEP.join(["HTTP/1.1 200 OK", "X-Only: 1", "", "hello"]))


def _write(blob: bytes) -> Path:
    handle = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
    handle.write(blob)
    handle.close()
    return Path(handle.name)


def _scope_notes(blob: str):
    loaded = loader.load_exchange(_write(blob.encode("utf-8")))
    return loaded, [n for n in (loaded.notes or []) if n.startswith("解析范围")]


class TestConcatScopeUnnamed(unittest.TestCase):
    """N17：拼接件不能静默——必须说清丢了多少、像什么。"""

    def test_content_length_leftover_names_xml_shape(self):
        loaded, notes = _scope_notes((RAW_CL + SEP + SEP + BURP))
        self.assertEqual(len(loaded.exchange.transactions), 1)
        joined = " ".join(notes)
        self.assertIn("173 字节未被消费", joined)
        self.assertIn("形态像另一份 XML", joined,
                      f"没描述剩余内容的形态：{notes}")

    def test_content_length_leftover_names_request_shape(self):
        _, notes = _scope_notes(RAW_CL + SEP + SEP + RAW_CL)
        self.assertIn("形态像另一份请求行", " ".join(notes), f"实得：{notes}")

    def test_no_content_length_says_body_runs_to_eof(self):
        _, notes = _scope_notes(RAW_NOCL + SEP + SEP + BURP)
        self.assertTrue(
            any("正文按「到文件尾」处理" in n for n in notes),
            f"无 CL 时没有任何口径说明，拼接件会被静默算进正文：{notes}",
        )

    def test_burp_then_raw_says_two_documents_spliced(self):
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write((BURP + SEP + SEP + RAW_CL).encode("utf-8")))
        text = str(caught.exception)
        self.assertIn("第一个 XML 文档之后还有内容", text)
        self.assertIn("两份材料被拼进", text)
        # 这里「不是合法 XML」是**事实**（XML 文档后还有内容），
        # 和 2 BOT 验证过的四要素并存，不冲突；关键是必须点出"拼接"这一层。
        self.assertIn("请用 Burp 重新导出", text)


class TestBurpFailureMessagesMatchFacts(unittest.TestCase):
    """N22：`reason` 分档——「合法 XML 但没用」不许说成「不是合法 XML」。"""

    def test_valid_xml_without_usable_item(self):
        blob = ("<?php echo 1; ?>" + SEP
                + "<items><item><url>x</url></item></items>")
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(blob.encode("utf-8")))
        text = str(caught.exception)
        self.assertIn("合法 XML", text)
        self.assertIn("没有可解析的 <item>", text)
        self.assertNotIn("但不是合法 XML", text,
                         "合法 XML 被说成非法——文案与事实相反")

    def test_genuinely_broken_xml_keeps_old_wording(self):
        blob = '<?xml version="1.0"?><items><item></items>'
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(blob.encode("utf-8")))
        self.assertIn("但不是合法 XML", str(caught.exception))

    def test_forced_burp_on_html_root_names_root_problem(self):
        blob = "<!DOCTYPE html>" + SEP + "<html><items><item>x</item></items></html>"
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(blob.encode("utf-8")), fmt="burp")
        text = str(caught.exception)
        self.assertIn("合法 XML", text)
        self.assertIn("根元素不是", text)


class TestRealCorpusUnaffected(unittest.TestCase):
    """真实语料不能被这批文案改动带歪：正文里含 XML 的抓包仍是 1 笔、无虚假拼接警告。"""

    def test_xml_body_capture_has_no_splice_warning(self):
        path = ROOT / "data" / "real-20261109b-direct" / "api-httpbin-xml.raw"
        if not path.exists():
            self.skipTest("语料不在，跳过（不当作通过）")
        loaded = loader.load_exchange(path)
        self.assertEqual(len(loaded.exchange.transactions), 1)
        joined = " ".join(loaded.notes or [])
        self.assertNotIn("形态像另一份 XML", joined,
                         "正文里的 XML 被误报成拼接件")
        self.assertNotIn("两份材料被拼进", joined)


if __name__ == "__main__":
    unittest.main()


class TestBase64PayloadReason(unittest.TestCase):
    """D3（4 BOT 打出）：N22 的同类错在 base64 路径上复发。

    XML **完全合法**，坏的是 `<request base64="true">` 里的内容。
    旧版 `_burp_payload` 抛错不带 reason ⇒ 落到兜底分支 ⇒ 说成「但不是合法 XML」，
    与 N22 要消灭的"说反"是同一个病，只是换了条路径。
    """

    BLOB = ('<?xml version="1.0"?>' + SEP
            + '<items><item><request base64="true">!!!not-base64!!!</request>'
            + '<response base64="false"><![CDATA[HTTP/1.1 200 OK' + SEP + SEP + 'ok]]></response>'
            + '</item></items>')

    def test_message_says_valid_xml_bad_payload(self):
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(self.BLOB.encode("utf-8")))
        text = str(caught.exception)
        self.assertIn("合法 XML", text)
        self.assertIn("base64", text)
        self.assertIn("解不开", text)
        self.assertNotIn("但不是合法 XML", text,
                         "合法 XML 被说成非法——base64 路径上复发了 N22")

    def test_reason_reaches_the_caller(self):
        """4 BOT 的结构性观察：包装层的异常 reason 全是 None，等于分档对外失效。"""
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(self.BLOB.encode("utf-8")))
        self.assertEqual(getattr(caught.exception, "reason", None), "payload")


class TestNoContentLengthNoise(unittest.TestCase):
    """D2（4 BOT 实测 322/680 = 47.4%）：无 CL 就无条件刷一条 = 噪音。

    改成：只有正文里**真的找到行首标记**才报，并给行号与偏移。
    """

    def _notes(self, blob: str):
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        return [n for n in (loaded.notes or []) if n.startswith("解析范围")]

    def test_plain_body_without_marker_is_silent(self):
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "X-Only: 1", "", "hello world"]))
        self.assertFalse(any("到文件尾" in n for n in self._notes(blob)),
                         "没有拼接迹象时不该刷噪音")

    def test_empty_body_is_silent(self):
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "X-Only: 1", "", ""]))
        self.assertFalse(any("到文件尾" in n for n in self._notes(blob)))

    def test_marker_inside_body_is_reported_with_position(self):
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "X-Only: 1", "", "hello"])
                + SEP + SEP + '<?xml version="1.0"?><items><item><url>x</url></item></items>')
        notes = self._notes(blob)
        hit = [n for n in notes if "到文件尾" in n]
        self.assertTrue(hit, f"正文里有 <?xml 却没报：{notes}")
        self.assertIn("第", hit[0])
        self.assertIn("字节", hit[0])

    def test_body_starting_with_xml_is_not_a_splice(self):
        """正文本身就是 XML（真实语料里有 3 份）时，标记在第 0 行，不算拼接。"""
        path = ROOT / "data" / "real-20261109b-direct" / "api-httpbin-xml.raw"
        if not path.exists():
            self.skipTest("语料不在，跳过")
        loaded = loader.load_exchange(path)
        self.assertFalse(any("到文件尾" in n for n in (loaded.notes or [])))


class TestSpliceFixtures(unittest.TestCase):
    """D1（4 BOT）：三档形态描述在真实语料上 0 次触发——唯一价值场景缺样本。

    所以把三种拼接**形状**固化成夹具（`data/formats/splice/`），
    让"拼接件"这件事以后有回归锤，不依赖某天的抓包目录还在不在。
    """

    def test_raw_then_burp_reports_leftover_shape(self):
        path = ROOT / "data" / "formats" / "splice" / "raw_then_burp.txt"
        loaded = loader.load_exchange(path)
        self.assertEqual(len(loaded.exchange.transactions), 1)
        joined = " ".join(loaded.notes or [])
        self.assertIn("形态像另一份 XML", joined)

    def test_burp_then_raw_names_splice(self):
        path = ROOT / "data" / "formats" / "splice" / "burp_then_raw.txt"
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(path)
        self.assertIn("两份材料被拼进", str(caught.exception))

    def test_raw_without_length_then_burp_reports_position(self):
        path = ROOT / "data" / "formats" / "splice" / "raw_nocl_then_burp.txt"
        loaded = loader.load_exchange(path)
        joined = " ".join(loaded.notes or [])
        self.assertIn("<?xml 声明", joined)
        self.assertIn("字节", joined)


class TestBodyEndCauseWording(unittest.TestCase):
    """1 BOT 打出：`_declared_body_end` 返回 None 有两种成因，旧文案一律说"没有 Content-Length"。

    对**截断**（CL 声明大于实有字节）的文件，那是说反话——实测 55 份全中。
    """

    def _notes(self, blob: str):
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        return [n for n in (loaded.notes or []) if n.startswith("解析范围")]

    def test_truncated_content_length_is_named_as_truncation(self):
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "Content-Length: 9999", "", "only-a-bit"]))
        joined = " ".join(self._notes(blob))
        self.assertIn("Content-Length: 9999", joined, joined)
        self.assertIn("截断", joined, joined)
        self.assertNotIn("没有 Content-Length", joined, "截断件不许说成'没有 Content-Length'")

    def test_head_request_has_no_body_note(self):
        blob = (SEP.join(["HEAD /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "X-Only: 1", "", ""]))
        joined = " ".join(self._notes(blob))
        self.assertNotIn("Content-Length:", joined, f"HEAD 不该报正文长度问题：{joined}")

    def test_real_truncated_capture_is_not_called_no_length(self):
        path = ROOT / "data" / "real-20261109b-direct" / "news-cnn.raw"
        if not path.exists():
            self.skipTest("语料不在，跳过")
        loaded = loader.load_exchange(path)
        joined = " ".join(loaded.notes or [])
        if "截断" in joined:
            self.assertNotIn("没有 Content-Length", joined)


class TestReasonClosedSet(unittest.TestCase):
    """1 BOT 建议：原因码要有闭集，否则新增 reason 会静默落到错误文案。"""

    def test_reasons_are_declared(self):
        self.assertEqual(set(loader.ADAPTER_REASONS),
                         {"not-xml", "root", "no-item", "payload"})

    def test_every_reason_has_a_branch(self):
        """源码里每个原因码都得真的被用到（防止闭集里写了个没人发的码）。"""
        source = (ROOT / "src" / "loader.py").read_text(encoding="utf-8")
        for reason in loader.ADAPTER_REASONS:
            with self.subTest(reason=reason):
                self.assertIn(f'reason="{reason}"', source)

    def test_unknown_reason_falls_back_neutrally(self):
        """模拟将来新增的未知原因码：文案必须是中性事实，不许出现"不是合法 XML"。"""
        original = loader._ADAPTERS["burp"]

        def _boom(data, path, notes):
            raise loader.AdapterError(f"{path.name}: 假失败", reason="brand-new")

        loader._ADAPTERS["burp"] = _boom
        try:
            with self.assertRaises(loader.AdapterError) as caught:
                loader.load_exchange(_write(b'<?xml version="1.0"?><items><item/></items>'))
        finally:
            loader._ADAPTERS["burp"] = original
        text = str(caught.exception)
        self.assertIn("原因码 brand-new", text)
        self.assertNotIn("但不是合法 XML", text)


class TestSpliceMarkerForms(unittest.TestCase):
    """4 BOT 二审打出的两条：`cat` 不留尾换行、以及无 `<?xml` 声明的 Burp 拼接。

    * 位置判据从「行首」放宽为「行首 **或** 紧跟 `>`」——`cat a.raw b.xml`
      而 a.raw 末尾没有换行时，`</rss><?xml …` 拼在同一行，旧判据完全静默；
    * XML 根判据要严：裸 `<items` 会误报（正文本身是 XML），必须邻近 `<request`/`<response`。
    """

    def _note(self, name):
        path = ROOT / "data" / "formats" / "splice" / name
        loaded = loader.load_exchange(path)
        hits = [n for n in (loaded.notes or []) if "到文件尾" in n]
        return hits[0] if hits else ""

    def test_same_line_splice_is_reported(self):
        note = self._note("raw_nocl_then_burp_sameline.txt")
        self.assertIn("紧贴在前一份报文末尾", note, note)

    def test_line_start_splice_is_reported(self):
        note = self._note("raw_nocl_then_burp.txt")
        self.assertIn("行首对齐", note, note)

    def test_burp_without_declaration_is_reported(self):
        note = self._note("raw_nocl_then_burp_nodecl.txt")
        self.assertIn("Burp 导出的 <items> 根元素", note, note)

    def test_bare_items_in_body_is_not_reported(self):
        """裸 `<items>` 不算拼接：正文本身就是 XML 的抓包有 3 份，误报面实测 0。"""
        self.assertEqual(self._note("body_with_bare_items.txt"), "")


class TestZeroBodyArrived(unittest.TestCase):
    """1 BOT 裁决：正文一字节都没到 ≠ 截断，要单独一档（最恶劣形态不能被稀释）。"""

    def test_zero_body_is_its_own_wording(self):
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "Content-Length: 13864", "", ""]))
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        joined = " ".join(n for n in (loaded.notes or []) if n.startswith("解析范围"))
        self.assertIn("一字节都没到", joined, joined)
        self.assertIn("13864", joined)
        self.assertNotIn("（截断 / 未收全）", joined, "0 字节被当成普通截断了")

    def test_partial_body_still_says_truncated(self):
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "Content-Length: 9999", "", "only-a-bit"]))
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        joined = " ".join(n for n in (loaded.notes or []) if n.startswith("解析范围"))
        self.assertIn("（截断 / 未收全）", joined)
        self.assertNotIn("一字节都没到", joined)


class TestHeadIsRecognised(unittest.TestCase):
    """4 BOT 三审：`getattr(request, "method", "")` 是**死代码**——`_Message` 没有 method 字段。

    `getattr` 静默返回 `""`，于是 `method == "HEAD"` 永远不成立，HEAD 响应
    （合法声明 CL、本无正文）被报成「截断」。实测 3 份：py_curlse_head / py_httpbin_pair_head /
    py_wikipedia_head。
    """

    HEAD_FILES = ("py_curlse_head.raw", "py_httpbin_pair_head.raw", "py_wikipedia_head.raw")

    def test_message_exposes_method(self):
        from src.loader import _Message
        self.assertEqual(_Message(start_line="HEAD /x HTTP/1.1").method, "HEAD")
        self.assertEqual(_Message(start_line="GET / HTTP/1.1").method, "GET")
        self.assertEqual(_Message(start_line="HTTP/1.1 200 OK").method, "HTTP/1.1")

    def test_head_captures_have_no_truncation_note(self):
        for name in self.HEAD_FILES:
            path = ROOT / "data" / "real" / name
            if not path.exists():
                continue
            with self.subTest(file=name):
                loaded = loader.load_exchange(path)
                joined = " ".join(loaded.notes or [])
                self.assertEqual(loaded.exchange.transactions[0].request.method, "HEAD")
                self.assertNotIn("（截断 / 未收全）", joined, f"{name} 的 HEAD 响应被当成截断")
                self.assertNotIn("一字节都没到", joined, f"{name} 的 HEAD 响应被当成正文没到")

    def test_no_getattr_on_message_fields(self):
        """守卫（AST 级）：不许用 `getattr(对象, "常量属性名")` 去猜我们自己的字段。

        为什么必须是 AST 而不是 grep：写这条守卫时，`_Message.method` 的 docstring 里
        正引用着 `getattr(request, "method", "")`，grep 会把**说明文字**当成违规代码。
        只认真正的 Call 节点，才既拦得住回归、又不拦文档。
        """
        import ast

        source = (ROOT / "src" / "loader.py").read_text(encoding="utf-8")
        tree = ast.parse(source)

        declared = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        declared.add(item.target.id)
                    elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        declared.add(item.name)

        offenders = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Name) and func.id == "getattr"):
                continue
            if len(node.args) < 2:
                continue
            target, attr = node.args[0], node.args[1]
            if not isinstance(attr, ast.Constant) or not isinstance(attr.value, str):
                continue
            if not isinstance(target, ast.Name) or target.id not in {"request", "response", "message"}:
                continue
            if attr.value not in declared:
                offenders.append(f"{target.id}.{attr.value}（第 {node.lineno} 行）")
        self.assertEqual(offenders, [], f"getattr 猜了不存在的字段：{offenders}")



class TestNotesDoNotContradict(unittest.TestCase):
    """1 BOT 的判据：**同一份文件里「正文没到」与「HEAD 符合 RFC」不能同时出现**。

    改前 `py_curlse_head.raw` 两条注记并存：
      解析范围：…但正文一字节都没到（连接中断 / 未收全）
      事务 0：HEAD 响应没有正文符合 RFC 9110 §9.3.2…不算异常
    读者只会更糊涂，而且真正恶劣的"正文没到"被 3 份正常 HEAD 占位后失去区分度。
    """

    RFC_MARK = "RFC 9110 §9.3.2"

    def test_head_files_never_say_body_missing(self):
        for name in ("py_curlse_head.raw", "py_httpbin_pair_head.raw", "py_wikipedia_head.raw"):
            path = ROOT / "data" / "real" / name
            if not path.exists():
                continue
            with self.subTest(file=name):
                loaded = loader.load_exchange(path)
                joined = " ".join(loaded.notes or [])
                self.assertNotIn("未收全", joined, f"{name}：HEAD 被当成截断")
                self.assertNotIn("一字节都没到", joined, f"{name}：HEAD 被当成正文没到")
                self.assertIn(self.RFC_MARK, joined, f"{name}：豁免说明丢了")

    def test_no_corpus_file_has_both_contradicting_notes(self):
        """全语料扫描：不允许任何一份文件同时出现这两条互相打架的注记。"""
        offenders = []
        for directory in sorted((ROOT / "data").glob("real*")):
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                if not path.is_file() or path.suffix.lower() not in (".raw", ".curl", ".har", ".xml"):
                    continue
                try:
                    loaded = loader.load_exchange(path)
                except Exception:                                  # noqa: BLE001
                    continue
                joined = " ".join(loaded.notes or [])
                truncated = ("未收全" in joined) or ("一字节都没到" in joined)
                if truncated and self.RFC_MARK in joined:
                    offenders.append(f"{directory.name}/{path.name}")
        self.assertEqual(offenders, [], f"注记自相矛盾：{offenders[:5]}")


class TestUnitsAreBytesNotChars(unittest.TestCase):
    """4 BOT 四审：`Content-Length` 是**字节**，`len(str)` 是**字符**，混算会造出假截断。

    实测：246 份报截断里 123 份（50%）是这么来的；「≤8 字节尾部缺失」32 份全落在这一档。
    根因是把 `len(message_text) - head_end`（字符）与 `Content-Length`（字节）直接比。
    """

    def _notes(self, path):
        loaded = loader.load_exchange(path)
        return " ".join(loaded.notes or [])

    def test_utf8_capture_with_exact_cl_is_not_truncated(self):
        """① home-python.raw：CL 与真实字节相等，改前报截断、改后不报。"""
        hits = list((ROOT / "data").rglob("home-python.raw"))
        if not hits:
            self.skipTest("语料不在，跳过")
        notes = self._notes(hits[0])
        self.assertNotIn("未收全", notes)
        self.assertNotIn("尾部字节缺失", notes)
        self.assertNotIn("一字节都没到", notes)

    def test_pure_ascii_is_stable(self):
        """② 纯 ASCII：改前改后都不报（单位错只在多字节正文上显形）。"""
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "Content-Length: 5", "", "hello"]))
        notes = " ".join(loader.load_exchange(_write(blob.encode("utf-8"))).notes or [])
        self.assertNotIn("未收全", notes)

    def test_chinese_body_reports_real_bytes(self):
        """③ 合成件：CL = 中文正文的 UTF-8 字节数 ⇒ 不算截断，且报的数字是字节不是字符。"""
        body = "中文正文五字"                       # 6 个字符 / 18 字节（UTF-8）
        declared = len(body.encode("utf-8"))
        self.assertNotEqual(declared, len(body))     # 前提：这份夹具确实多字节
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", f"Content-Length: {declared}", "", body]))
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        notes = " ".join(loaded.notes or [])
        self.assertNotIn("未收全", notes, "多字节正文被当成截断")
        self.assertNotIn("未被消费", notes, "正文边界算错，留下了假剩余")

    def test_declared_body_end_is_char_index(self):
        """`_declared_body_end` 的返回值是**字符下标**（调用方拿它切片），不能是字节偏移。"""
        body = "中文"
        declared = len(body.encode("utf-8"))          # 6 字节
        response = (SEP.join(["HTTP/1.1 200 OK", f"Content-Length: {declared}", "", body]))
        end = loader._declared_body_end(response, encoding="utf-8")
        self.assertEqual(response[end:], "", f"下标 {end} 切不干净（字符 {len(response)} 个）")


class TestNoMixedUnitsInBoundaryMath(unittest.TestCase):
    """口径守卫（4 BOT 建议）：正文边界计算里不许再出现"字符长度"与 Content-Length 同框。

    `Content-Length` 是字节；`len(str)` 是字符。两者一混，多字节正文就被判成截断，
    而且**不会报错**——只会静默地少解析/多警告。
    """

    def test_boundary_helpers_use_byte_len_only(self):
        source = (ROOT / "src" / "loader.py").read_text(encoding="utf-8")
        start = source.index("def _declared_body_end")
        end = source.index("def _describe_leftover")
        region = source[start:end]
        self.assertIn("_byte_len(", region, "边界计算里没有按字节算长度")
        self.assertNotIn("len(message_text)", region,
                         "边界计算里又出现了 len(message_text)（字符数），会和 Content-Length 混算")


class TestBodyFactsAreStructured(unittest.TestCase):
    """1 BOT / 4 BOT 共同要求：正文完整性必须是**结构化字段**，不是 notes 里的文字。

    理由（1 BOT）：靠 `'截断' in notes[0]` 做程序化判定，正是 `reason` 要消灭的字符串匹配；
    而且抓包 manifest 里有 `truncated` 字段，报告侧没有会造成两侧对账错位。
    """

    def test_loaded_exchange_exposes_body_facts(self):
        path = ROOT / "data" / "real" / "py_curlse_head.raw"
        if not path.exists():
            self.skipTest("语料不在，跳过")
        loaded = loader.load_exchange(path)
        self.assertIs(loaded.body_truncated, False, "HEAD 被标成截断")
        self.assertEqual(loaded.body_declared_bytes, 13864)
        self.assertEqual(loaded.body_available_bytes, 0)

    def test_truncated_capture_sets_true_with_numbers(self):
        path = ROOT / "data" / "real-20261109b-direct" / "news-cnn.raw"
        if not path.exists():
            self.skipTest("语料不在，跳过")
        loaded = loader.load_exchange(path)
        self.assertIs(loaded.body_truncated, True)
        self.assertGreater(loaded.body_declared_bytes or 0, loaded.body_available_bytes or 0)

    def test_facts_and_notes_agree(self):
        """事实字段与文字注记必须同口径：说"截断"就必须 truncated=True，反之亦然。"""
        disagreements = []
        for directory in sorted((ROOT / "data").glob("real*")):
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                if not path.is_file() or path.suffix.lower() not in (".raw", ".curl", ".har", ".xml"):
                    continue
                try:
                    loaded = loader.load_exchange(path)
                except Exception:                                  # noqa: BLE001
                    continue
                joined = " ".join(loaded.notes or [])
                says_truncated = ("未收全" in joined) or ("一字节都没到" in joined)
                if says_truncated != bool(loaded.body_truncated):
                    disagreements.append(f"{directory.name}/{path.name}: 注记={says_truncated} 字段={loaded.body_truncated}")
        self.assertEqual(disagreements, [], f"事实与注记不同口径：{disagreements[:5]}")

    def test_report_json_carries_the_fields(self):
        import json
        import subprocess
        import sys
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "src.report", "data/real", "--format", "json", "--no-timestamp"],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        payload = json.loads(proc.stdout)
        for key in ("body_truncated", "body_declared_bytes", "body_available_bytes"):
            with self.subTest(key=key):
                self.assertIn(key, payload["inputs"][0], f"报告 inputs[] 缺结构化字段 {key}")


class TestChunkedSizesAreBytes(unittest.TestCase):
    """4 BOT 五审甲：chunk 头写的是**字节**数，在 str 上 `position += size` 会把多字节正文错位。

    实测：chunked 件里含非 ASCII 的 14 份**恰好全部**被报「分块没有正常结束」。
    """

    def _notes(self, blob: str):
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        return " ".join(loaded.notes or [])

    def test_multibyte_chunked_body_is_complete(self):
        body = "中文五字"                                   # 15 字节 / 5 字符
        self.assertNotEqual(len(body), len(body.encode("utf-8")))
        chunked = f"{len(body.encode('utf-8')):x}\r\n{body}\r\n0\r\n\r\n"
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", "Transfer-Encoding: chunked", "", ""])
                + chunked)
        notes = self._notes(blob)
        self.assertNotIn("分块没有正常结束", notes, f"多字节 chunked 被误判：{notes}")

    def test_real_chunked_captures_only_report_genuine_truncation(self):
        """剩下的「分块没正常结束」必须是文件里真的没有终止块——不许再留误报。"""
        false_alarms = []
        for directory in sorted((ROOT / "data").glob("real*")):
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                if not path.is_file() or path.suffix.lower() not in (".raw", ".curl", ".har", ".xml"):
                    continue
                try:
                    loaded = loader.load_exchange(path)
                except Exception:                                  # noqa: BLE001
                    continue
                if "分块没有正常结束" not in " ".join(loaded.notes or []):
                    continue
                raw = path.read_bytes()
                at = raw.rfind(b"0\r\n\r\n")
                if at >= 0 and raw[at + 5:].strip() == b"":
                    false_alarms.append(f"{directory.name}/{path.name}")
        self.assertEqual(false_alarms, [], f"文件其实以终止块结尾却报未结束：{false_alarms[:5]}")

    def test_chunked_helper_operates_on_bytes(self):
        """区域守卫：chunked 消费必须走字节（`b"\r\n"` / 字节 hex 集合），不许回到 str。"""
        source = (ROOT / "src" / "loader.py").read_text(encoding="utf-8")
        start = source.index("def _consume_chunked_bytes")
        end = source.index("def _consume_chunked_text")
        region = source[start:end]
        self.assertIn('data.find(', region, "没在字节上找 chunk 终止符")
        self.assertNotIn("text.find(", region, "chunked 消费又回到 str 上找终止符")
        self.assertNotIn('set("0123456789abcdefABCDEF")', region,
                         "hex 字符集又用回了 str（应与字节比较）")


class TestBodyBytesRoundTrip(unittest.TestCase):
    """4 BOT 五审乙：canonical 编回时换编码 ⇒ 每字符少 1 字节、尾部却一致。

    UTF-8 的 `°`(C2 B0) → `U+00B0` → 按 latin-1 编只剩 `B0`。
    后果：正文被标 truncated ⇒ 正文规则集体 skip（非 ASCII 正文白丢覆盖）。
    """

    def test_multibyte_body_byte_exact(self):
        body = "°±×" * 2                                   # 6 个字符、UTF-8 共 12 字节
        declared = len(body.encode("utf-8"))
        self.assertNotEqual(declared, len(body))
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""])
                + SEP.join(["HTTP/1.1 200 OK", f"Content-Length: {declared}", "", ""])
                + body)
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        response = loaded.exchange.transactions[0].response
        self.assertEqual(len(response.body_bytes), declared,
                         f"正文少了 {declared - len(response.body_bytes)} 字节（换编码吃掉多字节前导字节）")
        self.assertEqual(response.body_bytes, body.encode("utf-8"))
        self.assertIs(loaded.body_truncated, False)

    def test_real_corpus_body_bytes_appear_verbatim(self):
        """全语料：解析出的正文字节必须在源文件里**原样出现**（不许被重新编码）。

        判据范围收窄（不是放水，是排除**本来就不同**的情形）：
        - HAR 的正文是 JSON 里的转义字符串，源文件里本来就没有原样字节；
        - 带 Content-Encoding 的正文会被解压，原样字节同样不在文件里。
        这两种都不是"被重新编码"，混进来只会让这条用例变成噪音。
        """
        broken = []
        skipped = 0
        for directory in sorted((ROOT / "data").glob("real*")):
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                if not path.is_file() or path.suffix.lower() not in (".raw", ".xml"):
                    continue
                try:
                    loaded = loader.load_exchange(path)
                except Exception:                              # noqa: BLE001
                    continue
                transactions = loaded.exchange.transactions
                if not transactions or transactions[0].response is None:
                    continue
                response = transactions[0].response
                header_names = {
                    str(getattr(name, "name", name)).lower()
                    for name in (response.headers or ())
                }
                if "content-encoding" in header_names or "transfer-encoding" in header_names:
                    # 解压 / 去分块之后的正文字节，源文件里本来就没有原样副本。
                    skipped += 1
                    continue
                body = response.body_bytes
                if len(body) < 16:
                    continue
                if body not in path.read_bytes():
                    broken.append(f"{directory.name}/{path.name}")
        self.assertEqual(broken, [], f"正文字节被重新编码（源文件里找不到原样字节）：{broken[:5]}")


class TestResponseBoundaryIsBytes(unittest.TestCase):
    """`find_response_offset` 按声明切请求正文时也必须是**字节**边界。

    这是单位错第三处：`body_end = head_end + int(content_length)` 在字符上算。
    请求正文含多字节字符时，响应起点会被算到正文中间 ⇒ 找不到状态行 ⇒
    整份文件报「疑似响应未解析」（或把半截正文当响应开头）。
    """

    def test_multibyte_request_body_then_response(self):
        body = "中文五字"                                  # 5 字符 / 15 字节
        declared = len(body.encode("utf-8"))
        self.assertNotEqual(declared, len(body))
        # 请求正文与状态行**紧贴**（真实抓包常见：正文末尾没有换行）
        blob = (SEP.join(["POST /a HTTP/1.1", "Host: a.test", f"Content-Length: {declared}", "", ""])
                + body
                + "HTTP/1.1 200 OK" + SEP + "Content-Length: 2" + SEP + SEP + "hi")
        loaded = loader.load_exchange(_write(blob.encode("utf-8")))
        self.assertEqual(len(loaded.exchange.transactions), 1, "响应侧没被正确切开")
        transaction = loaded.exchange.transactions[0]
        self.assertIsNotNone(transaction.request, "请求侧丢失")
        self.assertEqual(transaction.request.body_bytes, body.encode("utf-8"),
                         "请求正文被切短（边界按字符算就会这样）")
        self.assertEqual(transaction.response.status_code, 200)


class TestRemainingBytesAreBytes(unittest.TestCase):
    """口径巡检第 4 处：`find_response_offset` 报「剩余 N 字节」，N 却是字符数。

    实测：尾部 18 字节的中文被抓包尾部，旧实现报「剩余 6 字节」（6 个字符 × 3 字节）。
    错误文案里的数字错会让排查方向偏——"剩 6 字节"和"剩 18 字节"是不同的线索。
    """

    def test_remaining_reports_bytes_not_chars(self):
        tail = "中文正文四字"                                  # 6 字符 / 18 字节
        self.assertEqual(len(tail), 6)
        self.assertEqual(len(tail.encode("utf-8")), 18)
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""]) + tail)
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(blob.encode("utf-8")))
        message = str(caught.exception)
        self.assertIn("剩余 18 字节", message, f"报的不是字节数：{message}")
        self.assertNotIn("剩余 6 字节", message)

    def test_remaining_ascii_unchanged(self):
        """纯 ASCII：字节数 == 字符数，前后一致（确保修复没改变原有行为）。"""
        blob = (SEP.join(["GET /a HTTP/1.1", "Host: a.test", "", ""]) + "abcdef")
        with self.assertRaises(loader.AdapterError) as caught:
            loader.load_exchange(_write(blob.encode("utf-8")))
        self.assertIn("剩余 6 字节", str(caught.exception))


class TestEncodingIsRequired(unittest.TestCase):
    """M1（4 BOT 六审）：`encoding` 不许有默认值。

    理由：默认 `latin-1` 给了"忘了传也不会炸"的错觉，而它**会在多字节文本上炸**：

        _char_index_at_byte("…中文正文", 10, "latin-1") → UnicodeEncodeError

    4 BOT 写复核脚本时两次踩到。默认值去掉后，忘传立刻 `TypeError`，而不是在特定输入上崩。
    """

    def test_declared_body_end_requires_encoding(self):
        with self.assertRaises(TypeError):
            loader._declared_body_end("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")

    def test_find_response_offset_requires_encoding(self):
        with self.assertRaises(TypeError):
            loader.find_response_offset("GET / HTTP/1.1\r\n\r\n", notes=[])

    def test_announce_parse_scope_requires_encoding(self):
        with self.assertRaises(TypeError):
            loader._announce_parse_scope("HTTP/1.1 200 OK\r\n\r\n", [], None)

    def test_char_index_helper_requires_encoding(self):
        with self.assertRaises(TypeError):
            loader._char_index_at_byte("abc", 1)
