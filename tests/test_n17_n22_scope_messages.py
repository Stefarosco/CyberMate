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
