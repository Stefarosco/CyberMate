"""解析层的四类诚实性问题（第四批）。

用户任务书对应关系
------------------
- ``2BOT-1``（P1）一个 `.raw` 里两份裸报文 → 第二份**静默消失**，报告仍写「1 项」。
  **本批按用户要求只做「明确告知解析范围」的低成本方案，不重写切分算法。**
- ``2BOT-2``（P2）`Set-Cookie: sid=abc; =HttpOnly; Secure` → 照报「缺 HttpOnly」，
  而 evidence 就是那一行（里面明明有 `=HttpOnly`）→ **结论与证据自相矛盾**。
- ``2BOT-3``（P3）读取失败时 JSON `inputs[]` 有 `ok=false` 却**没有 error 字段** → 不可追溯。
- ``2BOT-4``（P3）请求 LF + 响应 CRLF → 多出一条假 note「无法解析的头行已忽略 …」，
  而那行没丢（同批全 CRLF 的样本 0 条 note、findings 完全相同）。

判据的共同原则：**报告不得说出一件与它自己给出的证据相反的话，也不得把"没解析"说成"解析完了"。**
"""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

REQ = b"GET /a HTTP/1.1\nHost: a.test\n\n"

BARE_TWO = (
    REQ
    + b"HTTP/1.1 200 OK\nContent-Type: text/html\nX-A: 1\n\nx\n"
    + b"GET /b HTTP/1.1\nHost: two.test\n\n"
    + b"HTTP/1.1 200 OK\nContent-Type: text/html\nX-B: 2\n\ny\n"
)

CRLF_ONE = (
    b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-A: 1\r\n\r\nx\r\n"
)


def _run_bytes(payload, name="in.raw"):
    """把字节写进临时文件后跑 CLI，返回解析后的 JSON。"""
    with tempfile.TemporaryDirectory() as td:
        src = pathlib.Path(td) / name
        src.write_bytes(payload)
        out = pathlib.Path(td) / "r.json"
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", str(src), "--format", "json",
             "--no-timestamp", "-o", str(out)],
            cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        assert out.exists(), proc.stderr[-800:]
        return json.loads(out.read_text(encoding="utf-8"))


def _notes(item):
    return " ".join(str(n) for n in (item.get("notes") or []))


class TestBareMessagesAreNotSilentlyDropped(unittest.TestCase):
    """2BOT-1：多份裸报文不许静默丢失；不支持完整切分时必须明说解析范围。"""

    def test_second_message_is_either_parsed_or_announced(self):
        doc = _run_bytes(BARE_TWO)
        item = doc["inputs"][0]
        parsed_second = any("two.test" in json.dumps(f, ensure_ascii=False)
                            for f in doc["findings"]) or "two.test" in json.dumps(
                                item, ensure_ascii=False)
        announced = ("未解析" in _notes(item)
                     or "只解析" in _notes(item)
                     or "解析范围" in _notes(item))
        self.assertTrue(
            parsed_second or announced,
            "第二份裸报文既没被解析，也没有任何提示——这正是静默丢数据。"
            f"notes={_notes(item)!r}")

    def test_announcement_states_the_scope_with_a_number(self):
        """提示必须给数字（几段看到了、解析了几段），不能只说"可能不完整"。"""
        doc = _run_bytes(BARE_TWO)
        text = _notes(doc["inputs"][0])
        if "未解析" not in text and "只解析" not in text:
            self.skipTest("该输入已被完整解析，无需提示")
        self.assertTrue(any(ch.isdigit() for ch in text),
                        f"提示里没有数字，读者不知道丢了几段：{text!r}")

    def test_single_message_gets_no_such_warning(self):
        """反向锚：正常单报文不得凭空多出"未解析"提示。"""
        doc = _run_bytes(REQ + b"HTTP/1.1 200 OK\nContent-Type: text/html\n\nx\n")
        text = _notes(doc["inputs"][0])
        self.assertNotIn("未解析", text)


class TestMalformedCookieAttributeHasNoContradiction(unittest.TestCase):
    """2BOT-2：结论不得与同一份产物里的证据互斥。"""

    PAYLOAD = (REQ
               + b"HTTP/1.1 200 OK\nContent-Type: text/html\n"
               + b"Set-Cookie: sid=abc; =HttpOnly; Secure\n\nx\n")

    def _findings(self, doc):
        return [f for f in doc["findings"] if f["rule_id"] == "cookie.missing-httponly"]

    def test_no_claim_that_httponly_is_missing_when_evidence_shows_it(self):
        doc = _run_bytes(self.PAYLOAD)
        hits = self._findings(doc)
        if not hits:
            return                      # 不报也满足"不矛盾"
        for hit in hits:
            self.assertNotIn(
                "=", hit["evidence"].split("HttpOnly")[0][-1:] or "",
                "占位：证据里 HttpOnly 前有 '=' 说明属性写法畸形")
            self.assertNotIn(
                "缺少 HttpOnly", hit["title"],
                f"证据 {hit['evidence']!r} 里写着 =HttpOnly，标题却说「缺少 HttpOnly」")

    def test_malformed_attribute_is_traced(self):
        """报或不报都可以，但必须留痕（skip_reasons 或 notes 说得清为什么）。"""
        doc = _run_bytes(self.PAYLOAD)
        traced = any(s["rule_id"] == "cookie.missing-httponly"
                     for s in doc.get("skip_reasons", []))
        traced = traced or any("HttpOnly" in str(n) for n in
                               (doc["inputs"][0].get("notes") or []))
        traced = traced or any("HttpOnly" in str(w) for w in
                               (doc["inputs"][0].get("message_warnings") or []))
        self.assertTrue(traced,
                        "畸形属性既没进 skip_reasons 也没进 notes —— 结论无痕迹")

    def test_normal_cookie_still_reports_missing_httponly(self):
        """反向锚：正常形态（真的没有 HttpOnly）必须照报，别把修法做成"一律不报"。"""
        doc = _run_bytes(REQ + b"HTTP/1.1 200 OK\nContent-Type: text/html\n"
                                b"Set-Cookie: sid=abc; Secure\n\nx\n")
        self.assertTrue(self._findings(doc),
                        "真的缺 HttpOnly 时不报 = 漏报")


class TestReadFailureIsTraceable(unittest.TestCase):
    """2BOT-3：`ok=false` 必须带可追溯的错误信息。"""

    def test_missing_file_reports_an_error(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "r.json"
            proc = subprocess.run(
                [sys.executable, "-m", "src.report", str(pathlib.Path(td) / "nope.raw"),
                 "--format", "json", "--no-timestamp", "-o", str(out)],
                cwd=str(ROOT), capture_output=True, text=True,
                encoding="utf-8", errors="replace")
            self.assertTrue(out.exists(), proc.stderr[-800:])
            doc = json.loads(out.read_text(encoding="utf-8"))
            item = doc["inputs"][0]
            self.assertFalse(item.get("ok"), "前置：这份输入应当读取失败")
            self.assertTrue(
                str(item.get("error") or "").strip(),
                "ok=false 却没有任何 error 文本——调用方无从知道为什么失败")

    def test_error_mentions_the_cause(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "r.json"
            proc = subprocess.run(
                [sys.executable, "-m", "src.report", str(pathlib.Path(td) / "nope.raw"),
                 "--format", "json", "--no-timestamp", "-o", str(out)],
                cwd=str(ROOT), capture_output=True, text=True,
                encoding="utf-8", errors="replace")
            doc = json.loads(out.read_text(encoding="utf-8"))
            err = str(doc["inputs"][0].get("error") or "")
            self.assertTrue(
                ("nope.raw" in err) or ("不存在" in err) or ("No such file" in err)
                or ("找不到" in err),
                f"错误信息没有指出到底哪个文件/什么原因：{err!r}")


class TestMixedNewlinesProduceNoFalseWarning(unittest.TestCase):
    """2BOT-4：混合换行符不得产生虚假解析警告。"""

    def test_mixed_newlines_give_no_phantom_note(self):
        doc = _run_bytes(REQ + b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-A: 1\r\n\r\nx\r\n")
        text = _notes(doc["inputs"][0])
        self.assertNotIn("无法解析的头行已忽略", text,
                         f"那行没丢，却被报成「已忽略」：{text!r}")

    def test_mixed_and_uniform_newlines_agree(self):
        """混合与全 CRLF 的 findings 必须一致（同一份报文，只换了换行符）。"""
        mixed = _run_bytes(REQ + b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-A: 1\r\n\r\nx\r\n")
        uniform = _run_bytes(CRLF_ONE)
        self.assertEqual(len(mixed["findings"]), len(uniform["findings"]))
        self.assertEqual({f["rule_id"] for f in mixed["findings"]},
                         {f["rule_id"] for f in uniform["findings"]},
                         "换行符不同导致结论不同——解析器把 LF/CRLF 混用当成了畸形")


class TestScopeCounterDoesNotCountBodyLines(unittest.TestCase):
    """4-bot P4-1：正文里以状态行/请求行开头的行不得被数成新报文。"""

    def test_body_starting_with_status_line_is_not_a_new_message(self):
        doc = _run_bytes(REQ
                         + b"HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
                         + b"HTTP/1.1 200 OK\nseen in a pasted log\n")
        text = _notes(doc["inputs"][0])
        self.assertNotIn("未解析", text,
                         f"单笔事务被误报成多段（正文第一行是状态行）：{text!r}")

    def test_body_starting_with_request_line_is_not_a_new_message(self):
        doc = _run_bytes(REQ
                         + b"HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
                         + b"POST /api HTTP/1.1\nHost: b\n")
        text = _notes(doc["inputs"][0])
        self.assertNotIn("未解析", text, f"正文首行是请求行被误数：{text!r}")


class TestScopeStatementIsFactual(unittest.TestCase):
    """O1（用户裁决）：不靠形态数段，只陈述能算出来的事实。

    历史：靠形态数状态行被两次打穿 —— 3bot（CL 声明的正文里含状态行 → 假警告）、
    2bot（响应紧跟响应 → 漏报）。所以改为无条件陈述范围，
    另外只在 Content-Length / chunked 能算出正文结束时，报「其后还有 N 字节未被消费」。

    **D1-B（2026-11-08 用户批准）改了后半句**：允许再报一句「还能完整切出 N 笔报文」，
    但判据必须是**用与首笔相同的解析器真切出边界**（`_declared_body_end` 返回正数）。
    切不出边界就只报字节数；两个历史反例（正文含状态行、尾部是垃圾）都不得计数。
    换句话说：**禁的是"猜出来的数"，不是"算出来的数"。**
    """

    def test_every_input_states_its_scope(self):
        text = _notes(_run_bytes(CRLF_ONE)["inputs"][0])
        self.assertIn("一份文件 = 一笔事务", text)
        self.assertIn("不会被分析", text)

    def test_no_fabricated_segment_count(self):
        """无 CL/chunked 时不得给出笔数——那种数只能靠形态猜。"""
        payload = (b"GET /a HTTP/1.1\nHost: a\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\nx\n"
                   b"GET /b HTTP/1.1\nHost: b\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\ny\n")
        text = _notes(_run_bytes(payload)["inputs"][0])
        self.assertNotIn("完整切出", text, f"无 CL 却声称切出了笔数：{text!r}")

    def test_parsable_extra_messages_are_counted(self):
        """D1-B 正向：CL 能定界时，必须报出「还能完整切出 N 笔」。"""
        payload = (b"GET /a HTTP/1.1\nHost: a\n\n"
                   b"HTTP/1.1 200 OK\nContent-Length: 2\n\nhi"
                   b"HTTP/1.1 200 OK\nContent-Length: 2\n\nhi2")
        text = _notes(_run_bytes(payload)["inputs"][0])
        self.assertIn("完整切出", text, f"能切出却没报（2bot 那种漏报会复现）：{text!r}")
        self.assertIn("1 笔", text)

    def test_unparsable_leftover_is_not_counted(self):
        """D1-B 反向：尾部切不出边界时，只报字节数，不得给笔数。"""
        payload = (b"GET /a HTTP/1.1\nHost: a\n\n"
                   b"HTTP/1.1 200 OK\nContent-Length: 2\n\nhi"
                   b"\nGARBAGE-NOT-A-MESSAGE")
        text = _notes(_run_bytes(payload)["inputs"][0])
        self.assertIn("未被消费", text, "字节数仍要报")
        self.assertNotIn("完整切出", text, f"切不出来却给了笔数：{text!r}")

    def test_leftover_after_declared_length_is_reported(self):
        """反向锚：CL 之外确实还有内容时必须报出来（2-bot 的多响应形态）。"""
        payload = (b"GET /a HTTP/1.1\nHost: a\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n"
                   b"Content-Length: 1\n\nxHTTP/1.1 200 OK\nContent-Type: text/html\n\nsecond\n")
        text = _notes(_run_bytes(payload)["inputs"][0])
        self.assertIn("未被消费", text,
                      f"CL 之后还有字节却没报（这会让下游以为整份都判了）：{text!r}")

    def test_no_leftover_warning_when_body_matches_declared_length(self):
        """反向锚：正文长度与声明一致时不得报多余内容。"""
        payload = (b"GET /a HTTP/1.1\nHost: a\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n"
                   b"Content-Length: 3\n\nabc")
        text = _notes(_run_bytes(payload)["inputs"][0])
        self.assertNotIn("未被消费", text, f"长度刚好却被报多余：{text!r}")


class TestMalformedSegmentWithMultipleWords(unittest.TestCase):
    """4-bot P4-4：畸形段里带多个词/引号时，仍不得与证据矛盾。"""

    CASES = (b"Set-Cookie: sid=abc; =HttpOnly Secure\r\n",
             b'Set-Cookie: sid=abc; ="HttpOnly"\r\n')

    def test_no_contradicting_hit(self):
        for cookie in self.CASES:
            doc = _run_bytes(REQ + b"HTTP/1.1 200 OK\nContent-Type: text/html\n" + cookie + b"\nx\n")
            hits = [f for f in doc["findings"] if f["rule_id"] == "cookie.missing-httponly"]
            self.assertFalse(hits,
                             f"{cookie!r}：evidence 里含 HttpOnly，却仍报「缺少 HttpOnly」")
            traced = any(s["rule_id"] == "cookie.missing-httponly"
                         for s in doc.get("skip_reasons", []))
            self.assertTrue(traced, f"{cookie!r}：既不报也不留痕")


if __name__ == "__main__":
    unittest.main()
