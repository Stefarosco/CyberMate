#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`tools/capture_real.py` 的判据（直连抓包装配器）。

这批判据只测**装配/校验/失败语义**，一条都不联网：
- 装配器：给定请求块与响应字节 → 文件必须逐字节等于「请求块 + CRLFCRLF + 响应」
- 截断：超上限**只截响应体**，头部与正文前缀保持原样，manifest.truncated 正确
- 失败：连接异常 / 收到 0 字节 → **不产文件**，manifest 有 error
- 反向锚：改响应里的一个字节 → sha256 必须变（证明校验真的在算，不是抄来的常量）

另外两条"与现有语料同构"的判据拿 `data/real/` 的冻结语料做参照（只读，不改）。
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import capture_real as cr  # noqa: E402


class FakeSocket:
    """够用的假 socket：按块吐响应，记录发出去的请求。

    ``chunks`` 里可以放异常实例 —— 轮到它时 `recv` 抛出来（模拟连接重置/超时）。
    """

    def __init__(self, chunks, *, raise_on_send=None):
        self._chunks = list(chunks)
        self.sent = b""
        self.closed = False
        self.timeouts = []
        self._raise_on_send = raise_on_send

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, data):
        if self._raise_on_send is not None:
            raise self._raise_on_send
        self.sent += data

    def recv(self, _size):
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if isinstance(chunk, BaseException):
            raise chunk
        return chunk

    def close(self):
        self.closed = True


def connector_for(chunks, *, ip="203.0.113.7"):
    def _connect(_target, _timeout):
        sock = FakeSocket(chunks)
        return sock, ip
    return _connect


def make_target(name="unit-target", url="https://example.test/", method="GET"):
    return cr.parse_targets(f"{name}|{url}|{method}")[0]


RESPONSE_GET = (
    b"HTTP/1.1 200 OK\r\n"
    b"Connection: close\r\n"
    b"Content-Length: 13\r\n"
    b"Server: nginx/1.31.3\r\n"
    b"Content-Type: text/html\r\n"
    b"\r\n"
    b"hello, world!"
)


class TestAssembler(unittest.TestCase):
    """① 装配器：逐字节、纯 CRLF。"""

    def test_exchange_is_request_plus_crlfcrlf_plus_raw_response(self):
        target = make_target()
        request = cr.build_request_bytes(target)
        self.assertTrue(request.endswith(b"\r\n\r\n"), "请求块必须自己以 CRLFCRLF 收尾")

        payload, body_bytes, truncated = cr.assemble_exchange(request, RESPONSE_GET)

        self.assertEqual(payload, request + RESPONSE_GET)
        self.assertEqual(body_bytes, len(b"hello, world!"))
        self.assertFalse(truncated)

    def test_file_is_pure_crlf(self):
        target = make_target()
        request = cr.build_request_bytes(target)
        payload, _, _ = cr.assemble_exchange(request, RESPONSE_GET)
        lone_lf = payload.count(b"\n") - payload.count(b"\r\n")
        self.assertEqual(lone_lf, 0, "整文件只允许 CRLF，出现孤立 LF 就是改了字节")
        self.assertEqual(payload.count(b"\r\n\r\n"), 2, "请求头结束 + 响应头结束，正好两处")

    def test_request_block_shape_matches_reference_corpus(self):
        # 现有语料 data/real/*.raw 是冻结锚：请求块必须是同一款式（只允许 UA 不同）
        reference = PROJECT_ROOT / "data" / "real" / "py_curlse_head.raw"
        data = reference.read_bytes()
        head, _ = cr.split_head(data.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HEAD / HTTP/1.1\r\n"))
        for name in (b"Host:", b"Accept-Encoding: identity", b"Accept: */*", b"Connection: close"):
            self.assertIn(name, head)

        target = make_target(method="HEAD", url="https://curl.se/")
        raw_request = cr.build_request_bytes(target).decode("ascii")
        # 格式约定：请求块前允许有 `#` 开头的注记行（scheme 凭据 / 出处 URL），
        # 与 .curl 转录以 `* Host ...` 开头同理；注记行不属于 HTTP 请求本身。
        # 比较"款式"时先剥掉，否则这条用例会与"抓包必须自证 scheme"打架。
        sep = chr(13) + chr(10)
        request = sep.join(
            line for line in raw_request.split(sep) if not line.startswith("#"))
        self.assertTrue(request.startswith("HEAD / HTTP/1.1" + sep),
                        f"剥掉注记行后第一行应是请求行，实际：{request[:60]!r}")
        # 注记行必须在，且带完整 URL —— 否则 scheme 无从推断
        self.assertTrue(raw_request.startswith("# curl_url: https://curl.se/"),
                        f"缺 scheme 注记行：{raw_request[:60]!r}")
        for name in ("Host: curl.se", "Accept-Encoding: identity", "Accept: */*",
                     "Connection: close"):
            self.assertIn(name, request)

    def test_roundtrip_detached_from_reference_corpus_is_lossless(self):
        # 把冻结语料的「请求块 + 响应」拆开，用装配器再拼回去，必须逐字节相同。
        # 注意这份语料是 HEAD 响应（只有头、没有正文），所以 body_bytes 必须是 0。
        data = (PROJECT_ROOT / "data" / "real" / "py_curlse_head.raw").read_bytes()
        split_at = data.index(b"\r\n\r\n") + 4
        request, response = data[:split_at], data[split_at:]
        _head, body = cr.split_head(response)
        payload, body_bytes, truncated = cr.assemble_exchange(request, response)
        self.assertEqual(payload, data)
        self.assertEqual(body_bytes, len(body))
        self.assertEqual(body_bytes, 0, "HEAD 响应没有正文，body_bytes 必须是 0")
        self.assertFalse(truncated)


class TestTruncation(unittest.TestCase):
    """② 截断：只截响应体，头部与正文前缀不动。"""

    def test_only_body_is_truncated(self):
        target = make_target()
        request = cr.build_request_bytes(target)
        head, body = cr.split_head(RESPONSE_GET)
        big_body = body * 100          # 远超上限
        response = head + big_body

        payload, body_bytes, truncated = cr.assemble_exchange(request, response, body_cap=64)

        self.assertTrue(truncated, "超过上限必须标 truncated=true")
        self.assertEqual(body_bytes, 64)
        self.assertEqual(payload, request + head + big_body[:64], "头部与前端必须原样保留")

    def test_truncated_flag_lands_in_manifest(self):
        big = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + b"A" * 500
        record, payload = cr.capture_one(
            make_target(), body_cap=100, connector=connector_for([big]))
        self.assertIsNotNone(payload)
        self.assertTrue(record["truncated"])
        self.assertEqual(record["body_bytes"], 100)
        self.assertEqual(record["response_bytes"], len(big))
        self.assertEqual(record["http_status"], 200)
        self.assertEqual(record["content_type"], "text/html")

    def test_head_request_has_no_body_and_is_not_truncated(self):
        only_head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\n\r\n"
        record, payload = cr.capture_one(
            make_target(method="HEAD"), body_cap=8, connector=connector_for([only_head]))
        self.assertEqual(record["body_bytes"], 0)
        self.assertFalse(record["truncated"])
        self.assertEqual(payload, cr.build_request_bytes(make_target(method="HEAD")) + only_head)


class TestFailurePaths(unittest.TestCase):
    """③ 失败：不产文件、manifest 有 error。"""

    def test_connect_error_produces_no_file(self):
        def boom(_target, _timeout):
            raise ConnectionError("连接被拒绝（测试注入）")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "capture"
            records = cr.run([make_target()], out, timeout=1, interval=0,
                             connector=boom, sleep=lambda _s: None, log=lambda *_a: None)
            self.assertEqual(len(records), 1)
            self.assertIn("ConnectionError", records[0]["error"])
            self.assertIsNone(records[0]["http_status"])
            self.assertEqual(list(out.glob("*.raw")), [], "失败绝不允许写文件（空文件也不行）")
            lines = (out / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("ConnectionError", json.loads(lines[0])["error"])

    def test_empty_response_is_failure_not_empty_file(self):
        record, payload = cr.capture_one(make_target(), connector=connector_for([]))
        self.assertIsNone(payload)
        self.assertIn("EmptyResponse", record["error"])

    def test_send_failure_is_failure(self):
        sock_connector = connector_for([RESPONSE_GET])
        sock_connector_failing = lambda _t, _to: (
            FakeSocket([RESPONSE_GET], raise_on_send=BrokenPipeError("写失败（测试注入）")),
            "203.0.113.7")
        record, payload = cr.capture_one(make_target(), connector=sock_connector_failing)
        self.assertIsNone(payload)
        self.assertIn("BrokenPipeError", record["error"])


class TestIncompleteBody(unittest.TestCase):
    """③b 半份数据不许冒充完整：读异常 / 长度不符 → 失败且不落文件。"""

    HEADERS_ONLY = b"HTTP/1.1 200 OK\r\nContent-Length: 49364\r\nContent-Type: text/html\r\n\r\n"

    def test_recv_error_with_missing_body_is_failure(self):
        chunks = [self.HEADERS_ONLY, ConnectionResetError("对端重置（测试注入）")]
        record, payload = cr.capture_one(make_target(), connector=connector_for(chunks))
        self.assertIsNone(payload, "只拿到头、正文被重置，绝不许落文件")
        self.assertTrue(record["error"], "必须留错误，不许静默当成空正文")

    def test_short_body_without_read_error_is_failure(self):
        chunks = [b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"x" * 10]
        record, payload = cr.capture_one(make_target(), connector=connector_for(chunks))
        self.assertIsNone(payload)
        self.assertIn("IncompleteBody", record["error"])
        self.assertIs(record["body_complete"], False)

    def test_read_error_with_complete_body_is_kept_with_note(self):
        body = b"y" * 50
        chunks = [b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n" + body,
                  TimeoutError("收尾时超时（测试注入）")]
        record, payload = cr.capture_one(make_target(), connector=connector_for(chunks))
        self.assertIsNotNone(payload, "正文已收全就不该丢这份")
        self.assertIsNone(record["error"])
        self.assertIs(record["body_complete"], True)
        self.assertIn("读过程有异常", record["read_note"])

    def test_chunked_body_needs_terminating_chunk(self):
        short = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n"
        record, payload = cr.capture_one(make_target(), connector=connector_for([short]))
        self.assertIsNone(payload, "分块正文没有终止块 → 未收全")
        self.assertIn("IncompleteBody", record["error"])

        full = short + b"0\r\n\r\n"
        record2, payload2 = cr.capture_one(make_target(), connector=connector_for([full]))
        self.assertIsNotNone(payload2)
        self.assertIs(record2["body_complete"], True)


class TestAnnotationNeverGoesOnTheWire(unittest.TestCase):
    """注记行 `# curl_url:` 只属于文件，**绝不能发到线上**。

    1 BOT 在验收 `ff90fad` 时发现的 P1：`build_request_bytes()` 把注记拼在第一位，
    而 `capture_one()` 直接 `sendall(request)` ⇒ 线上首行是 `# curl_url: …`，
    非法请求行，服务端 400 或直接断连。表现是"抓包全失败但看起来像站点问题"。
    """

    def test_wire_bytes_strips_annotation(self):
        request = cr.build_request_bytes(make_target())
        self.assertTrue(request.startswith(b"# curl_url:"), "前提：请求块含注记行")
        wire = cr.wire_bytes(request)
        self.assertFalse(wire.startswith(b"#"), f"线上首行仍是注记：{wire[:40]!r}")
        self.assertTrue(wire.startswith(b"GET / HTTP/1.1"), wire[:40])
        # 只剩注记行被剥掉，其余字节完全不动
        self.assertTrue(request.endswith(wire), "剥注记不能改动请求块其余字节")
        self.assertEqual(len(request) - len(wire), len(b"# curl_url: ") + len(make_target().url.encode()) + 2)

    def test_sendall_receives_no_annotation(self):
        response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n"
        sock = FakeSocket([response])
        record, payload = cr.capture_one(
            make_target(), connector=lambda t, timeout: (sock, "127.0.0.1"))
        self.assertEqual(record["error"], None, record["error"])
        self.assertFalse(sock.sent.startswith(b"#"), f"线上首行是注记：{sock.sent[:40]!r}")
        self.assertTrue(sock.sent.startswith(b"GET / HTTP/1.1"))
        # manifest 的 request_bytes 必须是**线上字节数**，不是文件块长度
        self.assertEqual(record["request_bytes"], len(sock.sent))
        self.assertLess(record["request_bytes"], len(payload), "文件块应比线上请求长（多出注记行）")
        self.assertTrue(payload.startswith(b"# curl_url:"), "文件里仍要保留注记（scheme 凭据）")

    def test_wire_request_still_well_formed(self):
        """剥掉注记后的那份仍是合法 HTTP/1.1 请求。"""
        target = make_target()
        wire = cr.wire_bytes(cr.build_request_bytes(target))
        head = wire.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        first = head.split("\r\n")[0]
        self.assertEqual(first, f"{target.method} {target.path} HTTP/1.1")
        for name in ("Host:", "Connection: close"):
            self.assertIn(name, head)


class TestReverseAnchor(unittest.TestCase):
    """④ 反向锚：改一个字节，sha256 必须变 —— 证明校验真的在算。"""

    def test_one_byte_change_flips_sha256(self):
        target = make_target()
        request = cr.build_request_bytes(target)
        payload_a, _, _ = cr.assemble_exchange(request, RESPONSE_GET)
        tampered = RESPONSE_GET.replace(b"hello", b"hellp")
        self.assertEqual(len(tampered), len(RESPONSE_GET), "只改内容，长度不变")
        payload_b, _, _ = cr.assemble_exchange(request, tampered)

        sha_a = hashlib.sha256(payload_a).hexdigest()
        sha_b = hashlib.sha256(payload_b).hexdigest()
        self.assertNotEqual(sha_a, sha_b, "改了一个字节还同 sha，说明校验没在算")

        # 走 capture_one 这条真实路径，manifest 里的 sha 也必须跟着变
        rec_a, _ = cr.capture_one(target, connector=connector_for([RESPONSE_GET]))
        rec_b, _ = cr.capture_one(target, connector=connector_for([tampered]))
        self.assertNotEqual(rec_a["sha256_of_whole_file"], rec_b["sha256_of_whole_file"])
        self.assertEqual(rec_a["sha256_of_whole_file"], sha_a)


class TestManifestAndTargets(unittest.TestCase):
    """⑤ manifest 字段齐全 + 清单解析（注释/空行/同主机去重）。"""

    def test_manifest_has_every_required_field(self):
        record, _ = cr.capture_one(make_target(), connector=connector_for([RESPONSE_GET]))
        missing = [field for field in cr.MANIFEST_FIELDS if field not in record]
        self.assertEqual(missing, [])
        self.assertIsNotNone(record["sha256_of_whole_file"])
        self.assertEqual(len(record["sha256_of_whole_file"]), 64)

    def test_manifest_jsonl_one_line_per_target_and_files_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "capture"
            targets = [make_target("a", "https://a.test/"), make_target("b", "https://b.test/")]
            records = cr.run(targets, out, timeout=1, interval=0,
                             connector=connector_for([RESPONSE_GET]),
                             sleep=lambda _s: None, log=lambda *_a: None)
            self.assertEqual([r["name"] for r in records], ["a", "b"])
            self.assertEqual(len((out / "manifest.jsonl").read_text(encoding="utf-8").splitlines()), 2)
            for record in records:
                on_disk = (out / f"{record['name']}.raw").read_bytes()
                self.assertEqual(hashlib.sha256(on_disk).hexdigest(),
                                 record["sha256_of_whole_file"],
                                 "manifest 的 sha 必须等于落盘文件的 sha")

    def test_resume_skips_existing_and_appends_manifest(self):
        # 分段/补抓的前提：已成功的条目不许重抓，manifest 不许被覆盖
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "capture"
            targets = [make_target("a", "https://a.test/"), make_target("b", "https://b.test/")]
            cr.run(targets, out, timeout=1, interval=0,
                   connector=connector_for([RESPONSE_GET]), sleep=lambda _s: None,
                   log=lambda *_a: None)
            snapshot = (out / "a.raw").read_bytes()
            cr.run(targets, out, timeout=1, interval=0, resume=True,
                   connector=connector_for([RESPONSE_GET]), sleep=lambda _s: None,
                   log=lambda *_a: None)
            self.assertEqual((out / "a.raw").read_bytes(), snapshot, "resume 不许改写已成功的文件")
            lines = (out / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2, "resume 时两条都已有文件 → 不追加任何记录")

    def test_targets_skip_comments_and_dedupe_host(self):
        text = "\n".join([
            "# 注释",
            "",
            "first|https://dup.test/|GET",
            "second|https://dup.test/other|GET",   # 同主机 → 只抓一次
            "third|http://dup.test/|GET",          # 不同 scheme → 另算一台
            "fourth|https://solo.test/path?q=1|head",
        ])
        targets = cr.parse_targets(text)
        self.assertEqual([t.name for t in targets], ["first", "third", "fourth"])
        self.assertEqual(targets[2].method, "HEAD")
        self.assertEqual(targets[2].path, "/path?q=1")

if __name__ == "__main__":
    unittest.main()
