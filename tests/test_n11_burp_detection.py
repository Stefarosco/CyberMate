r"""N11：正文里含 `<item` 的正常抓包，曾被判成 Burp XML 导出（真实语料跑出来的）。

## 现象

真实站点抓包里 `api-httpbin-xml`（直连/Burp/ZAP 各一份）与 `news-lefigaro`（ZAP 一份）
共 4 份**合法 `.raw` 无法解析**：

```
AdapterError: api-httpbin-xml.raw: XML 解析失败（第 1 行第 0 列：syntax error）
```

## 根因

`src/loader.py` 的格式识别顺序是 `har → legacy → burp → curl → raw`，而原判据是：

```python
def _looks_like_burp(text):
    return "<items" in text or re.search(r"<item[\s>]", text) is not None
```

**全文任意位置**出现 `<item` 就判 Burp。于是响应正文里含 `<item` 的 XML API / RSS /
带 `<item>` 的 HTML，统统被判成 Burp 导出，整份文件被丢给 `ET.fromstring` 炸掉。

## 修法

判据收窄为「第一条 HTTP 起始行**之前**出现 `<items` / `<item` 才算 Burp」。
真 Burp 导出是纯 XML，`<items>` 一定在请求行之前（请求行即便以 CDATA 形式出现，
也一定在 `<items>` 之后），所以不会误伤。

## 这组用例的牙

`test_raw_with_item_in_body_is_not_burp` 在修之前**必红**（实测过：撤掉修复即红）。
真 Burp 那两个用例防的是**改过头**——把判据收得连真导出都不认。
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRLF = chr(13) + chr(10)
sys.path.insert(0, str(ROOT))

from src import loader  # noqa: E402

FORMATS = ROOT / "data" / "formats"


def _raw_with_body(body: str, content_type: str = "application/xml") -> bytes:
    request = CRLF.join(["GET /feed HTTP/1.1", "Host: example.com", "", ""])
    response = CRLF.join([
        "HTTP/1.1 200 OK",
        f"Content-Type: {content_type}",
        "Content-Length: " + str(len(body.encode("utf-8"))),
        "", "",
    ])
    return (request + response + body).encode("utf-8")


def _old_predicate(text: str) -> bool:
    """修复前的判据（只用于证明测试输入真的踩中了那个坑，不参与生产逻辑）。"""
    import re
    return "<items" in text or re.search(r"<item[\s>]", text) is not None


class TestItemTagDoesNotLookLikeBurp(unittest.TestCase):
    def test_raw_with_item_in_body_is_not_burp(self):
        body = "<rss><channel><item><title>t</title></item></channel></rss>"
        blob = _raw_with_body(body)
        # 前提：这份输入确实踩中旧判据（否则这条用例没有牙）
        self.assertTrue(_old_predicate(blob.decode("latin-1")),
                        "测试输入没踩中旧判据，用例失效")
        self.assertEqual(loader.detect_format(blob), "raw")
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as fp:
            fp.write(blob)
            tmp = Path(fp.name)
        try:
            loaded = loader.load_exchange(tmp)
        finally:
            tmp.unlink(missing_ok=True)
        self.assertEqual(len(loaded.exchange.transactions), 1)

    def test_html_with_items_tag_is_not_burp(self):
        body = "<html><body><ul><items><item>x</item></items></ul></body></html>"
        blob = _raw_with_body(body, content_type="text/html")
        self.assertEqual(loader.detect_format(blob), "raw")

    def test_xml_body_at_line_start_is_not_burp(self):
        """正文从行首开始（抓包工具不加换行时就是这种形态）。"""
        body = "<slideshow><item>one</item><item>two</item></slideshow>"
        blob = _raw_with_body(body)
        self.assertEqual(loader.detect_format(blob), "raw")


class TestCurlTranscriptWithItemIsNotBurp(unittest.TestCase):
    """4 BOT 反向测试打穿的那一格：`curl -v` 转录取 RSS，正文含 `<item>`。

    第一版修法（按「第一条 HTTP 起始行之前」切片）在这里失效：curl 的请求行写作
    `> GET / HTTP/1.1`，前面有 `> `，起始行正则匹配不到 ⇒ head 仍是全文 ⇒ 判 burp。
    现在判据改成「文档开头必须是 XML 骨架」，与正文内容彻底解耦。
    """

    BLOB = (
        "* Host feeds.example.com:443 was resolved.\r\n"
        "* Connected to feeds.example.com\r\n"
        "> GET /rss HTTP/1.1\r\n"
        "> Host: feeds.example.com\r\n"
        "> \r\n"
        "< HTTP/1.1 200 OK\r\n"
        "< Content-Type: application/rss+xml\r\n"
        "< \r\n"
        '<?xml version="1.0"?><rss><channel><item><title>t</title></item></channel></rss>'
    ).encode()

    def test_curl_transcript_is_not_burp(self):
        text = self.BLOB.decode("latin-1")
        self.assertIn("<item>", text, "前提：正文里确实含 <item>")
        self.assertEqual(loader.detect_format(self.BLOB), "curl")

    def test_curl_transcript_parses(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".curl", delete=False) as fp:
            fp.write(self.BLOB)
            path = Path(fp.name)
        try:
            loaded = loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(len(loaded.exchange.transactions), 1)


class TestLargeBodyWithLateItemIsNotBurp(unittest.TestCase):
    """第 4 例（news-lefigaro）的本质形态：**大正文 + `<item` 出现在很后面**。

    真实语料里那份 1.2 MB 的页面在 256 KB 上限重抓后触发形态消失了，
    所以这里用合成的大文件把形状钉住：只要判据还是"看正文里有没有 `<item`"，
    这条就会红。
    """

    def test_1mb_body_with_item_at_600k_is_raw(self):
        filler = "x" * 1_100_000
        body = f"<html><body><p>{filler}</p><rss><channel><item>late</item></channel></rss></body></html>"
        blob = _raw_with_body(body, content_type="text/html")
        self.assertGreater(len(blob), 1_000_000, "这份夹具应当超过 1 MB")
        self.assertEqual(loader.detect_format(blob), "raw")

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as fp:
            fp.write(blob)
            path = Path(fp.name)
        try:
            loaded = loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(len(loaded.exchange.transactions), 1)


class TestGenuineBurpStillDetected(unittest.TestCase):
    def test_repository_burp_fixture(self):
        path = FORMATS / "burp_plain.xml"
        self.assertTrue(path.exists(), "缺少 Burp 夹具")
        self.assertEqual(loader.detect_format(path.read_bytes()), "burp")

    def test_burp_export_with_cdata_request_line(self):
        """真 Burp 导出的请求行以 CDATA 形式出现在行首——不能被当成「HTTP 起始行」截断。"""
        doc = (
            '<?xml version="1.0"?>' + CRLF
            + '<items burpVersion="2026.1">' + CRLF
            + '<item><url><![CDATA[https://example.com/]]></url>'
            + '<method><![CDATA[GET]]></method>'
            + '<request base64="false"><![CDATA[GET / HTTP/1.1' + CRLF
            + 'Host: example.com' + CRLF
            + CRLF
            + ']]></request>'
            + '<status>200</status>'
            + '<response base64="false"><![CDATA[HTTP/1.1 200 OK' + CRLF
            + 'Content-Type: text/html' + CRLF
            + CRLF
            + '<html><item>x</item></html>]]></response>'
            + '</item></items>'
        )
        self.assertEqual(loader.detect_format(doc.encode("utf-8")), "burp")


class TestRealCorpusAnchors(unittest.TestCase):
    """真实语料回归：这 4 份文件在修之前解析失败。"""

    CASES = [
        ("data/real-20261109b-direct/api-httpbin-xml.raw", "api-httpbin-xml"),
        ("data/real-20261109b-burp/api-httpbin-xml.raw", "api-httpbin-xml"),
        ("data/real-20261109b-zap/api-httpbin-xml.raw", "api-httpbin-xml"),
        ("data/real-20261109b-zap/news-lefigaro.raw", "news-lefigaro"),
    ]

    def test_corpus_files_parse(self):
        checked = 0
        for rel, label in self.CASES:
            path = ROOT / rel
            if not path.exists():
                continue
            with self.subTest(file=rel):
                loaded = loader.load_exchange(path)
                self.assertGreaterEqual(len(loaded.exchange.transactions), 1,
                                        f"{label} 应当至少解析出 1 个事务")
                checked += 1
        # 语料可能被精简（例如对外发布时剔除），至少要有 1 份真样本被复查过
        self.assertGreaterEqual(checked, 1)


if __name__ == "__main__":
    unittest.main()
