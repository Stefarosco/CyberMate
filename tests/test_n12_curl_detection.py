"""N12：正常抓包的正文里贴了 curl 转录，整份被判成 curl（1 BOT 的最小反例）。

## 现象

```
raw + 正文含一行 '> GET /x HTTP/1.1'            → detect_format = 'curl'（错）
raw + 正文含 '* Connecting' 与 '< HTTP/1.1 200' → detect_format = 'curl'（错）
```

## 与 N11 同源

`_looks_like_curl` 原来**全文**找 `> `/`* ` 前缀行，而格式识别顺序是
`har → legacy → burp → curl → raw`，`curl` 在 `raw` 之前 ⇒ 正文里出现任何
HTTP 转录片段（文档站、博客、教程页里贴 curl 输出极常见）就会把正常抓包吃掉。

现网影响面：502 份真实语料里 **0 份**触发（含 `<item` 的 3 份是 N11，已修），
所以这是**潜在缺陷、不是当前故障**——但 1 BOT 给出了最小反例，说明它可达。

## 修法

curl 的 `-v` / `--trace` 输出一定以 `* `（连接信息）、`> `（请求）或 `% `（进度）开头。
正常抓包首行是请求行、状态行或 `#` 注记 —— 三者都不匹配。所以判据第一道门是
**首行前缀**，通过后再看原有标记。

## 这组用例的牙

`test_raw_with_curl_transcript_in_body_is_raw` 在修之前**必红**（实测：撤掉首行判据
→ 判 `curl`）。另三条 `*.curl` 用例防"改过头"：真 curl 转录必须仍判 `curl`。
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import loader  # noqa: E402

CRLF = chr(13) + chr(10)


def _raw_with_body(body: str, content_type: str = "text/html") -> bytes:
    request = CRLF.join(["GET /page HTTP/1.1", "Host: example.com", "", ""])
    response = CRLF.join([
        "HTTP/1.1 200 OK",
        f"Content-Type: {content_type}",
        "Content-Length: " + str(len(body.encode("utf-8"))),
        "", "",
    ])
    return (request + response + body).encode("utf-8")


class TestBodyQuotingCurlIsNotCurl(unittest.TestCase):
    def test_raw_with_curl_transcript_in_body_is_raw(self):
        """教程页里贴一段 `> GET /x HTTP/1.1` —— 这不是 curl 抓包。"""
        body = ("<html><body><pre>"
                "> GET /x HTTP/1.1" + CRLF +
                "> Host: example.com" + CRLF +
                "</pre></body></html>")
        blob = _raw_with_body(body)
        self.assertEqual(loader.detect_format(blob), "raw")

    def test_raw_with_star_and_response_lines_in_body_is_raw(self):
        body = ("<html><body><pre>"
                "* Connecting to example.com" + CRLF +
                "< HTTP/1.1 200 OK" + CRLF +
                "</pre></body></html>")
        blob = _raw_with_body(body)
        self.assertEqual(loader.detect_format(blob), "raw")

    def test_both_markers_in_body_is_still_raw(self):
        body = ("<pre>" + CRLF +
                "* Host example.com was resolved." + CRLF +
                "> GET /x HTTP/1.1" + CRLF +
                "< HTTP/1.1 200 OK" + CRLF +
                "</pre>")
        blob = _raw_with_body(body)
        self.assertEqual(loader.detect_format(blob), "raw")


class TestRealCurlTranscriptsStillDetected(unittest.TestCase):
    """防改过头：仓库里 9 份真实 `.curl` 必须仍判 curl。"""

    def test_repository_curl_corpus(self):
        files = sorted((ROOT / "data" / "real").glob("*.curl"))
        self.assertGreaterEqual(len(files), 5, "真实 curl 语料不该少于 5 份")
        for path in files:
            with self.subTest(file=path.name):
                self.assertEqual(loader.detect_format(path.read_bytes()), "curl")

    def test_synthetic_curl_verbose(self):
        blob = (CRLF.join([
            "* Host feeds.example.com:443 was resolved.",
            "* Connected to feeds.example.com",
            "> GET /rss HTTP/1.1",
            "> Host: feeds.example.com",
            "> ",
            "< HTTP/1.1 200 OK",
            "< Content-Type: application/rss+xml",
            "< ",
        ]) + '<?xml version="1.0"?><rss><channel><item>t</item></channel></rss>').encode()
        self.assertEqual(loader.detect_format(blob), "curl")

    def test_curl_trace_with_progress_prefix(self):
        blob = (CRLF.join([
            "% Total    % Received",
            "* Connected",
            "< HTTP/1.1 200 OK",
            "< ",
        ])).encode()
        self.assertEqual(loader.detect_format(blob), "curl")


if __name__ == "__main__":
    unittest.main()
