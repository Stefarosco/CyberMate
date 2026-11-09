"""N11 第三轮：XML prolog 的各种写法都必须认出来（4 BOT 第二轮打穿的两处）。

## 4 BOT 打穿的两处

```
缺陷一（新）  <?xml version="1.0"?> + <!DOCTYPE items>            → unknown  ← 应 burp
              <?xml version="1.0"?> + <!DOCTYPE items [<!ELEMENT …>]>  → burp  ← 对
              两种写法只差一个 `[`：正则 `<!DOCTYPE[^\\[]*(?:\\[…\\])?\\s*>`
              在没有 `[` 时先吃到文末，再回溯到最后一个 `>`（`</items>` 那个），probe 被吃空。

缺陷二（回归）root 前的注释 / <?xml-stylesheet?> 让真 Burp 变 unknown
              第一轮（ff90fad）判 burp，第二轮（a72e37a）判 unknown —— 从对变错。
```

## 第三轮修法

不再用正则拼 prolog，改为**显式扫描**：反复剥 `<?…?>` / `<!--…-->` / `<!DOCTYPE …>`
（DOCTYPE 用括号深度 + 引号状态机跳过内部子集），再判根元素。

这样既修好"无内部子集的 DOCTYPE"，也修好"root 前有注释/PI"，
同时不依赖 2 KB 窗口（4 BOT 的 N6：声明 + 3000 个空格就超窗）。
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import loader  # noqa: E402

CRLF = chr(13) + chr(10)
BODY = '<item><url><![CDATA[https://x.test/]]></url></item>'


def _doc(prolog: str) -> bytes:
    return (prolog + "<items>" + BODY + "</items>").encode("utf-8")


def _detect(blob: bytes) -> str:
    """`detect_format` 对无法识别的输入抛 `UnknownFormatError`；这里归一成字符串，
    好让回归时的失败信息写成「unknown 未判 burp」而不是一串 traceback。"""
    try:
        return loader.detect_format(blob)
    except loader.UnknownFormatError:
        return "unknown"


class TestPrologVariantsAreBurp(unittest.TestCase):
    """所有合法 prolog 写法 + 根 `<items>` 都必须判 burp。"""

    CASES = {
        "声明 + 无内部子集 DOCTYPE": '<?xml version="1.0"?>' + CRLF + "<!DOCTYPE items>" + CRLF,
        "声明 + 带内部子集 DOCTYPE": ('<?xml version="1.0"?>' + CRLF
                                     + "<!DOCTYPE items [<!ELEMENT items (item*)>]>" + CRLF),
        "只有 DOCTYPE（无声明）": "<!DOCTYPE items>" + CRLF,
        "root 前有注释": '<?xml version="1.0"?>' + CRLF + "<!-- exported by burp -->" + CRLF,
        "root 前有处理指令": ('<?xml version="1.0"?>' + CRLF
                              + '<?xml-stylesheet href="x.css" type="text/css"?>' + CRLF),
        "DOCTYPE 属性含 >": '<?xml version="1.0"?>' + CRLF
                            + '<!DOCTYPE items SYSTEM "a>b.dtd">' + CRLF,
        "DOCTYPE 内部子集含引号内 ]": ('<?xml version="1.0"?>' + CRLF
                                       + '<!DOCTYPE items [<!ATTLIST item x CDATA "]">]>' + CRLF),
        "声明属性值含 >": '<?xml version="1.0" encoding="a>b"?>' + CRLF,
        "声明后大量空白（超 2KB 窗口）": '<?xml version="1.0"?>' + CRLF + (" " * 3000) + CRLF,
        "多行注释": '<?xml version="1.0"?>' + CRLF + "<!--" + CRLF + "line1" + CRLF + "line2" + CRLF + "-->" + CRLF,
    }

    def test_all_prolog_variants(self):
        for label, prolog in self.CASES.items():
            with self.subTest(case=label):
                self.assertEqual(_detect(_doc(prolog)), "burp",
                                 f"{label} 未判 burp")

    def test_root_item_alone(self):
        self.assertEqual(_detect(b"<item><url>x</url></item>"), "burp")


class TestNonBurpStillRejected(unittest.TestCase):
    """防改过头：不该判 burp 的四种形态。"""

    def test_raw_with_item_in_body_is_raw(self):
        blob = (CRLF.join(["GET /f HTTP/1.1", "Host: example.com", "", ""]).encode()
                + CRLF.join(["HTTP/1.1 200 OK", "Content-Type: application/xml", "", ""]).encode()
                + b"<rss><channel><item>x</item></channel></rss>")
        self.assertEqual(_detect(blob), "raw")

    def test_curl_transcript(self):
        blob = (CRLF.join(["* Host x.test:443 was resolved.", "> GET /rss HTTP/1.1",
                           "> Host: x.test", "> ", "< HTTP/1.1 200 OK", "< ",]).encode()
                + b"<rss><channel><item>t</item></channel></rss>")
        self.assertEqual(_detect(blob), "curl")

    def test_html_page_with_item(self):
        blob = (CRLF.join(["GET / HTTP/1.1", "Host: x.test", "", ""]).encode()
                + CRLF.join(["HTTP/1.1 200 OK", "Content-Type: text/html", "", ""]).encode()
                + b"<html><body><item>x</item></body></html>")
        self.assertEqual(_detect(blob), "raw")

    def test_comment_prefixed_raw_is_unknown(self):
        """B1：`#` 开头的注记里写 `<items>` —— 4 BOT 接受它判 unknown（不是 raw 也不是 burp）。"""
        blob = (b"# note: <items> inside" + CRLF.encode()
                + CRLF.join(["GET / HTTP/1.1", "Host: x.test", "", ""]).encode()
                + CRLF.join(["HTTP/1.1 200 OK", "", "ok"]).encode())
        with self.assertRaises(loader.UnknownFormatError):
            loader.detect_format(blob)


class TestRealFixturesUnchanged(unittest.TestCase):
    def test_repository_burp_fixtures(self):
        files = sorted((ROOT / "data" / "formats").glob("burp_*.xml"))
        self.assertGreaterEqual(len(files), 3)
        for path in files:
            with self.subTest(file=path.name):
                self.assertEqual(_detect(path.read_bytes()), "burp")

    def test_repository_curl_corpus(self):
        for path in sorted((ROOT / "data" / "real").glob("*.curl")):
            with self.subTest(file=path.name):
                self.assertEqual(_detect(path.read_bytes()), "curl")


if __name__ == "__main__":
    unittest.main()
