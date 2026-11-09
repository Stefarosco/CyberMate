"""N16：判成 Burp 但 XML 解析失败时，把失败理由说清（2 BOT 黑盒第 10/16 格的处置）。

## 背景（2 BOT 的矩阵）

```
第 10 格  <item>…</item> 打头 + 正常 raw   → burp → AdapterError: junk after document element
第 16 格  # 前置注释含 <item> + 正常 raw   → burp → AdapterError: XML 解析失败
第 17 格  # 前置注释不含 <item> + 正常 raw → UnknownFormatError（无法识别格式）
```

两条都不是 N11 引入的回归（旧判据下同样失败），但第 16 格**失败文案被改了方向**：
原本说"无法识别格式"，后来变成"XML 语法错误"，会把排查引向错误的地方。

2 BOT 建议二选一：① Burp 分支 XML 解析失败时回落 raw；② 至少把文案说清。

## 为什么选 ② 而不是 ①

本项目的 `raw` 适配器要求**首行是请求行**，而这类文件首行是 `<item…>` 或 `#` 注释，
回落注定失败——写出来就是一条不可达分支（试过，单测当场证明走不到）。

## 现状（v2 判据下的实际行为）

- **第 16 格这类文件不再进入 burp 分支**：`_looks_like_burp` 只看文档开头是不是 XML，
  `#` 开头 ⇒ 不是 burp ⇒ 与第 17 格报同一种错 `UnknownFormatError`（**文案统一，不再误导**）
- **第 10 格**仍判 burp 并失败，但错误信息现在说清：判成了什么、为什么失败、两种可能、怎么办
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import loader  # noqa: E402

CRLF = chr(13) + chr(10)


def _write(blob: bytes, suffix: str = ".raw") -> Path:
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as fp:
        fp.write(blob)
        return Path(fp.name)


def _valid_raw(prefix: bytes = b"") -> bytes:
    return (prefix
            + CRLF.join(["GET /page HTTP/1.1", "Host: example.com", "", ""]).encode()
            + CRLF.join(["HTTP/1.1 200 OK", "Content-Type: text/html", "", "ok"]).encode())


class TestCommentPrefixedRawIsUnknownNotXmlError(unittest.TestCase):
    """第 16/17 格：带 `#` 注释的报文 —— 两者现在报同一种错，不再互相矛盾。"""

    def test_with_item_in_comment(self):
        path = _write(_valid_raw(prefix=b"# note: body contains <item> tags" + CRLF.encode()))
        try:
            with self.assertRaises(loader.UnknownFormatError):
                loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)

    def test_without_item_in_comment(self):
        path = _write(_valid_raw(prefix=b"# just a note" + CRLF.encode()))
        try:
            with self.assertRaises(loader.UnknownFormatError):
                loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)

    def test_error_message_does_not_blame_xml(self):
        path = _write(_valid_raw(prefix=b"# note: <item> here" + CRLF.encode()))
        try:
            with self.assertRaises(loader.UnknownFormatError) as ctx:
                loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)
        self.assertNotIn("XML", str(ctx.exception),
                         f"注释前缀不该被说成 XML 问题：{ctx.exception}")


class TestItemPrefixErrorIsActionable(unittest.TestCase):
    """第 10 格：`<item>` 打头 —— 错误里要说清判成了什么、为什么、怎么办。"""

    def test_message_explains_both_possibilities(self):
        path = _write(_valid_raw(prefix=b"<item>not-a-burp-export</item>" + CRLF.encode()))
        try:
            with self.assertRaises(loader.AdapterError) as ctx:
                loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)
        message = str(ctx.exception)
        for fragment in ("Burp", "不是合法 XML", "首行是请求行", "重新导出"):
            self.assertIn(fragment, message, f"错误信息缺少「{fragment}」：{message}")


class TestGenuineBurpAndRawUnaffected(unittest.TestCase):
    def test_genuine_burp_fixture(self):
        path = ROOT / "data" / "formats" / "burp_plain.xml"
        self.assertTrue(path.exists())
        loaded = loader.load_exchange(path)
        self.assertEqual(loaded.source_format, "burp")
        self.assertGreaterEqual(len(loaded.exchange.transactions), 1)

    def test_plain_raw(self):
        path = _write(_valid_raw())
        try:
            loaded = loader.load_exchange(path)
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(loaded.source_format, "raw")


if __name__ == "__main__":
    unittest.main()
