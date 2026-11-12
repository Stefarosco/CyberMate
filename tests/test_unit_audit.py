"""口径巡检工具的用例（`tools/unit_audit.py`）。

**为什么值得有测试**：这个工具是"防第五次复发"的护栏。护栏本身如果悄悄失效
（正则写错、docstring 误伤、扫描路径写死），就变成了新的假绿源——比没有更糟。

判据分两层：
1. `classify()` 纯函数：直接喂历史 bug 的原文，必须判 `review`；
2. `scan()` 端到端：往临时目录写一个带混用的文件，必须被抓到（证明它真读文件，不只是判断函数能跑）；
3. 当前仓库的 `review` 清单钉成 allowlist：**新增一条就红**，逼人看一眼再放行。
"""
import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load("unit_audit")


# 历史 bug 的原文（四处单位错，全部由别人反向测试/巡检打出来）
HISTORICAL_BUGS = [
    ("loader.py", "available = len(message_text) - head_end"),                       # ①
    ("loader.py", "position += size"),                                              # ②（chunk 尺寸当字符步进）
    ("loader.py", "return base + finish if finish <= len(message_text) else None"),  # ①/③
    ("loader.py", "if head_end + declared > len(message_text):"),                    # ①
]

# 明确在字节上算的行
BYTE_MATH = [
    ("http_parser.py", "remaining = len(raw_bytes) - position"),
    ("http_parser.py", "if length > len(raw_body_bytes):"),
    ("loader.py", "start_bytes = len(text[:start].encode(encoding, \"surrogateescape\"))"),
]


class TestClassifier(unittest.TestCase):

    def test_flags_historical_bugs_as_review(self):
        for filename, line in HISTORICAL_BUGS:
            with self.subTest(line=line):
                self.assertEqual(audit.classify(filename, line), "review",
                                 f"历史 bug 原文没被判成 review：{line}")

    def test_recognizes_byte_math(self):
        for filename, line in BYTE_MATH:
            with self.subTest(line=line):
                self.assertEqual(audit.classify(filename, line), "bytes")

    def test_skips_comments_and_blank(self):
        self.assertEqual(audit.classify("loader.py", "# Content-Length 是字节数，len(str) 是字符数"), "skip")
        self.assertEqual(audit.classify("loader.py", "   "), "skip")

    def test_plain_char_line_is_chars(self):
        self.assertEqual(audit.classify("loader.py", "if offset >= 0 else len(text)"), "chars")


class TestScannerReadsFiles(unittest.TestCase):
    """端到端：临时目录里放一个真文件，必须被抓到。"""

    def test_injected_mixed_unit_line_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            (target / "demo.py").write_text(
                "def f(message_text, head_end):\n"
                "    available = len(message_text) - head_end\n",
                encoding="utf-8")
            rows = audit.scan(target)
        self.assertEqual(len(rows), 1, f"没扫到这个混用点：{rows}")
        self.assertEqual(rows[0]["verdict"], "review")
        self.assertEqual(rows[0]["line"], 2)

    def test_docstring_is_not_reported(self):
        """docstring 里的说明不许被当代码报（这个坑在 AST 守卫那条用例上踩过）。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            (target / "demo.py").write_text(
                'def f():\n'
                '    """说明：`Content-Length` 是字节数，`len(str)` 是字符数。"""\n'
                '    return 1\n',
                encoding="utf-8")
            rows = audit.scan(target)
        self.assertEqual([r for r in rows if r["verdict"] == "review"], [], f"docstring 被误报：{rows}")


class TestCurrentRepoIsClean(unittest.TestCase):
    """当前 `src/` 里不许有未确认的混用点。

    为什么不是 allowlist：四处单位错修完后 review 就是 0，钉成"必须为空"比维护一份
    允许清单更严格——**新增一处就红**。历史上那 4 条曾被人工判为安全的行
    （排序键 / 数声明条数 / 列表长度）现在被分类器归到 `chars` 或 `collection`，
    不再走 review 通道，所以不需要白名单。
    """

    def test_no_unreviewed_mixed_unit_sites(self):
        rows = [r for r in audit.scan() if r["verdict"] == "review"]
        detail = [f"{r['file']}:{r['line']} {r['code']}" for r in rows]
        self.assertEqual(rows, [], f"出现新的字符/字节混用点，需人工确认：{detail}")

    def test_no_review_in_body_boundary_region(self):
        """正文边界那几个函数里不许有任何 review——它们是本批四次复发的现场。"""
        rows = [r for r in audit.scan()
                if r["verdict"] == "review" and r["file"] == "loader.py"]
        dangerous = [r for r in rows if 1200 <= r["line"] <= 1400]
        self.assertEqual(dangerous, [], f"正文边界区域出现混用点：{dangerous}")


if __name__ == "__main__":
    unittest.main()
