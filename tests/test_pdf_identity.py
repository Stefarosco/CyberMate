"""N1：PDF 内容指纹 —— 证明"仓里的 PDF 就是当前 HTML 转出来的"。

## 为什么有这条

此前 PDF 的校验只有三条**间接**判据：尺寸相等、`CreationDate` 与构建提交差 14 秒、
门禁「PDF 可导出」（其实只检查 Chrome 在、命令拼得出）。没有一条能证明**内容**一致。

为什么不能逐字节比（实测，同一 HTML 连导两次）：

    字节数相同 939,306 ｜ 逐字节相同 = False ｜ 差异 **2 字节**
    只差 /CreationDate 与 /ModDate 的秒数

⇒ 归一化这几个易变字段之后比 sha256，才能既"稳定"又"敏感"。

## 判据（本文件逐条实测）

1. **同一内容、不同时间** → 指纹相同（否则工具会天天喊"不一致"）。
2. **内容变 1 字节** → 指纹变（否则工具没用）。
3. **只改时间戳** → 指纹不变（证明归一化真的在起作用，不是碰巧）。
4. **`--verify` 不写仓库**：跑前跑后 `docs/样例交付件.pdf` 的字节与 mtime 不变。
5. **`--verify` 对过期 PDF 返回 5**（改 5 处可见文字后重导，与仓内那份比对）。
"""

import hashlib
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
PDF = ROOT / "docs" / "样例交付件.pdf"
HTML = ROOT / "docs" / "样例交付件.html"

sys.path.insert(0, str(TOOLS))
import pdf_identity  # noqa: E402


def chrome_available() -> bool:
    sys.path.insert(0, str(TOOLS))
    try:
        import export_pdf  # noqa: E402

        return export_pdf.find_chrome(None) is not None
    except Exception:
        return False


CHROME = chrome_available()


def run_verify(*extra):
    return subprocess.run(
        [sys.executable, "-B", str(TOOLS / "export_pdf.py"), "--verify", *extra],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(ROOT), timeout=300,
    )


class TestNormalize(unittest.TestCase):
    SAMPLES = [
        b"%PDF-1.4\n/Producer (Skia/PDF m156)\n/CreationDate (D:20261108071314+00'00')\n"
        b"/ModDate (D:20261108071314+00'00')\n/ID [<AABB><AABB>]\nstream...hello...endstream",
        b"%PDF-1.4\n/Producer (Skia/PDF m156)\n/CreationDate (D:20261108071318+00'00')\n"
        b"/ModDate (D:20261108071318+00'00')\n/ID [<CCDD><CCDD>]\nstream...hello...endstream",
    ]

    def test_timestamps_and_id_are_ignored(self):
        a, b = self.SAMPLES
        self.assertNotEqual(a, b)                                   # 原始字节确实不同
        self.assertEqual(pdf_identity.digest(a), pdf_identity.digest(b))

    def test_only_date_differs(self):
        base = self.SAMPLES[0]
        shifted = base.replace(b"D:20261108071314", b"D:20261231235959")
        self.assertEqual(pdf_identity.digest(base), pdf_identity.digest(shifted))

    def test_content_change_is_detected(self):
        base = self.SAMPLES[0]
        changed = base.replace(b"hello", b"hellx")
        self.assertNotEqual(pdf_identity.digest(base), pdf_identity.digest(changed))

    def test_producer_is_part_of_the_fingerprint(self):
        """Chrome 换渲染器必须看得出来 —— 所以 /Producer 故意归一化。"""
        base = self.SAMPLES[0]
        changed = base.replace(b"Skia/PDF m156", b"Skia/PDF m157")
        self.assertNotEqual(pdf_identity.digest(base), pdf_identity.digest(changed))

    def test_volatile_fields_are_reportable(self):
        fields = pdf_identity.volatile_fields(self.SAMPLES[0])
        self.assertIn("20261108071314", fields["creation_date"])
        self.assertIsNone(pdf_identity.volatile_fields(b"%PDF-1.4 no dates")["creation_date"])


@unittest.skipUnless(PDF.is_file(), "仓内 PDF 不存在")
class TestRealPdf(unittest.TestCase):
    def test_digest_is_stable_across_reads(self):
        a = pdf_identity.digest(PDF.read_bytes())
        b = pdf_identity.digest(PDF.read_bytes())
        self.assertEqual(a, b)
        self.assertEqual(len(a), 32)

    @unittest.skipUnless(CHROME, "本机没有 Chrome，跳过需要真转档的用例")
    def test_verify_passes_on_repo_state(self):
        proc = run_verify()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("一致", proc.stdout)

    @unittest.skipUnless(CHROME, "本机没有 Chrome，跳过需要真转档的用例")
    def test_verify_does_not_touch_repo(self):
        before = (PDF.read_bytes(), PDF.stat().st_mtime_ns)
        run_verify()
        after = (PDF.read_bytes(), PDF.stat().st_mtime_ns)
        self.assertEqual(before, after, "--verify 必须只读仓库")

    @unittest.skipUnless(CHROME, "本机没有 Chrome，跳过需要真转档的用例")
    def test_verify_flags_stale_pdf(self):
        import tempfile

        src = HTML.read_text(encoding="utf-8")
        modified = src.replace("CyberMate", "CyberMateX", 5)
        self.assertNotEqual(src, modified)
        with tempfile.TemporaryDirectory() as td:
            alt = Path(td) / "modified.html"
            alt.write_text(modified, encoding="utf-8")
            proc = run_verify("--html", str(alt))
        self.assertEqual(proc.returncode, 5, proc.stdout + proc.stderr)
        self.assertIn("不一致", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
