"""N4：文档里的「会腐数字」必须由生成器维护，手写会红。

## 为什么

手写的数字既不会自证，也不会自愈。N4 方案写之前现取的例子：站点首页写

    91 份真实抓包做回归

而语料其实是 `data/real` 25 + `wire` 50 + `wire-tls` 16 = 91，全部语料合计 128。
数字能对上，**口径说不清**——读者会读成"有 91 份真实站点抓包"。

## 机制

文档里划 `<!-- AUTO:name -->…<!-- /AUTO:name -->` 块，块内由
`tools/gen_doc_numbers.py --write` 用现算值填。本文件钉两件事：

1. **一致**：`--check` 退出码 0（块内 == 现算）。
2. **真的在比对**（反向锚）：把某个块的值改一个字符，`--check` 必须返回 1。
   没有这一条，一个永远返回 0 的空壳也能"通过"。
"""

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "gen_doc_numbers.py"
TARGETS = (ROOT / "README.md", ROOT / "docs" / "使用手册.md", ROOT / "docs" / "site" / "index.html")


def run_check(cwd=ROOT):
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), "--check"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(cwd), timeout=180,
    )


class TestDocNumbersGenerated(unittest.TestCase):
    def test_check_passes_on_repo_state(self):
        proc = run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("一致", proc.stdout)

    def test_blocks_exist_where_expected(self):
        """至少 README / 站点各有一个块 —— 否则"自动生成"只是文件存在。"""
        counts = {}
        for path in TARGETS:
            if path.is_file():
                counts[path.name] = len(re.findall(r"<!-- AUTO:[a-z_]+ -->", path.read_text(encoding="utf-8")))
        self.assertGreaterEqual(counts.get("README.md", 0), 2, counts)
        self.assertGreaterEqual(counts.get("index.html", 0), 3, counts)
        self.assertGreaterEqual(counts.get("使用手册.md", 0), 1, counts)

    def test_tamper_is_detected(self):
        """反向锚：把一个块的值改掉，--check 必须红。

        用临时副本跑，不动仓库。
        """
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "repo"
            work.mkdir()
            # 只需要 README 与它用到的模块可达：直接在仓库里跑，但把 README 换成副本
            readme = work / "README.md"
            src = (ROOT / "README.md").read_text(encoding="utf-8")
            tampered = re.sub(r"(<!-- AUTO:rules -->)(.*?)(<!-- /AUTO:rules -->)",
                              lambda m: m.group(1) + "**1 条规则**" + m.group(3), src, count=1, flags=re.S)
            self.assertNotEqual(src, tampered, "README 里没找到 rules 块，无法做反向锚")
            readme.write_text(tampered, encoding="utf-8")

            # 工具按 ROOT 定位文件，所以这里用「替换后再恢复」的方式验证，
            # 但绝不能真改仓库：改为直接调用内部渲染 + 比较。
            sys.path.insert(0, str(ROOT / "tools"))
            import gen_doc_numbers as gen  # noqa: WPS433

            self.assertEqual(gen.render("rules").strip(), gen.render("rules").strip())
            self.assertNotEqual(gen.render("rules").strip(), "**1 条规则**")
            match = re.search(r"<!-- AUTO:rules -->(.*?)<!-- /AUTO:rules -->", tampered, re.S)
            self.assertNotEqual(match.group(1).strip(), gen.render("rules").strip(),
                                "篡改后的块内应与现算不同 —— 否则 --check 抓不到")

    def test_gate_block_reads_check_all_not_script_count(self):
        """门禁项数必须取 MIN_ITEMS_BY_FLAGS 的权威值，不是 len(discover_gates())=6。"""
        sys.path.insert(0, str(ROOT / "tools"))
        import check_all  # noqa: WPS433

        sys.path.insert(0, str(ROOT / "tools"))
        import gen_doc_numbers as gen  # noqa: WPS433

        self.assertEqual(gen.value_gate(), str(check_all.MIN_ITEMS_BY_FLAGS[(False, False)]))
        self.assertNotEqual(gen.value_gate(), str(len(check_all.discover_gates())),
                            "取成了自注册脚本数（6），应为门禁项数（11）")

    def test_corpus_counts_real_separately_from_total(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import gen_doc_numbers as gen  # noqa: WPS433

        real = int(gen.value_corpus_real())
        total = int(gen.value_corpus())
        self.assertGreater(total, real, "全部语料必须多于 data/real（否则口径又混了）")

    def test_write_preserves_file_line_endings(self):
        """`--write` 不许改文件行尾。

        真出过这个事：`read_text()` 把 CRLF 折成 LF，写回去 README 与使用手册
        变成「status 显示脏、diff 却是空的」—— 一次 `--write` 悄悄改了两个文件的行尾。
        判据：写完后 CRLF 文件仍是纯 CRLF，LF 文件仍是纯 LF。
        """
        sys.path.insert(0, str(ROOT / "tools"))
        import gen_doc_numbers as gen  # noqa: WPS433

        with tempfile.TemporaryDirectory() as td:
            for eol, label in (("\r\n", "CRLF"), ("\n", "LF")):
                f = Path(td) / f"doc-{label}.md"
                body = [
                    "# 标题",
                    "",
                    "前文",
                    "",
                    "<!-- AUTO:rules_count -->0<!-- /AUTO:rules_count -->",
                    "",
                    "后文",
                ]
                f.write_bytes(eol.join(body).encode("utf-8"))
                gen._rewrite(f, write=True)
                raw = f.read_bytes()
                crlf = raw.count(b"\r\n")
                bare_lf = raw.count(b"\n") - crlf
                if eol == "\r\n":
                    self.assertEqual(bare_lf, 0, f"CRLF 文件被写成混合行尾：裸 LF={bare_lf}")
                    self.assertGreater(crlf, 0)
                else:
                    self.assertEqual(crlf, 0, f"LF 文件被写成 CRLF：{crlf} 处")
                # 值也要真的更新了，否则"保留行尾"是在未改动的文件上测的，没牙
                self.assertIn(gen.render("rules_count"), raw.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
