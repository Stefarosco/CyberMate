"""`skipped` 的理由必须能从 JSON 拿到，不能只存在于 Markdown。

来自 4 BOT 第七件（锚 17ab68b）：三批语料共 170 对 `skipped`，
Markdown 的「skipped 原因」节逐条有理由、空原因 0 条，
而 JSON 的 `inputs[].coverage` 只有一个裸字符串 `"skipped"` —— 理由丢了。

这是**出口缺失**，不是判定错误：答案在渲染层（`report.py` 生成 Markdown 的那段），
数据层没有出口。任何下游（CI、看板、客户自己的脚本）问「为什么这条没查」，
在 1.6.0 之前只能答「skipped」，答不出原因。

本文件的四条断言：
  ① JSON 有 `skip_reasons`，且条数 == Markdown 该节的表格行数
  ② 两侧内容**逐条相等**（不是只对条数——集合相等才算同源）
  ③ 每条 `reason` 非空（空理由等于没理由）
  ④ `--no-coverage` 时该键**不存在**（不是空数组——"关掉了"与"解析失败"要能分开）

数据源必须是 md/html 同一个 `_skipped_rows()`；各造一份迟早分叉。
"""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CORPORA = ("real", "wire", "wire-tls")


def _run(corpus: str, *args: str) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "src.report", f"data/{corpus}", "--no-timestamp", *args],
        cwd=str(PROJECT_ROOT), capture_output=True, text=True, encoding="utf-8",
    )
    if proc.returncode != 0:
        raise AssertionError(f"CLI 失败（{corpus}）：rc={proc.returncode}\n{proc.stderr[-800:]}")
    return proc.stdout


def _md_skipped_rows(markdown: str) -> set:
    """只取「skipped 原因」那一节，**截断到下一个 `####` 标题**。

    用 `,$p`（到文件末尾）会把后续所有表格都数进来：实测 70/136/66=272，
    而真值是 36/102/32=170 —— 统计区间不封口就等于分母没点名。
    """
    match = re.search(r"#### skipped 原因.*?(?=\n#### |\Z)", markdown, re.S)
    if not match:
        return set()
    rows = set()
    for line in match.group(0).splitlines():
        if not line.startswith("| `"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 3:
            continue
        rows.add(tuple(c[1:-1] if c.startswith("`") and c.endswith("`") else c for c in cells))
    return rows


def _json_skipped_rows(payload: dict) -> set:
    return {(r["input"], r["rule_id"], r["reason"])
            for r in payload.get("skip_reasons", [])}


class SkipReasonsJson(unittest.TestCase):

    def test_json_has_skip_reasons(self):
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                payload = json.loads(_run(corpus, "--format", "json"))
                self.assertIn("skip_reasons", payload,
                              f"{corpus} 的 JSON 没有 skip_reasons —— 理由只有 Markdown 有")

    def test_json_matches_markdown_exactly(self):
        """两侧**集合相等**，不是条数相等：条数对得上而内容分叉，同样会让下游读错。"""
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                md_rows = _md_skipped_rows(_run(corpus))
                json_rows = _json_skipped_rows(json.loads(_run(corpus, "--format", "json")))
                self.assertEqual(
                    json_rows, md_rows,
                    f"{corpus}：md {len(md_rows)} 条 / json {len(json_rows)} 条；"
                    f"仅在 md {len(md_rows - json_rows)} 条，仅在 json {len(json_rows - md_rows)} 条",
                )

    def test_no_empty_reason(self):
        """空理由等于没理由 —— md 侧实测空原因 0 条，JSON 侧必须同标准。"""
        for corpus in CORPORA:
            with self.subTest(corpus=corpus):
                payload = json.loads(_run(corpus, "--format", "json"))
                empty = [r for r in payload["skip_reasons"] if not str(r["reason"]).strip()]
                self.assertEqual(empty, [], f"{corpus} 有 {len(empty)} 条空原因")

    def test_no_coverage_drops_the_key(self):
        """`--no-coverage` 必须对 JSON 生效，且**键不存在**（不是空数组）。

        空数组与"没解析出来"在 JSON 里长得一样，下游分不清"关掉了"和"坏了"。
        """
        payload = json.loads(_run("real", "--format", "json", "--no-coverage"))
        self.assertNotIn("skip_reasons", payload,
                         "--no-coverage 时 skip_reasons 仍存在：开关对 JSON 是空诺")


if __name__ == "__main__":
    unittest.main()
