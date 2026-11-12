"""口径巡检：找出「字符长度」与「字节量」在同一表达式里混用的地方。

**为什么有这个工具**：同一个病（把 `len(str)` 当字节数）在 CyberMate 里复发了四次：
`_body_end_cause` / `_consume_chunked_text` / `_encode_canonical` / `find_response_offset`。
前三次都是靠别人反向测试打出来的，代价很高。这个工具把这类地方列成清单，让人**人工过一遍**。

**它不做的事**（刻意）：
- 不自动改代码：改法要看语义，机械替换会造出更隐蔽的错；
- 不进主门禁：它输出的是"清单"，不是"通过/不通过"。判定靠人，不靠它。

用法：
    python tools/unit_audit.py              # 表格输出
    python tools/unit_audit.py --limit 30   # 只看前 30 行
    python tools/unit_audit.py --json       # 机器可读

四档分类（纯文本启发式，**宁可多报 review**）：

    bytes       明确在字节上算：`len(raw_bytes)`、`len(body_bytes)`、带 `.encode(...)` 的切片
    collection  数的是"几个"：`len(set(...))`、`len(transactions)`、`len(declared_body)`
    chars       明确在字符上算，且同一行**没有**字节量参与算术：`len(text)`
    review      说不准 —— 字符长度与字节量同框做算术（`len(message_text) - head_end`、
                `head_end + declared`）。**这一类才是要人看的**。
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"

# 出现这些词，说明这一行在谈"字节量"
BYTE_WORDS = re.compile(
    r"content[-_]length|content_length|declared|bytes|byte_offset|chunk|offset|body_end|head_end"
    r"|\bfinish\b|\bsize\b",
    re.IGNORECASE,
)
LEN_CALL = re.compile(r"\blen\(")
# 这些是"明确在字节上"的信号
BYTE_MARKERS = re.compile(r"_bytes\b|\.raw_bytes|leftover|\.encode\(")
# 数"几个"的形态：不是长度单位问题
COLLECTION_MARKERS = re.compile(
    r"len\(set\(|len\(transactions|len\(declared_body\)|len\(declared\)|len\(pattern\)|len\(headers\)")
CHAR_LEN = re.compile(r"len\((self\.text|text|message_text|line|rest|head_text)\)")
# 与"字符长度"同框就危险的字节量记号
BYTE_ARITH = re.compile(r"declared|int\(\s*content|content_length|head_end|body_end|_bytes\b|\bfinish\b|\bsize\b")
# 真的做了算术/比较（不是单纯当参数传）
ARITH = re.compile(r"[+\-<>]=?|==|!=")
# 没有 len( 也可能错：字符下标按字节量步进 / 赋值（`position += size`）
INDEX_STEP = re.compile(
    r"\b(position|cursor|index|offset|at)\b\s*[+\-]=\s*[\w.]*(size|declared|content|chunk)"
    r"|\b(position|cursor|index|offset|at)\b\s*=\s*[\w.]+\s*[+\-]\s*[\w.]*(size|declared|content|chunk)")


def _docstring_lines(tree) -> set[int]:
    """收集所有 docstring 占据的行号（含模块、类、函数）。

    为什么要它：docstring 里常写着"`len(str)` 是字符数，`Content-Length` 是字节数"这类**说明**，
    把它们当代码报出来就是噪音——这个坑我在 AST 守卫那条用例上踩过一次（grep 版被 docstring 误伤）。
    """
    lines: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = getattr(node, "body", [])
        if not body:
            continue
        first = body[0]
        if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) \
                and isinstance(first.value.value, str):
            start = first.lineno
            end = getattr(first, "end_lineno", start)
            lines.update(range(start, end + 1))
    return lines


def classify(filename: str, line: str) -> str:
    """返回 ``bytes`` / ``chars`` / ``review``。

    纯函数：喂一行源码文本就能判，测试里可以直接构造样本（不用真的改仓库）。
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return "skip"
    # 没有 len( 也可能错：字符下标按字节量步进
    if INDEX_STEP.search(stripped):
        return "review"
    if not (BYTE_WORDS.search(stripped) and LEN_CALL.search(stripped)):
        return "skip"
    if BYTE_MARKERS.search(stripped):
        return "bytes"
    if COLLECTION_MARKERS.search(stripped):
        return "collection"
    if CHAR_LEN.search(stripped):
        # 字符长度本身没问题；坏在它和字节量同框做算术
        return "review" if BYTE_ARITH.search(stripped) and ARITH.search(stripped) else "chars"
    return "review"


def scan(src: pathlib.Path = SRC) -> list:
    rows = []
    for path in sorted(src.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        try:
            doc_lines = _docstring_lines(ast.parse(text))
        except SyntaxError:
            doc_lines = set()
        lines = text.splitlines()
        for number, line in enumerate(lines, 1):
            if number in doc_lines:
                continue
            verdict = classify(path.name, line)
            if verdict == "skip":
                continue
            # 上下文窗口：同一函数若明确在操作 bytes（签名 `data: bytes`、变量 `raw_bytes`），
            # 那么 `position += size` 这类步进是**字节**下标，不是单位混用。
            # 只看前 30 行是故意的：再远就跨函数了，宁可漏判也不误判。
            if verdict == "review":
                window = "\n".join(lines[max(0, number - 31):number])
                if re.search(r"raw_bytes|_bytes\b|\bbytes\b|bytearray", window):
                    verdict = "bytes"
            rows.append({"file": path.name, "line": number, "verdict": verdict,
                         "code": line.strip()[:150]})
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="口径巡检：字符长度 vs 字节量")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--limit", type=int, default=0, help="只显示前 N 行")
    parser.add_argument("--only-review", action="store_true")
    parser.add_argument("--src", default=str(SRC), help="要巡检的目录（默认 src/）")
    args = parser.parse_args(argv)

    all_rows = scan(pathlib.Path(args.src))
    rows = [r for r in all_rows if r["verdict"] == "review"] if args.only_review else list(all_rows)
    if args.limit:
        rows = rows[: args.limit]

    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0

    counts = {"review": 0, "bytes": 0, "collection": 0, "chars": 0}
    for row in all_rows:
        counts[row["verdict"]] += 1
    print("口径巡检（字符长度 vs 字节量）")
    print(f"  命中 {len(all_rows)} 行：review {counts['review']} ｜ bytes {counts['bytes']}"
          f" ｜ collection {counts['collection']} ｜ chars {counts['chars']}")
    print("  只有 review 需要人工确认：字符长度与字节量在同一表达式里做算术。")
    print()
    for row in rows:
        print(f"  [{row['verdict']:6}] {row['file']}:{row['line']}  {row['code']}")
    if counts["review"] == 0:
        print("\n  review = 0：没有需要人工确认的混用点。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
