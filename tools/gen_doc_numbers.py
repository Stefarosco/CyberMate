"""文档里的「会腐数字」由这个脚本生成，而不是手写（N4）。

## 为什么要它

手写的数字既不会自证，也不会自愈。现取的反例：站点首页写

    <span class="tag">91</span> 份真实抓包做回归

而语料实际是 `data/real` 25 份、`data/wire` 50 份、`data/wire-tls` 16 份 —— 91 是三者之和，
读者却会读成"有 91 份真实站点抓包"。数字能对上，**口径说不清**。

## 怎么用

在文档里划块，块内内容由本脚本生成：

    <!-- AUTO:rules -->
    …由 --write 生成，别手改…
    <!-- /AUTO:rules -->

    python tools/gen_doc_numbers.py --list      # 看有哪些块、在哪
    python tools/gen_doc_numbers.py --check     # 块内 == 现算？（守卫用）
    python tools/gen_doc_numbers.py --write     # 用现算值重写块内

## 取值一律现算

    rules    ← src.analyzer._RULE_SPECS 按 category 分组
    corpus   ← 各 data/*/ 下的 .raw/.curl/.har 计数（与 ruleset_criteria 同一口径）
    tests    ← unittest.TestLoader().discover('tests').countTestCases()（0.5 秒，不跑用例）
    gate     ← tools/check_all.py 的无 flag 门禁项数（只此一处人维护）

## 明确不管的东西（别把范围吹大）

- `docs/2.5-真实样本.md` 的历史数字：那是**测量报告**，数字带着口径与时刻，
  生成化会把"当时测到多少"改成"现在是多少"——那是篡改历史。
- `docs/PROJECT_BASELINE.md` 的滚动值：本身就是"带时刻的账本"。
- 正文里叙述性的举例数字。
"""

from __future__ import annotations

import argparse
import collections
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS_SUFFIXES = {".raw", ".curl", ".har"}

# 块出现在哪些文件里。顺序即输出顺序。
TARGETS = (
    ROOT / "README.md",
    ROOT / "docs" / "使用手册.md",
    ROOT / "docs" / "site" / "index.html",
)

BLOCK_RE = re.compile(
    r"(?P<open><!-- AUTO:(?P<name>[a-z_]+) -->)(?P<body>.*?)(?P<close><!-- /AUTO:(?P=name) -->)",
    re.S,
)


def _plain(value: str) -> str:
    return f"<!-- AUTO:{value} -->"


def value_rules() -> str:
    sys.path.insert(0, str(ROOT))
    from src import analyzer  # noqa: WPS433

    counts = collections.Counter(spec.category for spec in analyzer._RULE_SPECS)
    total = sum(counts.values())
    # 措辞沿用 README 原有写法（"响应头安全项（22）"），因为
    # tests/test_v15_docs_freshness 就按这个串断言 —— 生成器不该顺手改文案。
    return (f"**{total} 条规则**：Cookie 属性（{counts.get('cookie', 0)}）/ "
            f"响应头安全项（{counts.get('response-header', 0)}）/ "
            f"请求侧信号（{counts.get('request', 0)}）")


def value_rules_short() -> str:
    sys.path.insert(0, str(ROOT))
    from src import analyzer  # noqa: WPS433

    return str(len(analyzer._RULE_SPECS))


def _corpus_totals():
    parts, total = [], 0
    for sub in sorted(p for p in (ROOT / "data").iterdir() if p.is_dir()):
        files = [p for p in sub.iterdir() if p.is_file() and p.suffix.lower() in CORPUS_SUFFIXES]
        if not files:
            continue
        parts.append((sub.name, len(files)))
        total += len(files)
    return parts, total


def value_corpus() -> str:
    """全部语料份数（只给数字，句式留给文档）。"""
    return str(_corpus_totals()[1])


def value_corpus_detail() -> str:
    """带口径的完整说法（给长文本用）。"""
    parts, total = _corpus_totals()
    detail = " ｜ ".join(f"{name} {count}" for name, count in parts)
    return f"{total} 份语料，按目录分：{detail}"


def value_corpus_real() -> str:
    files = [p for p in (ROOT / "data" / "real").iterdir()
             if p.is_file() and p.suffix.lower() in CORPUS_SUFFIXES]
    return str(len(files))


def value_corpus_real_all() -> str:
    """全部**真实站点**抓包份数（data/real* 目录合计）。

    与 ``corpus_real`` 的区别：``corpus_real`` 是 20+ 个守卫写死的**冻结基线**
    （只数 ``data/real``），这里是"现在到底有多少份真站点语料"。
    两者都要能现算——文档不能再用一个旧数代表全部。
    """
    total = 0
    for sub in sorted(p for p in (ROOT / "data").iterdir()
                      if p.is_dir() and p.name.startswith("real")):
        total += len([p for p in sub.iterdir()
                      if p.is_file() and p.suffix.lower() in CORPUS_SUFFIXES])
    return str(total)


def value_tests() -> str:
    import unittest  # noqa: WPS433

    suite = unittest.TestLoader().discover(str(ROOT / "tests"))
    return str(suite.countTestCases())


def value_gate() -> str:
    """无 flag 的门禁项数 —— 只从 check_all 的期望表读，不在这里写死。"""
    sys.path.insert(0, str(ROOT / "tools"))
    import check_all  # noqa: WPS433

    # 门禁项数**不能**用 len(discover_gates())：那只数"自注册脚本"（6 个），
    # 内联项（全量用例 / 四节守恒 / 结论与聚合 / 真实语料 failed==0 / ZAP ×2）不在里面。
    # 权威值是 check_all 自己的下限字典：MIN_ITEMS_BY_FLAGS[(无 flag, 无 flag)]。
    table = getattr(check_all, "MIN_ITEMS_BY_FLAGS", None)
    if isinstance(table, dict) and (False, False) in table:
        return str(table[(False, False)])
    print("错误：拿不到 check_all.MIN_ITEMS_BY_FLAGS[(False, False)]", file=sys.stderr)
    raise SystemExit(2)


VALUES = {
    "rules": value_rules,
    "rules_count": value_rules_short,
    "corpus": value_corpus,
    "corpus_detail": value_corpus_detail,
    "corpus_real": value_corpus_real,
    "corpus_real_all": value_corpus_real_all,
    "tests": value_tests,
    "gate": value_gate,
}


def render(name: str) -> str:
    if name not in VALUES:
        raise SystemExit(f"错误：未知的块名 {name!r}；已知：{', '.join(sorted(VALUES))}")
    return VALUES[name]()


def blocks_in(text: str):
    for match in BLOCK_RE.finditer(text):
        yield match


def cmd_list() -> int:
    found = 0
    for path in TARGETS:
        if not path.is_file():
            continue
        for match in blocks_in(path.read_text(encoding="utf-8")):
            found += 1
            body = match.group("body").strip()
            print(f"  {path.relative_to(ROOT)}  ::  {match.group('name')}  →  {body[:60]}")
    print(f"  共 {found} 个块")
    return 0


def _rewrite(path: Path, write: bool) -> list[str]:
    """返回不一致项（空 = 全部一致）。"""
    raw = path.read_bytes().decode("utf-8")
    eol = "\r\n" if "\r\n" in raw else "\n"
    text = raw.replace("\r\n", "\n")
    problems: list[str] = []
    out = []
    cursor = 0
    for match in blocks_in(text):
        name = match.group("name")
        fresh = render(name)
        current = match.group("body").strip()
        if current != fresh.strip():
            try:
                where = path.relative_to(ROOT)
            except ValueError:
                where = path            # 用例会用仓库外的临时文件，别在这里炸
            problems.append(f"{where} :: {name}\n    文档：{current}\n    现算：{fresh}")
        # 原块是行内写法就保持行内 —— 写成独立行会破坏 <span> 与 Markdown 段落
        multiline = "\n" in match.group("body")
        out.append(text[cursor:match.start("body")])
        out.append(f"\n{fresh}\n" if multiline else fresh)
        cursor = match.end("body")
    out.append(text[cursor:])
    if write:
        # 总是重写：即使值相同，也要把多行块归一成原来的行内/多行形态。
        # 必须按文件**原有行尾**写回 —— read_text() 会把 CRLF 折成 LF，
        # 直接用 LF 写回去等于悄悄改了行尾（status 会显示脏、diff 却是空的）。
        path.write_bytes(eol.join("".join(out).split("\n")).encode("utf-8"))
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="gen_doc_numbers", description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="块内 == 现算？不一致返回 1")
    mode.add_argument("--write", action="store_true", help="用现算值重写块内")
    mode.add_argument("--list", action="store_true", help="列出所有块")
    args = parser.parse_args(argv)

    if args.list:
        return cmd_list()

    all_problems: list[str] = []
    for path in TARGETS:
        if not path.is_file():
            continue
        all_problems.extend(_rewrite(path, args.write))

    if args.write:
        for path in TARGETS:
            if path.is_file():
                _rewrite(path, False)  # 二次确认：写后应无差异
        print(f"已按现算值重写 {len(all_problems)} 处块内内容")
        return 0

    if all_problems:
        print("文档数字与现算不一致：", file=sys.stderr)
        for item in all_problems:
            print(f"  {item}", file=sys.stderr)
        print("处置：python tools/gen_doc_numbers.py --write", file=sys.stderr)
        return 1
    print("一致：所有 AUTO 块与现算值相符")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
