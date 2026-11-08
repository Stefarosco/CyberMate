"""检查「读 CyberMate JSON 的脚本」是否显式处理了 coverage 的全部状态。

为什么要有这个脚本
------------------

1.6.0 的 `inputs[].coverage` 只有四种态；1.7.0 多了 `not-triggered`
（规则启用，但本次输入没机会判）。**名字变了不要紧，要命的是兜底分支**：

    def advise(cov):
        hits = [r for r, s in cov.items() if s == "hit"]
        if hits: return f"{len(hits)} 条要修"
        return "全部安全"          # ← not-triggered 落进这里，被当成"没问题"

实测（2026-11-08，`data/` 里一份"只有请求没有响应"的报文）：

    态分布 = not-applicable 9 / not-triggered 22 / clean 3 / hit 0
    老写法结论 = 「全部安全」
    真相       = 22 格从没被判过（真正看过的只有 3/34 条）

同一份数据换一种自述方式，问题更明显：老算法报「检查了 25/34 条」，
真正看过的是 3/34 —— **把"没机会判"算成了"已检查"**。

这个脚本做什么
--------------

    ① 从 src.analyzer.COVERAGE_STATES **现取**状态集合（不写死，新增态自动被检查到）
    ② 扫给定源码里显式提到了哪几种态
    ③ 看"提到态"的附近有没有兜底分支（else / default / catch / ?? / or）
    ④ 分类：全覆盖 / 有兜底但缺态（RISK）/ 缺态且无兜底（WARN，会抛错或静默跳过）

它**是提示器，不是证明器**：静态看文本，判不出运行期行为。输出一律带"疑似"字样，
结论要人看代码确认。这一点与项目其它工具一致 —— 不把推断包装成结论。

用法
----

    python tools/check_coverage_consumer.py 路径...            # 人读
    python tools/check_coverage_consumer.py 路径... --json      # 机器读
    python tools/check_coverage_consumer.py 路径... --strict    # RISK 时 exit 1（CI 用）

退出码：0 = 没有 RISK；1 = 发现 RISK；2 = 用法或路径错误。
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

SUFFIXES = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
# 兜底分支的形态。最后一条是"任何 return"：只提到部分状态的脚本，任何 return 都是默认路径
# —— 复现脚本的 `return "全部安全"`、JS 的 `return { status: "safe" }` 都靠这条抓到。
FALLBACK = re.compile(
    r"(^|\s)(else\s*:?|else\s*\{|default\s*:|except\b|catch\b|\?\?|\.get\()"
    r"|^\s*return\b"
)
WINDOW = 12  # 兜底判定窗口：距最近一次"态提及"多少行内算相关


def states_from_source() -> tuple[list[str], str]:
    """现取状态集合；取不到就报错退出（不写死，避免与代码漂移）。"""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from src.analyzer import COVERAGE_STATES  # noqa: WPS433

        return list(COVERAGE_STATES), "src.analyzer.COVERAGE_STATES"
    except Exception as exc:  # pragma: no cover - 环境坏掉时才会走到
        print(f"错误：拿不到 COVERAGE_STATES（{type(exc).__name__}: {exc}）", file=sys.stderr)
        raise SystemExit(2)


def iter_files(paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            print(f"错误：路径不存在：{raw}", file=sys.stderr)
            raise SystemExit(2)
        if p.is_file():
            out.append(p)
        else:
            out.extend(sorted(q for q in p.rglob("*") if q.is_file() and q.suffix in SUFFIXES))
    return out


def _state_literal(state: str) -> re.Pattern:
    """状态必须**带引号**出现才算"提到了这种状态"。

    为什么不用 `s in text`：子串匹配会把 `"hit"` 命中 `white` / `split` / `hits`，
    本仓自查就撞出 24 个假阳性（`tools/run_tests.py` 因为有 `hit` 子串被判 RISK）。
    状态在代码里几乎总是作为字符串字面量出现，加引号是**更准**而不是更严。
    """
    return re.compile(r"""(?<![A-Za-z0-9_.-])["']%s["']""" % re.escape(state))


def _code_line_flags(text: str, path: Path) -> list[bool]:
    """标记哪些行是**代码**（注释与文档字符串不算）。

    为什么要这个：工具会扫到自己 —— 本文件 docstring 里写着 `s == "hit"` 这类示例，
    被当成"提到了状态"就会自我判 RISK。状态出现在注释或文档字符串里，
    说明的是"这段文字在讲这件事"，不是"这段代码在按状态分支"。
    """
    lines = text.splitlines()
    flags = [True] * len(lines)

    if path.suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            holders = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            for node in ast.walk(tree):
                body = getattr(node, "body", None)
                if not isinstance(node, holders) or not body:
                    continue
                first = body[0]
                if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) \
                        and isinstance(first.value.value, str):
                    start = first.lineno
                    end = getattr(first, "end_lineno", start) or start
                    for i in range(start - 1, min(end, len(lines))):
                        flags[i] = False

    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "/*", "*")):
            flags[i] = False
    return flags


def scan(path: Path, states: list[str]) -> dict | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"path": str(path), "error": f"{type(exc).__name__}: {exc}"}

    lowered = text.lower()
    patterns = {s: _state_literal(s) for s in states}
    lines = text.splitlines()

    flags = _code_line_flags(text, path)
    code_text = "\n".join(ln for ln, ok in zip(lines, flags) if ok)
    mentioned = [s for s in states if patterns[s].search(code_text)]
    missing = [s for s in states if s not in mentioned]

    # 判定"这是不是在读 coverage"。三种信号任一成立即可：
    #   ① 出现 coverage 这个词；② 出现 cov 这类变量名（JS 里常这么写）；
    #   ③ 出现 2 个以上**带引号**的状态字面量。
    # ②③ 是反向测试逼出来的：只认 ① 会漏掉 `function advise(cov)` 这种写法。
    cov_word = re.search(r"\bcov\w*\b", lowered) is not None
    if not ("coverage" in lowered or cov_word or len(mentioned) >= 2):
        return None
    # 一个状态名都没出现 = 不按状态分支（例如只统计各态条数的聚合脚本）。
    # 这种脚本没有"把未知态当成没问题"的形状，不该被打分。
    if not mentioned:
        return None

    # 找到所有"态提及"行号，再在窗口内找兜底
    hit_lines = [i for i, ln in enumerate(lines)
                 if flags[i] and any(patterns[s].search(ln) for s in states)]
    risky: list[tuple[int, str]] = []
    for i, ln in enumerate(lines):
        if not FALLBACK.search(ln):
            continue
        if any(abs(i - h) <= WINDOW for h in hit_lines):
            risky.append((i + 1, ln.strip()[:100]))

    if not missing:
        verdict = "OK"
        why = f"显式提到了全部 {len(states)} 种状态"
    elif risky:
        verdict = "RISK"
        why = f"缺 {len(missing)} 种（{', '.join(missing)}），且 {len(risky)} 处兜底分支会把未知态与兜底同处理"
    else:
        verdict = "WARN"
        why = f"缺 {len(missing)} 种（{', '.join(missing)}），未发现兜底分支——可能报错或静默跳过"

    # 测试/探针脚本是"断言某个确定值"，不产出"安全/没问题"的结论，
    # 缺态通常无害 —— 标记为不阻断（--strict 不因它返回 1），但仍然列出来给人看。
    test_like = path.stem.startswith(("test_", "probe_", "probe"))

    return {
        "path": str(path),
        "mentioned": mentioned,
        "missing": missing,
        "fallbacks": [{"line": n, "text": t} for n, t in risky],
        "verdict": verdict,
        "blocking": bool(verdict == "RISK" and not test_like),
        "why": why,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="check_coverage_consumer", description=__doc__.splitlines()[0])
    ap.add_argument("paths", nargs="+", help="要检查的源码文件或目录")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--strict", action="store_true", help="发现 RISK 时返回 1")
    args = ap.parse_args(argv)

    states, source = states_from_source()
    files = iter_files(args.paths)
    results = [r for r in (scan(f, states) for f in files) if r]

    if args.json:
        print(json.dumps({"states": states, "states_source": source, "results": results},
                         ensure_ascii=False, indent=2))
    else:
        print(f"状态集合（现取 {source}）：{' / '.join(states)}")
        print(f"扫了 {len(files)} 个文件，其中 {len(results)} 个提到 coverage")
        print()
        for r in results:
            if "error" in r:
                print(f"  · {r['path']}：读不了（{r['error']}）")
                continue
            tag = r["verdict"]
            if tag == "RISK" and not r.get("blocking"):
                tag = "RISK(测试/探针，不阻断)"
            print(f"  · {r['path']}: {tag}")
            print(f"      提到 {len(r['mentioned'])}/{len(states)}｜{r['why']}")
            for fb in r["fallbacks"][:3]:
                print(f"      L{fb['line']}: {fb['text']}")
        blocking = [r for r in results if r.get("blocking")]
        all_risk = [r for r in results if r.get("verdict") == "RISK"]
        ok = [r for r in results if r.get("verdict") == "OK"]
        print()
        print(f"  小结：OK {len(ok)} ｜ RISK 阻断 {len(blocking)}"
              f" ｜ RISK 不阻断 {len(all_risk) - len(blocking)}"
              f" ｜ WARN {len(results) - len(ok) - len(all_risk)}")
        print("  注：这是静态提示，不是证明。RISK 的后果（未知态被当成没问题）仍要人看代码确认；"
              "测试/探针脚本只断言确定值，故意不阻断。")

    if args.strict and any(r.get("blocking") for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
