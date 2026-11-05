"""1.6.0 验收件（六）：半开的门 —— **读侧存在、写侧不存在**的静默通路。

发现过程：`src/actions.py` 里
```
# :820  由 analyzer 写在 finding.force_verdict 上——判定函数管"这一条进不进"，
# :822  forced = getattr(finding, "force_verdict", None)
```
注释声称「由 analyzer 写」，但**全仓没有任何代码写这个属性** → `forced` 恒为 `None`，
那段 `if forced and forced != action.verdict: action = replace(...)` 永远不执行。

危险不在"多了一段死代码"，而在**它是一条将来会静默生效的通路**：
谁真去 analyzer 里写 `finding.force_verdict`，改写立刻生效，而没有任何用例盯着它。

本件对这类通路判三态（对两种修法都成立）：
  · 读侧不在           → PASS（门已焊死）
  · 读侧在 + 写侧也在   → PASS（门是通的，但也必须是**有意的**：写侧在哪要能指出来）
  · 读侧在 + 写侧不在   → **FAIL**（半开的门）

用法：``python tools/probe_160_half_open.py``，全过打印 OK，否则以 1 退出。不上门禁。
"""

import json
import io
import re
import subprocess
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0

# (属性名, 读侧必须能解释的场景, 允许的写侧模式)
DOORS = (
    ("force_verdict", "verdict 的第二来源（会绕过 ACTIONS 表）",
     (r"force_verdict\s*=", r"setattr\([^)]*force_verdict")),
)


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def _code_lines(path):
    """去掉注释后的源码行（保留行号）。

    为什么要这么做：判据按**行文本**匹配读写侧，而"读侧存在"的正则是
    `getattr(... "force_verdict" ...)`。修复把读侧删掉后，**解释为什么删的注释**
    里仍带着这行原文，于是判据读到"读侧还在" → 假红。

    实测（2026-11-05 tip `0f505dc`）：`src/actions.py:832-833` 两条整行注释
    让本件从 0 红变 1 红，而 AST 侧用例（`tests/test_v16_no_orphan_override.py`）是绿的
    —— 同一事实两个判据打架时，先怀疑文本匹配的那个。

    `tokenize` 而不是 `line.split("#")`：字符串里的 `#` 不该被当注释切掉。
    """
    src = path.read_text(encoding="utf-8")
    lines = src.splitlines()
    try:
        toks = tokenize.generate_tokens(io.StringIO(src).readline)
        for tok in toks:
            if tok.type == tokenize.COMMENT:
                row, col = tok.start
                if 0 <= row - 1 < len(lines):
                    lines[row - 1] = lines[row - 1][:col]
    except (tokenize.TokenError, IndentationError):
        return src.splitlines()          # 解析不了就退回原文，宁可多报别漏报
    return lines


def scan():
    """返回 {属性: {"reads": [(file,line)], "writes": [(file,line)]}}。只扫 src/ 与 tools/。"""
    out = {attr: {"reads": [], "writes": []} for attr, _, _ in DOORS}
    for path in list((ROOT / "src").rglob("*.py")) + list((ROOT / "tools").rglob("*.py")):
        # 只按**相对路径**排除嵌套 worktree：绝对路径里本来就含 .worktrees（本脚本自己就在里面）
        if ".worktrees" in path.relative_to(ROOT).as_posix():
            continue
        # 别把判据/变异脚本自己当成生产代码：它们的 docstring 与 `.count("xxx =")` 会
        # 让"写侧"凭空出现 —— 实测过：新加一个 `tools/mut_*.py` 就把本件从 1 红刷成 0 红。
        if path.name.startswith(("probe_", "mut_")) or path.name == Path(__file__).name:
            continue
        for index, line in enumerate(_code_lines(path), 1):
            for attr, _, writers in DOORS:
                if re.search(r'getattr\([^)]*["\']' + attr + r'["\']', line):
                    out[attr]["reads"].append((path.relative_to(ROOT).as_posix(), index, line.strip()))
                elif path.parent.name == "src" and any(re.search(w, line) for w in writers):
                    out[attr]["writes"].append((path.relative_to(ROOT).as_posix(), index, line.strip()))
    return out


def aggregate_rename_guard():
    """`aggregates[].verdict` 已改名 `verdict_representative`，数据层必须只剩新键。

    实测背景：改名后 `tests/test_report_blackbox.py:1521/3258` 仍 `.get("verdict")` ——
    `.get()` 给 None，None 参与比较/`!=`/`sorted()` 全不报错，于是 186 条黑盒用例全绿
    而两条反向锚失效。**输出层断言抓不到"读它的代码"**，这里只能钉住数据契约本身。
    """
    proc = subprocess.run([PY, "-m", "src.report", "data/real", "--format", "json",
                           "--no-timestamp"], cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        check("聚合行改名 · 报告可生成", False, (proc.stdout + proc.stderr)[-160:])
        return
    payload = json.loads(proc.stdout)
    rows = []
    for key in ("top_actions", "aggregates"):
        rows += list(payload.get(key) or [])
    if not rows:
        print("    聚合行改名 · 无聚合行（本批语料不适用，无断言）")
        return
    legacy = [r for r in rows if "verdict" in r]
    modern = [r for r in rows if "verdict_representative" in r]
    check("聚合行改名 · 旧键 `verdict` 不得出现（读者会拿到 None）",
          not legacy, f"{len(legacy)}/{len(rows)} 行仍有旧键")
    check("聚合行改名 · 新键 `verdict_representative` 必须存在",
          len(modern) == len(rows), f"{len(modern)}/{len(rows)} 行有新键")


def main():
    print("=== 1.6.0 验收（六）：半开的门（读侧有、写侧无的静默通路）===")
    found = scan()
    for attr, why, _ in DOORS:
        reads, writes = found[attr]["reads"], found[attr]["writes"]
        print(f"    {attr}: 读 {len(reads)} 处 / 写 {len(writes)} 处（{why}）")
        if not reads:
            check(f"{attr} · 读侧不存在（门已焊死）", True)
            continue
        for f, n, line in writes:
            print(f"      写侧：{f}:{n}  {line[:90]}")
        for f, n, line in reads:
            print(f"      读侧：{f}:{n}  {line[:90]}")
        check(f"{attr} · 读侧存在则写侧必须存在（否则是半开的门）",
              bool(writes),
              "读侧有、写侧无 —— 这段判断永远不执行，但将来有人写它就静默生效" if not writes else "")

    # 第二个"半开门"：改名后旧键可能仍被**读者**使用（`.get()` 把"没人写"变成"值为 None"）
    aggregate_rename_guard()

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        print("\n两种修法都能让本件转绿：① 删掉读侧并把注释改成「已移除」；② 真的在 analyzer 里写它并配用例。")
        return 1
    print("OK：没有半开的门")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")
    raise SystemExit(_rc)
