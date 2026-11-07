#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""重生成 2.4 评审基线输出（供逐轮 diff 查"静默变 VACUOUS"）。

要点：**不写时间戳、不写绝对路径**——基线的用途是被 diff，
任何每次都会变的东西都会把真差异埋掉（噪声 = 假绿的一种）。

用法：
    python tools/gen_baseline.py            # 重写 tools/baseline_2.4.txt
    python tools/gen_baseline.py --check    # 只比对，不写；有差异返回 1
"""
from __future__ import annotations

import io
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "tools" / "baseline_2.4.txt"

# 只有这几段能反映"判据结论"，路径、耗时、表头一律不进基线
KEEP = re.compile(r"^\d+/\d+ = \d|本文件通过|例外命中|例外类别|合计 \d+ 项|X1-a/b/c/d|自检 \d+/\d+|\[VACUOUS\]")


def run(args: list[str]) -> str:
    p = subprocess.run([sys.executable] + args, cwd=str(ROOT),
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return (p.stdout or "") + (p.stderr or "")


def build() -> str:
    with tempfile.TemporaryDirectory() as td:
        md = Path(td) / "base.md"
        js = Path(td) / "base.json"
        run(["src/report.py", "data/real/", "--no-timestamp", "-o", str(md)])
        run(["src/report.py", "data/real/", "--format", "json", "--no-timestamp", "-o", str(js)])
        calls = [
            ("check_review.py", [str(md)]),
            ("exc_check.py", [str(md)]),
            ("m94_check.py", [str(md)]),
            ("x1_check.py", [str(js), str(md)]),
            ("selftest_exceptions.py", []),
        ]
        out = io.StringIO()
        out.write("# 2.4 评审基线（判据结论行，**不含时间戳与路径**）\n")
        out.write("# 重生成：python tools/gen_baseline.py\n")
        out.write("# 比对：  python tools/gen_baseline.py --check\n\n")
        for script, args in calls:
            text = run(["tools/" + script] + args)
            kept = [ln for ln in text.splitlines() if KEEP.search(ln)]
            out.write("=== python tools/%s ===\n" % script)
            for ln in kept:
                out.write(re.sub(r"\s+$", "", ln) + "\n")
            out.write("\n")
        return out.getvalue()


USAGE = """用法：
  python tools/gen_baseline.py            重写 tools/baseline_2.4.txt
  python tools/gen_baseline.py --check    只比对，不写；有差异返回 1

注意：本工具**没有**其它参数，也没有"只打印不写"的第三种模式。
传未知参数会直接拒绝（退出码 2），不会静默重写基线——
曾经有人为了看用法传了 --help，基线被整个重写了。
"""


def main() -> int:
    args = sys.argv[1:]
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if args not in ([], ["--check"]):
        sys.stderr.write(f"未知参数：{' '.join(args)}\n\n{USAGE}")
        return 2                      # 拒绝执行：不许"看不懂参数就当成写文件"
    new = build()
    check_only = args == ["--check"]
    old = TARGET.read_text(encoding="utf-8") if TARGET.exists() else ""
    if check_only:
        if old == new:
            print("基线一致：无差异")
            return 0
        import difflib
        diff = difflib.unified_diff(old.splitlines(), new.splitlines(),
                                    "baseline(old)", "baseline(new)", lineterm="")
        print("\n".join(diff))
        print("\n差异存在：请确认是判据变化而非噪声，然后 python tools/gen_baseline.py 重写")
        return 1
    TARGET.write_text(new, encoding="utf-8")
    print("已写入 %s（%d 行）" % (TARGET.relative_to(ROOT), len(new.splitlines())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# --- 门禁自注册：写在这里就等于接进 tools/check_all.py，不需要有人记得登记 ---
GATE_LABEL = "渲染基线 --check"
GATE_ARGS = ("--check",)
GATE_ORDER = 1
