#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""① `check-ignore -v`：忽略来源必须精确到「文件:行号」，且逐路径传参（`--stdin` 实测不稳）。

三个现场，只有 `.gitignore` 放的位置不同：
  A) 顶层 `.gitignore` 忽略 `out.py`
  B) 只有 `sub/.gitignore` 忽略 `sub/out.py`（顶层没有 .gitignore）
  C) 两者都没有（对照）
对每个现场打印：
  - 裸 `git status --porcelain`（未跟踪文件被谁藏了）
  - 逐路径 `git check-ignore -v <path>` 的原文（文件:行号）
  - `anchor_report().note` / `.ignored`（取证侧判词，看有没有"来源不在本仓库"式的误指控）
退出码：0 = 三个现场的判词都与 check-ignore 一致；1 = 有误指控
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
import gitinfo  # noqa: E402

_BIN = gitinfo.git_bin()
if _BIN is None:
    print("本机找不到能跑的 git：这份探针判不出（不是通过）", file=sys.stderr)
    raise SystemExit(3)
GIT = [_BIN, "-c", "user.name=probe", "-c", "user.email=probe@example.invalid"]


def run(args, cwd):
    return subprocess.run(GIT + list(args), cwd=str(cwd), capture_output=True, text=True)


def build(root: Path, where: str) -> Path:
    root.mkdir(parents=True)
    run(["init", "-q", "-b", "main", "."], root)
    (root / "tracked.txt").write_bytes(b"t\n")
    (root / "sub").mkdir()
    if where == "top":
        (root / ".gitignore").write_bytes(b"out.py\n")
        (root / "out.py").write_bytes(b"print(1)\n")
    elif where == "nested":
        (root / "sub" / ".gitignore").write_bytes(b"out.py\n")
        (root / "sub" / "out.py").write_bytes(b"print(1)\n")
    else:
        (root / "out.py").write_bytes(b"print(1)\n")
    run(["add", "tracked.txt"], root)
    run(["commit", "-qm", "base"], root)
    return root


def check_ignore(root: Path, rel: str):
    p = run(["check-ignore", "-v", rel], root)
    return p.returncode, (p.stdout or "").strip()


def main() -> int:
    lab = Path(tempfile.mkdtemp(prefix="excl-"))
    print("git:", run(["--version"], lab).stdout.strip(), "| bin:", _BIN)
    bad = 0
    for where, rel, label in (("top", "out.py", "A 顶层 .gitignore"),
                              ("nested", "sub/out.py", "B 只有 sub/.gitignore"),
                              ("none", "out.py", "C 无忽略规则")):
        root = build(lab / where, where)
        st = [ln for ln in run(["status", "--porcelain"], root).stdout.splitlines() if ln.strip()]
        rc, ci = check_ignore(root, rel)
        rep = gitinfo.anchor_report(str(root))
        note = rep.get("note") or ""
        ignored = rep.get("ignored") or []
        print("\n== %s ==" % label)
        print("   裸 status        :", st or ["(只看到 tracked，未跟踪被藏)"])
        print("   check-ignore -v  : rc=%d %r" % (rc, ci or "(空)"))
        print("   anchor.ignored   :", ignored)
        print("   anchor.note      :", note[:200] or "(空)")
        # 判据：note 里必须出现 check-ignore 给出的「文件:行号」来源，否则算来源没定位到
        source = ci.split("\t")[0] if ci else ""          # 形如 sub/.gitignore:1:out.py
        if source:
            want = source.split(":")[0]                    # sub/.gitignore
            ok = want in note
            print("   → 判词含来源 %-18s : %s" % (want, "是" if ok else "**否（误指控/未定位）**"))
            bad += 0 if ok else 1
        else:
            ok = "来源" not in note and "说明它们被改过" not in note
            print("   → 无忽略规则时不许指责来源     :", "是" if ok else "**否**")
            bad += 0 if ok else 1
    print("\n汇总：判词与 check-ignore 不一致的现场数 =", bad)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
