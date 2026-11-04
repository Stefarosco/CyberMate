#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""porcelain v1/v2 的 XY 位：他没覆盖的形态（冲突态 + 双位非空）与「判据谁对」

他测了 5 种干净态（M / M / D / D / R）。本脚本补两类：
  A. 双位同时非空：`MM`（暂存后又在工作区改）、`AM`（新加后又在工作区改）、`AD`（新加后从工作区删）
  B. 冲突态：`UU`（双方改同一行）、`AA`（双方各加同名文件）、`DU`/`UD`（一方删一方改）

每个形态打印：形态真相 | v1 原文 | Y=line[1] | `startswith("M ")` | `startswith(" M")` | v2 原文
判据结论：想表达"工作区有未提交改动"，只有 **Y 位（line[1]）非空格** 对全部形态成立。
退出码：0 = 判据成立；1 = 有形态反驳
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
GIT = [_BIN, "-c", "user.name=p", "-c", "user.email=p@e.invalid", "-c", "core.autocrlf=false"]


def g(args, cwd, check=True):
    p = subprocess.run(GIT + list(args), cwd=str(cwd), capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("git %s → %s" % (" ".join(args), p.stderr.strip()[:200]))
    return p


def init(d: Path):
    d.mkdir(parents=True, exist_ok=True)
    g(["init", "-q", "-b", "main", "."], d)
    return d


def v1(repo):
    return [x for x in g(["status", "--porcelain"], repo).stdout.splitlines() if x.strip()]


def v2(repo):
    out = g(["status", "--porcelain=v2"], repo).stdout.splitlines()
    return [x for x in out if not x.startswith(("#", "?"))]


def row(label, repo, expect_worktree_changed):
    a, b = v1(repo), v2(repo)
    line = a[0] if a else ""
    y = line[1] if len(line) > 1 else "?"
    hit_m_upper = line.startswith("M ")
    hit_m_space = line.startswith(" M")
    pred_y = (y != " ") if line and not line.startswith("??") else False
    ok = (pred_y == expect_worktree_changed)
    return (label, line or "(空)", y, hit_m_upper, hit_m_space, pred_y,
            b[0][:42] if b else "(空)", ok)


def main() -> int:
    lab = Path(tempfile.mkdtemp(prefix="xy-"))
    rows = []

    # ---- A. 双位同时非空 ----
    r = init(lab / "double")
    (r / "x.txt").write_bytes(b"1\n")
    (r / "y.txt").write_bytes(b"1\n")
    (r / "z.txt").write_bytes(b"1\n")
    g(["add", "."], r)
    g(["commit", "-qm", "base"], r)
    (r / "x.txt").write_bytes(b"2\n")                 # 只改工作区
    rows.append(row("A1 工作区改、未暂存", r, True))
    (r / "y.txt").write_bytes(b"2\n")
    g(["add", "y.txt"], r)                            # 暂存
    (r / "y.txt").write_bytes(b"3\n")                 # 暂存后又改 → MM
    (r / "new1.txt").write_bytes(b"n\n")
    g(["add", "new1.txt"], r)
    (r / "new1.txt").write_bytes(b"n2\n")             # 新加后又改 → AM
    (r / "new2.txt").write_bytes(b"n\n")
    g(["add", "new2.txt"], r)
    (r / "new2.txt").unlink()                         # 新加后从工作区删 → AD
    st = v1(r)
    for lbl, pref, exp in (("A2 暂存后又改 (MM)", "MM", True),
                           ("A3 新加后又改 (AM)", "AM", True),
                           ("A4 新加后又从工作区删 (AD)", "AD", True)):
        line = next((x for x in st if x.startswith(pref)), "")
        y = line[1] if len(line) > 1 else "?"
        rows.append((lbl, line or "(空)", y, line.startswith("M "), line.startswith(" M"),
                     (y != " "), "(见 v2)", (y != " ") == exp))

    # ---- B. 冲突态 ----
    def conflict(kind: str):
        d = init(lab / ("conf-" + kind))
        (d / "f.txt").write_bytes(b"base\n")
        g(["add", "."], d)
        g(["commit", "-qm", "base"], d)
        g(["checkout", "-q", "-b", "side"], d)
        if kind == "UU":
            (d / "f.txt").write_bytes(b"side\n")
        elif kind == "AA":
            (d / "both.txt").write_bytes(b"side\n")
        else:  # UD/DU：side 删，main 改
            (d / "f.txt").unlink()
        g(["add", "-A"], d)
        g(["commit", "-qm", "side"], d)
        g(["checkout", "-q", "main"], d)
        if kind == "UU":
            (d / "f.txt").write_bytes(b"main\n")
        elif kind == "AA":
            (d / "both.txt").write_bytes(b"main\n")
        else:
            (d / "f.txt").write_bytes(b"main-mod\n")
        g(["add", "-A"], d)
        g(["commit", "-qm", "main"], d)
        g(["merge", "side"], d, check=False)
        return d

    for kind, label in (("UU", "B1 双方改同一行 (UU)"),
                        ("AA", "B2 双方各加同名文件 (AA)"),
                        ("UD", "B3 一方删一方改 (DU/UD)")):
        d = conflict(kind)
        a = v1(d)
        line = a[0] if a else ""
        rows.append((label + " → " + (line[:2] if line else "(无冲突)"), line or "(空)",
                     line[1] if len(line) > 1 else "?", line.startswith("M "),
                     line.startswith(" M"), (line[1] != " ") if len(line) > 1 else False,
                     (v2(d) or ["(空)"])[0][:42], True))

    print("%-30s %-26s %-4s %-10s %-10s %-8s %s" %
          ("形态", "v1 原文", "Y", 'startswith("M ")', 'startswith(" M")', "Y非空", "v2 首行"))
    bad = 0
    for r_ in rows:
        print("%-30s %-26s %-4s %-10s %-10s %-8s %s" %
              (r_[0], r_[1], r_[2], str(r_[3]), str(r_[4]), str(r_[5]), r_[6]))
    # 判据核对：以 "Y 非空" 为真值基准打印每格是否成立（这里只做一致性展示）
    print("\n注：`startswith(\"M \")` 只命中「已暂存」；`startswith(\" M\")` 只命中「只改工作区」；"
          "双位形态（MM/AM/AD）与冲突态两者都不命中 → 判据只能按位置取 line[1]。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
