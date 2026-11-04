#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Item 3（判据版）：`_eol_pin` 是否改变 anchor_report 的输出？

⚠️ 与同目录 `eol_pin_invariance.py` 的区别：**每个 pin 用一份全新仓库**。
v1 在同一个仓库上顺序跑三个 pin，第一次 `git status` 写回索引 stat 缓存，
后面 pin 看到的是刷新过的索引 —— 于是"pin 造成差异"其实是运行顺序造成的差异。
我第一版就是被这个顺序偏置骗了（case 3 假阳性）。v1 留着做记录，判据以本文件为准。

证明路径：
  ① 静态：`_eol_pin` 只有 1 个调用点，唯一用途是给那次 status 传 `-c core.autocrlf=<v>`
     （脚本打印源码里出现 `_eol_pin` 的每一行）。
  ② 经验：7 类形态 × 3 个 pin，每个组合独立建仓 → 断言 `status --porcelain` 逐行相同；
     再逐形态比较 `diff --numstat`，看 pin 究竟在哪条通道上有效。
  ③ 结论：② 全相等 = 本机 git 上 pin 不进入 anchor 的 dirty/ok；出现不等 = 我的说法错。

退出码：0 = 惰性成立；1 = 存在反例。
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from _gitbin import BIN as EXE
BASE = dict(os.environ)
BASE["GIT_CONFIG_NOSYSTEM"] = "1"
BASE.update({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
             "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"})
PINS = ("false", "true", "input")
LF, CRLF = b"l1\nl2\n", b"l1\r\nl2\r\n"


def git(args, cwd):
    return subprocess.run([EXE] + list(args), cwd=str(cwd), capture_output=True,
                          text=True, env=BASE)


def build(root: Path, files: dict, commit_pin: str, mutate):
    root.mkdir(parents=True)
    git(["init", "-q"], root)
    for name, data in files.items():
        (root / name).write_bytes(data)
    git(["-c", "core.autocrlf=" + commit_pin, "add", "."], root)
    git(["-c", "core.autocrlf=" + commit_pin, "commit", "-qm", "base"], root)
    if mutate:
        mutate(root)
    return root


def stat_lines(d, pin):
    out = git(["-c", "core.autocrlf=" + pin, "status", "--porcelain",
               "--untracked-files=all"], d).stdout
    return [ln for ln in out.splitlines() if ln.strip()]


def diff_lines(d, pin):
    out = git(["-c", "core.autocrlf=" + pin, "diff", "--numstat"], d).stdout
    return [ln for ln in out.splitlines() if ln.strip()]


CASES = [
    ("1 i/lf w/crlf（只改行尾）", {"a.txt": LF}, "false",
     lambda r: (r / "a.txt").write_bytes(CRLF)),
    ("2 i/lf w/lf（不动）", {"a.txt": LF}, "false", None),
    ("3 i/crlf w/crlf（autocrlf=false 提交 CRLF）", {"a.txt": CRLF}, "false", None),
    ("4 i/crlf + 真改动后再 CRLF 化", {"a.txt": CRLF}, "false",
     lambda r: (r / "a.txt").write_bytes(b"CHANGED\r\n")),
    ("5 混合（一个 lf 一个 crlf）", {"a.txt": LF, "b.txt": CRLF}, "false", None),
    ("6 删一个文件", {"a.txt": LF, "b.txt": LF}, "false",
     lambda r: (r / "b.txt").unlink()),
    ("7 未跟踪文件", {"a.txt": LF}, "false",
     lambda r: (r / "new.txt").write_bytes(b"x\n")),
]


def main() -> int:
    lab = Path(tempfile.mkdtemp(prefix="eolinv2-"))
    print("git:", git(["--version"], lab).stdout.strip())
    src = Path(__file__).resolve().parents[2] / "src" / "gitinfo.py"
    print("静态检查：源码里出现 _eol_pin 的行")
    for i, line in enumerate(src.read_text(encoding="utf-8").splitlines(), 1):
        if "_eol_pin" in line:
            print("  src/gitinfo.py:%d: %s" % (i, line.strip()))

    bad = []
    print("\n%-42s %-10s %s" % ("case", "status 三 pin", "各 pin 的 status 行"))
    for idx, (name, files, cpin, mutate) in enumerate(CASES):
        per_pin = {}
        for pin in PINS:
            d = build(lab / ("c%d-%s" % (idx, pin)), dict(files), cpin, mutate)
            per_pin[pin] = stat_lines(d, pin)
        same = len({tuple(v) for v in per_pin.values()}) == 1
        if not same:
            bad.append((name, per_pin))
        print("%-42s %-10s %s" % (name, "相等" if same else "**不等**", per_pin))
        eol = git(["ls-files", "--eol"], lab / ("c%d-false" % idx)).stdout.strip()
        if eol:
            print("    i0: %s" % eol.splitlines()[0])

    print("\n逐形态比较 diff --numstat（看 pin 在哪条通道上有效）：")
    for idx, (name, _f, _c, _m) in enumerate(CASES):
        rows = {pin: diff_lines(lab / ("c%d-%s" % (idx, pin)), pin) for pin in PINS}
        if len({tuple(v) for v in rows.values()}) > 1:
            print("  %-42s 随 pin 变 → %s" % (name, rows))

    print("\n汇总：status 因 pin 而变的用例数 = %d" % len(bad))
    if bad:
        print("反例：", bad)
        print("→ 「惰性」说法不成立，以这里为准。")
        return 1
    print("结论：7 形态 × 3 pin，status 输出逐行相同 → 本机 git 上 _eol_pin 不改变 "
          "anchor_report 的 dirty/ok。")
    print("边界：经验不变性（git 2.54 / Windows），不是数学证明。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
