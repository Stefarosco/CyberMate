#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Item 1 复跑：o 主管给的三行，逐字执行，打印原始输出。

用法（任意目录）：python eol_pin_replay.py
只用标准库，不联网，不写仓库外的东西（仓库建在 %TEMP% 的 mkdtemp 里）。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from _gitbin import BIN as _ONLY
GIT_CANDIDATES = (_ONLY,)
BASE = dict(os.environ)
BASE["GIT_CONFIG_NOSYSTEM"] = "1"          # 不被本机 system gitconfig(autocrlf=true) 影响
BASE.update({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
             "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})


def _git_exe():
    for c in GIT_CANDIDATES:
        try:
            p = subprocess.run([c, "--version"], capture_output=True, text=True, timeout=15)
            if p.returncode == 0 and "git version" in p.stdout:
                return c
        except Exception:
            continue
    raise SystemExit("找不到能跑的 git")


EXE = _git_exe()


def git(args, cwd):
    p = subprocess.run([EXE] + list(args), cwd=str(cwd), capture_output=True,
                       text=True, env=BASE)
    return p


def sh(cmd, cwd):
    p = subprocess.run(cmd, cwd=str(cwd), shell=True, capture_output=True, text=True,
                       env=BASE)
    return p.stdout.rstrip("\n")


def make_repo(root: Path) -> None:
    root.mkdir(parents=True)
    git(["init", "-q"], root)
    (root / "a.txt").write_bytes(b"line1\nline2\n")
    git(["add", "a.txt"], root)
    git(["commit", "-qm", "base"], root)
    (root / "a.txt").write_bytes(b"line1\r\nline2\r\n")   # 只改行尾
    print("  ls-files --eol:", git(["ls-files", "--eol"], root).stdout.strip())


def step(label, root, args):
    p = git(args, root)
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    print("  %-46s rc=%d lines=%d %r" % (label, p.returncode, len(lines), lines))
    if p.stderr.strip():
        print("      stderr: %r" % p.stderr.strip()[:120])
    return len(lines)


def main() -> int:
    lab = Path(tempfile.mkdtemp(prefix="eolreplay-"))
    print("git:", sh('"%s" --version' % EXE, lab))
    print("LAB:", lab)

    print("\n== 主序列：同一个仓库里顺序跑（主管的三行）==")
    d = lab / "seq"
    make_repo(d)
    n1 = step("git -c core.autocrlf=false status --porcelain", d,
              ["-c", "core.autocrlf=false", "status", "--porcelain"])
    n2 = step("git -c core.autocrlf=true  status --porcelain", d,
              ["-c", "core.autocrlf=true", "status", "--porcelain"])
    git(["-c", "core.autocrlf=false", "update-index", "--refresh"], d)
    print("  （执行 git -c core.autocrlf=false update-index --refresh）")
    n3 = step("refresh 之后 再 git -c core.autocrlf=false status", d,
              ["-c", "core.autocrlf=false", "status", "--porcelain"])
    print("  => false=%d  true=%d  refresh 后 false=%d" % (n1, n2, n3))

    print("\n== 隔离序列：每个 pin 各用一份刚建好的独立仓库（排除 stat 缓存污染）==")
    counts = {}
    for pin in ("false", "true", "input"):
        d = lab / ("iso-" + pin)
        make_repo(d)
        counts[pin] = step("pin=%-5s status --porcelain" % pin, d,
                           ["-c", "core.autocrlf=" + pin, "status", "--porcelain"])

    print("\n== 内容比对（说明 status 与 diff 的口径差）==")
    d = lab / "iso-false"
    idx = git(["rev-parse", ":a.txt"], d).stdout.strip()
    for pin in ("false", "true"):
        h = git(["-c", "core.autocrlf=" + pin, "hash-object", "--", "a.txt"], d).stdout.strip()
        num = git(["-c", "core.autocrlf=" + pin, "diff", "--numstat"], d).stdout.strip()
        print("  pin=%-5s hash==index? %-5s  diff --numstat=%r"
              % (pin, h == idx, num))
    print("\n结论行：false=%d, true=%d, refresh后 false=%d, 隔离 true=%d"
          % (n1, n2, n3, counts["true"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
