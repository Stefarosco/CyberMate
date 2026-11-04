#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Item 1 追问：status 自己会不会做行尾归一？refresh 的 pin 有没有关系？

四组，各用一份全新仓库（互不污染）：
  A) 只跑两遍 `-c core.autocrlf=true status`
  B) 先 `-c core.autocrlf=true update-index --refresh`，再 `-c core.autocrlf=true status`
  C) 先 `-c core.autocrlf=false update-index --refresh`，再 `-c core.autocrlf=true status`
  D) 只跑 `-c core.autocrlf=true diff --numstat`（对照组：diff 一定归一）
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = dict(os.environ)
BASE["GIT_CONFIG_NOSYSTEM"] = "1"
BASE.update({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
             "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"})
from _gitbin import BIN as EXE


def git(args, cwd):
    return subprocess.run([EXE] + list(args), cwd=str(cwd), capture_output=True,
                          text=True, env=BASE)


def repo(root: Path):
    root.mkdir(parents=True)
    git(["init", "-q"], root)
    (root / "a.txt").write_bytes(b"line1\nline2\n")
    git(["add", "a.txt"], root)
    git(["commit", "-qm", "base"], root)
    (root / "a.txt").write_bytes(b"line1\r\nline2\r\n")
    return root


def cnt(d, args):
    p = git(args, d)
    return len([ln for ln in p.stdout.splitlines() if ln.strip()])


lab = Path(tempfile.mkdtemp(prefix="eolrefresh-"))

a = repo(lab / "a")
r1 = cnt(a, ["-c", "core.autocrlf=true", "status", "--porcelain"])
r2 = cnt(a, ["-c", "core.autocrlf=true", "status", "--porcelain"])
print("A) status(true) 两遍            : %d, %d" % (r1, r2))

b = repo(lab / "b")
git(["-c", "core.autocrlf=true", "update-index", "--refresh"], b)
print("B) refresh(true) 后 status(true) : %d"
      % cnt(b, ["-c", "core.autocrlf=true", "status", "--porcelain"]))

c = repo(lab / "c")
git(["-c", "core.autocrlf=false", "update-index", "--refresh"], c)
print("C) refresh(false) 后 status(true): %d"
      % cnt(c, ["-c", "core.autocrlf=true", "status", "--porcelain"]))

d = repo(lab / "d")
git(["-c", "core.autocrlf=true", "update-index", "--refresh"], d)
print("B2) refresh(true) 后 status(false): %d"
      % cnt(d, ["-c", "core.autocrlf=false", "status", "--porcelain"]))

e = repo(lab / "e")
print("D) diff --numstat(true) 行数     : %d"
      % cnt(e, ["-c", "core.autocrlf=true", "diff", "--numstat"]))
print("LAB:", lab)
