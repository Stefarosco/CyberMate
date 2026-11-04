#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""两种行尾形态下 anchor_report 的端到端判决（含 pin 的实际取值）。

形态 A：索引 LF / 工作区 CRLF（Windows 上 `autocrlf=true` 克隆的常态）
形态 B：索引 CRLF / 工作区 CRLF（在 Windows 上用 `autocrlf=false` 提交出来的仓库）
每个形态各跑 3 次，验证同一棵树同一个答案。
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
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
import gitinfo  # noqa: E402

gitinfo.CANDIDATES = (EXE,)
gitinfo._CACHE.clear()


def git(args, cwd):
    return subprocess.run([EXE] + list(args), cwd=str(cwd), capture_output=True,
                          text=True, env=BASE)


def build(root: Path, commit_pin: str, worktree_crlf: bool, content: bytes = b"l1\nl2\n"):
    root.mkdir(parents=True)
    git(["init", "-q"], root)
    (root / "a.txt").write_bytes(content)
    git(["-c", "core.autocrlf=" + commit_pin, "add", "a.txt"], root)
    git(["-c", "core.autocrlf=" + commit_pin, "commit", "-qm", "base"], root)
    if worktree_crlf:
        (root / "a.txt").write_bytes(b"l1\r\nl2\r\n")
    return root


lab = Path(tempfile.mkdtemp(prefix="eolshapes-"))
for label, commit_pin, wt_crlf, content in (
        ("A i/lf w/crlf", "false", True, b"l1\nl2\n"),
        ("B i/crlf w/crlf", "false", False, b"l1\r\nl2\r\n")):
    d = build(lab / label.split()[0], commit_pin, wt_crlf, content)
    eol = git(["ls-files", "--eol"], d).stdout.strip()
    print("== %s ==" % label)
    print("   ls-files --eol:", eol)
    print("   _eol_pin =", gitinfo._eol_pin(d))
    for i in range(3):
        rep = gitinfo.anchor_report(str(d))
        print("   run%d: ok=%s dirty=%r" % (i + 1, rep["ok"], rep["dirty"]))
print("LAB:", lab)
