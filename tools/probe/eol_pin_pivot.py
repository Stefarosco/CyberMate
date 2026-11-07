#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A/B：CRLF 是「git checkout 写出来的」还是「Python 直接写出来的」？

主管的 tools/probe_eol_pin.py 用 checkout 构造，得到 pin=true → 0 行；
我上一轮的 7 形态矩阵用 Python 直接写 CRLF，得到三个 pin 都 1 行。
本脚本把这两步做成唯一变量，其余完全相同，用来定位分歧点。

同时跑第三个形态：**平票/多数 LF 的真实 checkout 仓库**（一个 CRLF + 一个 LF），
看 `_eol_pin` 的多数票会不会把它判脏 —— 这是"pin 有用但不够"的残余面。

用 git 走 PATH，跑不动就先：
    PATH="/c/Program Files/Git/cmd:$PATH" python probe/eol_pin_pivot.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from _gitbin import BIN
GIT = [BIN]
LF, CRLF = b"line1\nline2\n", b"line1\r\nline2\r\n"


def run(args, cwd, env=None):
    return subprocess.run(GIT + ["-c", "user.name=t", "-c", "user.email=t@e"] + list(args),
                          cwd=str(cwd), capture_output=True, text=True, env=env or os.environ)


def init(repo: Path):
    repo.mkdir(parents=True)
    run(["init", "-q", "-b", "main", "."], repo)


def commit_lf(repo: Path, files):
    for name, data in files.items():
        (repo / name).write_bytes(data)
    run(["add", "."], repo)
    run(["commit", "-qm", "init"], repo)


def build_checkout(files):
    """主管的构造：LF blob 提交 → 删掉 → autocrlf=true 检出（工作区 CRLF）。"""
    repo = Path(tempfile.mkdtemp(prefix="pivot-co-")) / "repo"
    init(repo)
    commit_lf(repo, files)
    for name in files:
        (repo / name).unlink()
    run(["-c", "core.autocrlf=true", "checkout", "--", "."], repo)
    return repo


def build_pywrite(files):
    """我上一轮的构造：提交后直接用 Python 写 CRLF 字节。"""
    repo = Path(tempfile.mkdtemp(prefix="pivot-py-")) / "repo"
    init(repo)
    commit_lf(repo, files)
    for name in files:
        (repo / name).write_bytes(CRLF)
    return repo


def probe(repo, label):
    eol = run(["ls-files", "--eol"], repo).stdout.strip().replace("\n", " | ")
    print("== %s ==" % label)
    print("   ls-files --eol: %s" % eol)
    out = {}
    for pin in ("false", "true"):
        lines = [ln for ln in run(["-c", "core.autocrlf=" + pin, "status", "--porcelain"],
                                 repo).stdout.splitlines() if ln.strip()]
        out[pin] = lines
        print("   pin=%-5s dirty=%-5s %s" % (pin, bool(lines), lines))
    return repo, out


def anchor(repo):
    import gitinfo
    rep = gitinfo.anchor_report(str(repo))
    print("   _eol_pin=%s | anchor ok=%s dirty=%r"
          % (gitinfo._eol_pin(repo), rep["ok"], rep["dirty"]))
    return rep


probe(build_checkout({"a.txt": LF}), "A checkout 出来的 CRLF（主管构造）")
probe(build_pywrite({"a.txt": LF}), "B Python 写出来的 CRLF（我上轮构造）")

print("\n== C 真实 checkout 仓库里的**平票**：一个 CRLF + 一个 LF ==")
repo = Path(tempfile.mkdtemp(prefix="pivot-tie-")) / "repo"
init(repo)
commit_lf(repo, {"a.txt": LF, "b.txt": LF})
(repo / "a.txt").unlink()
run(["-c", "core.autocrlf=true", "checkout", "--", "a.txt"], repo)   # a → CRLF
# b 保持 LF（不删不检出）
probe(repo, "C 平票（a=CRLF, b=LF）")
anchor(repo)

print("\n== D 同仓库但两个都 CRLF（多数 CRLF）==")
repo2 = Path(tempfile.mkdtemp(prefix="pivot-all-")) / "repo"
init(repo2)
commit_lf(repo2, {"a.txt": LF, "b.txt": LF})
for n in ("a.txt", "b.txt"):
    (repo2 / n).unlink()
run(["-c", "core.autocrlf=true", "checkout", "--", "."], repo2)
probe(repo2, "D 两个都 CRLF")
anchor(repo2)
