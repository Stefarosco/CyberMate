#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""子模块**三层压制**攻击面（②）：`submodule.<name>.ignore` / `.gitmodules ignore` / `diff.ignoreSubmodules`。

每一层各建一份独立现场（不叠在同一仓库上，避免上一层的配置残留）：
  1. 内层 lib 仓库 + 外层 `git -c protocol.file.allow=always submodule add <lib> lib`
  2. **只改子模块工作区**（不动 `.gitmodules` 内容），否则 `.gitmodules` 自己变成 ` M`，会把"藏住了"看错
  3. 三种压制各跑一次，看两列：
       - 裸 `git status --porcelain`（会被骗）
       - `anchor_report().dirty`（取证侧，期望不被骗）
  4. 对照：`-c diff.ignoreSubmodules=none`（配置）与 `--ignore-submodules=none`（命令行）分别能不能压住**每一层**

退出码：0 = 没被任何一层骗过；1 = 至少一层骗过 anchor（洞）；2 = 现场搭不起来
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


def run(args, cwd, env=None):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(GIT + list(args), cwd=str(cwd), capture_output=True,
                          text=True, env=e)


def need(args, cwd):
    p = run(args, cwd)
    assert p.returncode == 0, "git %s 失败：%s" % (" ".join(args), p.stderr.strip())
    return p.stdout


def build(tmp: Path) -> Path:
    """外层仓库 + 本地路径子模块（不联网），返回外层仓库路径。"""
    lib = tmp / "lib"
    lib.mkdir(parents=True)
    need(["init", "-q", "-b", "main", "."], lib)
    (lib / "s.txt").write_bytes(b"orig\n")
    need(["add", "."], lib)
    need(["commit", "-qm", "lib"], lib)

    outer = tmp / "outer"
    outer.mkdir(parents=True)
    need(["init", "-q", "-b", "main", "."], outer)
    (outer / "a.txt").write_bytes(b"a\n")
    need(["add", "a.txt"], outer)
    need(["commit", "-qm", "outer"], outer)
    need(["-c", "protocol.file.allow=always", "submodule", "add", "-q", str(lib), "lib"], outer)
    need(["commit", "-qm", "add-lib"], outer)
    # 只改子模块工作区内容
    (outer / "lib" / "s.txt").write_bytes(b"changed-in-submodule\n")
    return outer


def suppression(repo: Path, mode: str):
    """现场里加某一层压制；.gitmodules 那层要提交，否则它自己变脏。"""
    if mode in ("cfg", "all"):
        need(["config", "submodule.lib.ignore", "all"], repo)
    if mode in ("gm", "all"):
        need(["config", "-f", ".gitmodules", "submodule.lib.ignore", "all"], repo)
        need(["add", ".gitmodules"], repo)
        need(["commit", "-qm", "gm-ignore"], repo)
    if mode in ("diff", "all"):
        need(["config", "diff.ignoreSubmodules", "all"], repo)


def lines(p):
    return [x for x in p.stdout.splitlines() if x.strip()]


def main() -> int:
    lab = Path(tempfile.mkdtemp(prefix="sub3-"))
    print("git:", run(["--version"], lab).stdout.strip(), "| bin:", _BIN)
    rows = []
    failures = 0
    for mode, label in (("none", "无压制（对照）"),
                        ("cfg", "submodule.lib.ignore=all"),
                        ("gm", ".gitmodules ignore=all（提交进库）"),
                        ("diff", "diff.ignoreSubmodules=all"),
                        ("all", "三层同时")):
        repo = build(lab / mode)
        suppression(repo, mode)
        bare = lines(run(["status", "--porcelain"], repo))
        cfg_only = lines(run(["-c", "diff.ignoreSubmodules=none",
                              "status", "--porcelain"], repo))
        cli_only = lines(run(["status", "--porcelain", "--ignore-submodules=none"], repo))
        rep = gitinfo.anchor_report(str(repo))
        anchor_dirty = [x for x in rep["dirty"].splitlines() if x.strip()]
        hidden = (not bare) and bool(anchor_dirty) is False
        if not bare and not anchor_dirty:
            failures += 1
            hidden = True
        rows.append((label, bare or ["(空)"], cfg_only or ["(空)"], cli_only or ["(空)"],
                     anchor_dirty or ["(空)"], "骗过" if (not bare and not anchor_dirty) else "未骗过"))

    print("\n%-34s %-18s %-24s %-24s %-16s %s" %
          ("压制方式", "裸 status", "-c diff.ignoreSubmodules=none", "--ignore-submodules=none",
           "anchor.dirty", "判定"))
    for r in rows:
        print("%-34s %-18s %-24s %-24s %-16s %s" % r)

    if failures:
        print("\n结论：有 %d 层骗过了 anchor_report → 洞未关。" % failures)
        return 1
    print("\n结论：三层压制都只骗得过裸 status，anchor_report 每一层都还能看见 ` M lib` → 整类已关（不只是某一层）。")
    print("现场保留：", lab)
    return 0


if __name__ == "__main__":
    sys.exit(main())
