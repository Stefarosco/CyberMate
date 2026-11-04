#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""回归用例：`-z` 下的重命名只算**一条** dirty 条目，不许出现「无状态前缀的裸路径」。

背景：porcelain v1 的 `-z` 里，一个 rename 是两条 NUL 记录（新路径在前、旧路径在后）。
只按 NUL 切就会把旧路径当成一条独立条目，`anchor.dirty` 里多出一行裸路径，
「dirty 行数 == 改动数」这条就断了。

判据（与锚无关：旧锚红、新锚绿）：
  - `dirty` 的每一行都必须是 `XY <path>`（`len > 2 and line[2] == " "`）；
  - 重命名的两条记录必须合成一条（新版带 ` <- ` 箭头也满足上一条）；
  - 重命名至少被识别一次（`R` 开头的行 == 1）；**不锁总行数**——
    哪天改 `--porcelain=v2` 或把 rename 拆成「删+增」两条，那是实现更对，不许被这条判据误伤。
退出码：0 = 通过；1 = 回归（出现裸路径或行数不为 2）；3 = 判不出（找不到 git）
"""
from __future__ import annotations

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


def g(args, cwd):
    return subprocess.run(GIT + list(args), cwd=str(cwd), capture_output=True, text=True)


def main() -> int:
    lab = Path(tempfile.mkdtemp(prefix="ren-"))
    repo = lab / "repo"
    repo.mkdir()
    g(["init", "-q", "-b", "main", "."], repo)
    (repo / "c.txt").write_bytes(b"same-content\n")
    (repo / "y.txt").write_bytes(b"1\n")
    g(["add", "."], repo)
    g(["commit", "-qm", "base"], repo)
    g(["mv", "c.txt", "c2.txt"], repo)          # 暂存区里的重命名
    (repo / "y.txt").write_bytes(b"2\n")        # 再加一条普通改动，验证混排

    here = Path(__file__).resolve().parents[1]
    head = g(["rev-parse", "--short", "HEAD"], here).stdout.strip()
    raw = g(["status", "--porcelain", "-z", "--untracked-files=all",
             "--ignore-submodules=none"], repo).stdout
    rep = gitinfo.anchor_report(str(repo))
    entries = [x for x in rep["dirty"].splitlines() if x.strip()]
    bare = [x for x in entries if not (len(x) > 2 and x[2] == " ")]
    print("被测树的提交      :", head)
    print("-z 原始 repr      :", repr(raw))
    print("anchor.dirty repr :", repr(rep["dirty"]))
    print("条目              :", entries)
    print("无状态前缀的条目  :", bare or "(无)")
    # 判据与实现无关：不锁总行数（改 --porcelain=v2 或把 rename 拆成「删+增」都算更对）
    all_prefixed = all(len(x) >= 3 and x[2] == " " for x in entries)
    rename_seen = sum(1 for x in entries if x.startswith("R"))
    print("判据 1：每条 dirty 行都是 XY<空格>路径 :", all_prefixed)
    print("判据 2：重命名至少被识别一次            :", rename_seen == 1,
          "（R 行 %d 条）" % rename_seen)
    ok = all_prefixed and rename_seen == 1
    print("结果              :", "通过" if ok else "**回归：有无 XY 前缀的行，或重命名没被识别**")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
