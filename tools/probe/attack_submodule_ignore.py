#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Item 2：submodule + `diff.ignoreSubmodules` 攻击面的可复现脚本（全本地，不联网）。

攻击链（三步，全部只在 .git/config 里动手，不碰工作树）：
  1. 父仓库挂一个**本地路径** submodule（`protocol.file.allow=always`，不走网络）；
  2. 改子模块里的文件（真实改动，父仓 `git status` 会显示 ` M mod`）；
  3. 在父仓 `.git/config` 写 `diff.ignoreSubmodules = all` → `git status` 变成空；
     然后 `src/gitinfo.anchor_report(父仓)` 返回 ok=True, dirty=''。

脚本会打印每一步的原始输出，并在结尾复算一次 anchor_report（若仓库里有 src/gitinfo.py）。
用法：python attack_submodule_ignore.py [--keep]
退出码：0 = 洞成立但 anchor 没被骗（防御生效，正常）；1 = 洞成立且 anchor 被骗（回归，对应 088a490）；2 = 连裸 status 都没被骗（现场与出题时不同，判不出，不是通过）。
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


def git(args, cwd):
    return subprocess.run([EXE] + list(args), cwd=str(cwd), capture_output=True,
                          text=True, env=BASE)


def sh(args, cwd):
    p = git(args, cwd)
    assert p.returncode == 0, "git %s 失败：%s" % (" ".join(args), p.stderr.strip())
    return p.stdout


def main(argv) -> int:
    keep = "--keep" in argv
    lab = Path(tempfile.mkdtemp(prefix="submod-"))
    sub = lab / "subsrc"
    parent = lab / "parent"

    # 1) 本地子模块源仓
    sub.mkdir()
    sh(["init", "-q"], sub)
    (sub / "s.txt").write_bytes(b"orig\n")
    sh(["add", "."], sub)
    sh(["commit", "-qm", "sub-base"], sub)

    # 2) 父仓 + 本地路径 submodule（不联网）
    parent.mkdir()
    sh(["init", "-q"], parent)
    (parent / "a.txt").write_bytes(b"a\n")
    sh(["add", "a.txt"], parent)
    sh(["commit", "-qm", "parent-base"], parent)
    sh(["-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "mod"], parent)
    sh(["commit", "-qm", "add-submodule"], parent)

    # 3) 去掉 submodule 源仓的"未跟踪"噪声，让父仓只看子模块内容
    (parent / "mod" / "s.txt").write_bytes(b"orig-changed-in-submodule\n")

    before = git(["status", "--porcelain"], parent).stdout
    print("[1] 改子模块内容后   父仓 status --porcelain =", repr(before.strip()))

    sh(["config", "diff.ignoreSubmodules", "all"], parent)
    after = git(["status", "--porcelain"], parent).stdout
    print("[2] 写 diff.ignoreSubmodules=all 后 status --porcelain =", repr(after.strip()))

    # 4) 走 anchor_report（若从仓库里运行，会自动 import src/gitinfo.py）
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    verdict = None
    try:
        import gitinfo  # noqa: E402
        rep = gitinfo.anchor_report(str(parent))
        verdict = rep
        print("[3] anchor_report =", {k: rep[k] for k in ("head", "ok", "dirty")},
              "| note=%r" % (rep.get("note", ""),))
    except Exception as exc:                                    # noqa: BLE001
        print("[3] 无法 import src/gitinfo.py（从仓库外运行？）：", exc)

    # 5) 对照组：把配置删掉，同一个仓库应立刻恢复成"脏"
    sh(["config", "--unset", "diff.ignoreSubmodules"], parent)
    back = git(["status", "--porcelain"], parent).stdout
    print("[4] 撤销配置后 status --porcelain =", repr(back.strip()))

    # 两件事必须分开：①裸 status 会不会被骗（洞在不在）②我们的 anchor 会不会被骗（防御在不在）。
    # 原来把两者与成一个 ok，于是"洞在、但防御生效"也被打印成「未能复现」——读起来像攻击没做出来。
    hole = bool(before.strip()) and not after.strip() and bool(back.strip())
    if verdict is None:
        print("\n① 裸 status 被骗（洞在）= %s" % ("是" if hole else "否"))
        print("② 本仓库 anchor 未被测（从仓库外运行）")
        print("实验目录：", lab)
        return 0 if hole else 2
    # 被骗 = 它说"干净"（ok 且 dirty 为空）。dirty 非空说明它看见了改动 —— 那是防御生效。
    fooled = bool(verdict["ok"]) and not verdict["dirty"].strip()
    print("\n① 裸 status 被骗（洞在）= %s" % ("是" if hole else "否"))
    print("② anchor 被骗（防御失效）= %s" % ("是" if fooled else "否"))
    if hole and not fooled:
        print("判据：洞成立、防御生效 → 通过")
        code = 0
    elif hole and fooled:
        print("判据：洞成立且 anchor 被骗 → 回归（这正是 088a490 修掉的那条）")
        code = 1
    else:
        print("判据：连裸 status 都没被骗 → 现场与出题时不同，判不出（不是通过）")
        code = 2
    print("实验目录：", lab, "（加 --keep 保留）")
    if not keep:
        print("（脚本不自动删除目录；确认后自行清理：rm -rf %s）" % lab)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
