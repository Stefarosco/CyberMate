"""定位一个**真正能跑**的 git，并给出统一的调用入口。

为什么放在 `src/`：报告抬头要写 `提交 9efb87c`（哪棵树、哪个提交），这个字段的可信度和
报告本身一样重要。之前 `src/report.py` 用的是裸 `"git"`，在本机 PATH 上命中的
`/mingw64/bin/git` 会间歇 `Permission denied` —— 于是同一棵树、同一条命令，
报告抬头写成了 `not-a-git-worktree`。那是把"判不出"写成了"没有"。

只做两件事：
1. 按候选顺序试 `git --version`，返回第一个 rc=0 的调用名；找不到返回 None；
2. `git(args, cwd)` 用选中的那个跑命令；找不到时返回 None（调用方必须当成"判不出"）。
"""

import os
import shutil
import subprocess

CANDIDATES = (
    os.environ.get("CYBERMATE_GIT"),          # 显式指定优先
    "git",                                     # PATH（可能是坏的那个）
    r"C:/Program Files/Git/cmd/git.exe",
    "/c/Program Files/Git/cmd/git.exe",
    r"C:/Program Files (x86)/Git/cmd/git.exe",
    "/mingw64/bin/git",                        # 最后才试它：已知会间歇失败
)

_CACHE = []  # 用列表当缓存：None 也是有效结果（找不到），不该每次重试


def git_bin():
    """返回能跑的 git 调用名；一个都没有时返回 None。"""
    if os.environ.get("CYBERMATE_NO_GIT") == "1":
        # 只给测试用的显式开关：候选里有绝对路径，光清 PATH 已无法模拟"没有 git"。
        return None
    if _CACHE:
        return _CACHE[0]
    for cand in CANDIDATES:
        if not cand:
            continue
        if "/" in cand or "\\" in cand:
            if not os.path.exists(cand):
                continue
        elif shutil.which(cand) is None:
            continue
        try:
            run = subprocess.run([cand, "--version"], capture_output=True, text=True, timeout=15)
        except Exception:                                          # noqa: BLE001
            continue
        if run.returncode == 0 and "git version" in (run.stdout or ""):
            _CACHE.append(cand)
            return cand
    _CACHE.append(None)
    return None


def git(args, cwd=None, timeout=15):
    """用选中的 git 跑一条命令；找不到 git 时返回 None。"""
    exe = git_bin()
    if exe is None:
        return None
    try:
        return subprocess.run([exe] + list(args), cwd=cwd, capture_output=True,
                              text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
