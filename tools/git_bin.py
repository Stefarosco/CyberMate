"""定位一个**真正能跑**的 git。

为什么需要这个：本机 PATH 上的 `/mingw64/bin/git` 文件权限看着正常
（`-rwxr-xr-x`），但执行时偶发 `Permission denied`。后果不是"报错"，
而是门禁/用例把 HEAD 判成 unknown、整条用例被 skip——
"1899 tests OK (skipped=1)" 和 "1899 tests OK" 就变成了两个不同的锚，
而看报告的人分不出这 1 个 skip 是环境抖动还是代码退化。

只做一件事：按候选顺序试 `git --version`，返回第一个 rc=0 的调用名。
找不到就返回 None —— 调用方必须把它当成"判不出"，不许当成"干净"。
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

_CACHE = []  # 用列表当缓存：None 也是有效结果（找不到），不该每次都重试


def git_bin():
    """返回能跑的 git 调用名；一个都没有时返回 None。"""
    if os.environ.get("CYBERMATE_NO_GIT") == "1":
        # 只给测试用的显式开关：候选列表里有绝对路径，光清 PATH 已经无法模拟"没有 git"了。
        # 命名带 NO_GIT 而不是"测试模式"，是为了让读到这行的人知道它只影响 git 探测。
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
            run = subprocess.run([cand, "--version"], capture_output=True,
                                 text=True, timeout=15)
        except Exception:
            continue
        if run.returncode == 0 and "git version" in run.stdout:
            _CACHE.append(cand)
            return cand
    _CACHE.append(None)
    return None


def git(args, cwd=None, timeout=30):
    """用选中的 git 跑一条命令；找不到 git 时返回 None。"""
    exe = git_bin()
    if exe is None:
        return None
    return subprocess.run([exe] + list(args), cwd=cwd, capture_output=True,
                          text=True, timeout=timeout)
