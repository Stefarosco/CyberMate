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
from pathlib import Path

CANDIDATES = (
    os.environ.get("CYBERMATE_GIT"),          # 显式指定优先
    "git",                                     # PATH（可能是坏的那个）
    r"C:/Program Files/Git/cmd/git.exe",
    "/c/Program Files/Git/cmd/git.exe",
    r"C:/Program Files (x86)/Git/cmd/git.exe",
    "/mingw64/bin/git",                        # 最后才试它：已知会间歇失败
)

_CACHE = []  # 用列表当缓存：None 也是有效结果（找不到），不该每次都重试

# 这些环境变量能把任意一次 git 调用指到别的树/别的索引上。
# 用户设它们通常是为了别的操作；门禁取证时必须洗掉，否则锚点是假的。
_GIT_ENV_UNSET = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                  "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                  "GIT_COMMON_DIR", "GIT_NAMESPACE")

# 1 BOT 实攻出来的绕过：GIT_CONFIG_COUNT / GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n
# 能注入任意配置（如 status.showUntrackedFiles=no、core.excludesFile=...），
# 让 anchor_report 看见「干净」，而真实工作树里有未跟踪文件。
# Windows 上 `git -c` 走的是 GIT_CONFIG_PARAMETERS。整族一起洗，别逐条数。
_GIT_ENV_PREFIX_UNSET = ("GIT_CONFIG_",)


_GIT_ENV_KEEP = ("PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP",
                 "COMSPEC", "PATHEXT", "NUMBER_OF_PROCESSORS", "OS")


def _clean_env():
    """重建**最小环境**，不是拉黑。

    4 BOT 的根因：`ls-files -v` 只列已跟踪文件，「未跟踪即脏」完全靠 `status` 的默认值，
    而默认值可被任何来源的配置改掉。拉黑列不完 —— 实测 `HOME` 指向一份带
    `[status] showUntrackedFiles = no` 的 `.gitconfig`，一个 `GIT_*` 变量都不碰，
    `anchor_report` 照样回 `dirty=""`。所以只给 git 必需的系统变量，
    用户级配置一律读不到（HOME/USERPROFILE 不给）。
    """
    env = {k: os.environ[k] for k in _GIT_ENV_KEEP if k in os.environ}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_dir(root):
    """不经 git 二进制，直接定位 .git 目录（支持 .git 文件 / linked worktree）。"""
    dot = Path(root) / ".git"
    if dot.is_dir():
        return dot
    if dot.is_file():
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
        if text.lower().startswith("gitdir:"):
            target = Path(text.split(":", 1)[1].strip())
            return target if target.is_absolute() else (Path(root) / target)
    return None


def _sparse_enabled(root):
    """按文件判 sparse-checkout 是否真的开着（不经过 git 二进制）。"""
    git_dir = _git_dir(root)
    if git_dir is None:
        return False
    try:
        sparse = git_dir / "info" / "sparse-checkout"
        return sparse.is_file() and bool(
            sparse.read_text(encoding="utf-8", errors="replace").strip())
    except OSError:
        return False


def _head_from_files(root):
    """直接从 .git 算 HEAD 的短 sha。

    这是**不经过 git 二进制**的第二意见：伪造的 git 实现能答任意 `cat-file`，
    但它骗不过裸文件读取。返回 None 表示读不出来（不影响主判据）。
    """
    git_dir = _git_dir(root)
    if git_dir is None:
        return None
    common = git_dir
    commondir = git_dir / "commondir"
    if commondir.is_file():
        rel = commondir.read_text(encoding="utf-8", errors="replace").strip()
        if rel:
            common = (git_dir / rel).resolve()
    refs = []
    try:
        text = (git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not text.startswith("ref:"):
        return text[:7] or None            # detached：HEAD 里就是完整 sha
    ref = text.split(":", 1)[1].strip()
    refs.append(git_dir / ref)
    refs.append(common / ref)
    for path in refs:
        try:
            if path.is_file():
                return path.read_text(encoding="utf-8", errors="replace").strip()[:7]
        except OSError:
            continue
    for packed in (common / "packed-refs", git_dir / "packed-refs"):
        try:
            if not packed.is_file():
                continue
            for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith(("#", "^")):
                    continue
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0][:7]
        except OSError:
            continue
    return None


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


def anchor_report(root):
    """公开入口：任何 OSError（路径不存在、权限、不是目录）都落「判不出」，不许抛。"""
    try:
        return _anchor_report(root)
    except OSError as exc:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "读不到这棵树（%s）：%s" % (root, exc)}


def _anchor_report(root):
    """判「这棵树现在是哪个提交、干不干净」，四道门缺一道就能被伪造。

    4 BOT 红队实测的三条伪造路径，对应这里的 2/3/4：
    1. 找不到能跑的 git            → ok=False（调用方不许当成干净）
    2. `GIT_DIR`/`GIT_WORK_TREE` 指到另一棵干净的树 → HEAD 与干净/脏**同时**被伪造
    3. 伪 git（`CYBERMATE_GIT` 指向一个只会打印 `git version` 的脚本）→ HEAD 可以是
       任何字符串，包括本仓库根本不存在的 `deadbee`
    4. `git update-index --assume-unchanged` → `git status` 对真实改动视而不见，
       而这一条**不依赖任何环境变量**，还会被克隆带走

    返回 dict：head / dirty / ok / reason；ok=False 表示「判不出」，不是「干净」。
    """
    root_path = Path(root).resolve()
    top = git(["rev-parse", "--show-toplevel"], cwd=str(root_path))
    if top is None or top.returncode != 0:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "git 不可用（找不到能跑的 git）"}
    try:
        same_tree = Path(top.stdout.strip()).resolve() == root_path
    except OSError:
        same_tree = False
    if not same_tree:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": ("git 读的是另一棵树（%s），不是 %s；"
                           "多半是 GIT_DIR / GIT_WORK_TREE 被指到了别处"
                           % (top.stdout.strip(), root_path))}

    head_run = git(["rev-parse", "--short", "HEAD"], cwd=str(root_path))
    # 显式钉住「未跟踪即脏」这一半：`ls-files -v` 看不见未跟踪文件，那半完全靠
    # status 的默认值，而默认值可被任何配置层改掉（4 BOT 的根因）。
    dirty_run = git(["-c", "status.showUntrackedFiles=normal",
                     "status", "--porcelain", "--untracked-files=all"],
                    cwd=str(root_path))
    if (head_run is None or dirty_run is None
            or head_run.returncode != 0 or dirty_run.returncode != 0):
        return {"head": "unknown", "dirty": "", "ok": False, "reason": "git 命令执行失败"}
    head = head_run.stdout.strip() or "unknown"

    exists = git(["cat-file", "-e", "%s^{commit}" % head], cwd=str(root_path))
    if exists is None or exists.returncode != 0:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "HEAD %s 在本仓库对象库里不存在（伪 git 或指错了仓库）" % head}

    # 3b) 第二意见：不经过 git 二进制，直接读 .git 算 HEAD 做交叉校验。
    #     伪 git 能答任意 cat-file，但它骗不过裸文件读取（1 BOT 的建议）。
    file_head = _head_from_files(root_path)
    if file_head and not (head.startswith(file_head) or file_head.startswith(head)):
        return {"head": head, "dirty": "", "ok": False,
                "reason": ("HEAD 与直接从 .git 读到的值不一致（git 报 %s，文件里是 %s）："
                           "git 可能被伪造，或读的不是这棵树" % (head, file_head))}

    listing = git(["ls-files", "-v"], cwd=str(root_path))
    assume, skip = [], []
    if listing is not None and listing.returncode == 0:
        for line in listing.stdout.splitlines():
            flag = line[:1]
            path = line[2:] if len(line) > 2 else line
            # git 的隐藏标记：小写 = assume-unchanged；大写 S = skip-worktree
            if flag.islower():
                assume.append(path)
            elif flag == "S":
                skip.append(path)
    if assume:
        return {"head": head, "dirty": "", "ok": False,
                "reason": ("索引里有 %d 个 assume-unchanged 条目，git status 看不见它们的真实改动"
                           "（例：%s）" % (len(assume), assume[0]))}
    note = ""
    if skip:
        # 1 BOT 实攻：sparse-checkout 是**合法工作流**，它也用 skip-worktree 标记。
        # 一律判伪造会逼人为了过门去 --no-skip-worktree（那是真危险）。
        # 只认文件证据：<git>/info/sparse-checkout 非空 = 真开了 sparse。
        if _sparse_enabled(root_path):
            note = ("合法 sparse-checkout：%d 条 skip-worktree，工作树状态只覆盖已检出路径"
                    % len(skip))
        else:
            return {"head": head, "dirty": "", "ok": False,
                    "reason": ("索引里有 %d 个 skip-worktree 条目，但没开 sparse-checkout —— "
                               "这是隐藏改动（例：%s）" % (len(skip), skip[0]))}

    return {"head": head, "dirty": dirty_run.stdout.strip(), "ok": True,
            "reason": "", "note": note}


def git(args, cwd=None, timeout=30):
    """用选中的 git 跑一条命令；找不到 git 时返回 None。

    环境必须洗过：`GIT_DIR` / `GIT_WORK_TREE` / `GIT_INDEX_FILE` 这些变量能把
    任意一次 `git status` 指到**另一棵干净的树**上——实测这样门禁会同时报出
    错的 HEAD 和「工作树 干净」，而当前树其实脏着（4 BOT 红队复现）。
    用户设这些变量通常是为了别的操作，不该污染取证结果。
    """
    exe = git_bin()
    if exe is None:
        return None
    return subprocess.run([exe] + list(args), cwd=cwd, capture_output=True,
                          text=True, timeout=timeout, env=_clean_env())
