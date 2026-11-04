"""锚点解析器（唯一实现）：定位一个**真正能跑**的 git，并判定这棵树的状态。

`tools/git_bin.py` 只是转发层，见那里的说明。

定位一个**真正能跑**的 git。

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

_CACHE = []  # 只缓存**成功**结果。找不到不缓存 —— 见 git_bin() 里的理由。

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


def _git_config_bool(root, key):
    """用 git 自己读布尔配置 —— 不手写 INI 解析。

    手写解析器会把**合法写法**当成伪造证据（4 BOT 实测）：`[core] ; 行尾注释` 让整节失效、
    `sparseCheckout = "true"` 带引号不认，于是一个真跑过 `sparse-checkout set .` 的仓库被
    判成"隐藏改动"，而唯一能让它过门的动作恰恰是 `--no-skip-worktree`（比原洞更危险）。
    代价不对称：这里宁可少判，也不要误伤合法工作流。
    """
    proc = git(["config", "--bool", key], cwd=str(root))
    if proc is None or proc.returncode != 0:
        return False
    return (proc.stdout or "").strip().lower() == "true"


def _git_config_all(root, key):
    """返回 [(来源文件, 值), ...]，`--show-origin` 能把 include / includeIf 追出来。"""
    proc = git(["config", "--show-origin", "--get-all", key], cwd=str(root))
    if proc is None or proc.returncode != 0:
        return []
    rows = []
    for line in (proc.stdout or "").splitlines():
        if not line.strip():
            continue
        origin, _, value = line.partition("\t")
        rows.append((origin.strip(), value.strip()))
    return rows


def _exclude_sources(root):
    """会让「未跟踪文件」被过滤掉的本地来源（都不在工作树里，git status 看不见它们）。

    4 BOT 穿甲②：`.git/info/exclude` 写一行、或 `.git/config` 里指一个
    `core.excludesFile`，未跟踪文件就从 `status` 里消失。这是 git 语义不是配置开关，
    最小环境和 `-c` 都拦不住，只能**点名**。

    **路径必须问 git 自己**（`rev-parse --git-path info/exclude`），不能拼
    `<gitdir>/info/exclude`：linked worktree 的 gitdir 是 `.git/worktrees/<n>`，
    而 exclude 文件在 **common** `.git/info/exclude`。4 BOT 实测：自己拼路径时
    21 个工作树**全部**点错地方，还把「我没找到」写成「来源不在本仓库」。
    """
    sources = []
    proc = git(["rev-parse", "--git-path", "info/exclude"], cwd=str(root))
    info = None
    if proc is not None and proc.returncode == 0 and (proc.stdout or "").strip():
        info = Path(proc.stdout.strip())
        if not info.is_absolute():
            info = Path(root) / info
    if info is None:                      # 兜底：问不到就按普通仓库拼（单仓库仍是常见情形）
        git_dir = _git_dir(root)
        info = (git_dir / "info" / "exclude") if git_dir is not None else None
    if info is not None:
        try:
            if info.is_file():
                effective = [line for line in
                             info.read_text(encoding="utf-8", errors="replace").splitlines()
                             if line.strip() and not line.strip().startswith("#")]
                if effective:
                    sources.append(".git/info/exclude（%d 条有效规则）" % len(effective))
        except OSError:
            pass
    # 用 git 自己列（含 include / includeIf 追出来的来源），不手写解析
    for origin, value in _git_config_all(root, "core.excludesFile"):
        sources.append("core.excludesFile=%s（来源 %s）" % (value, origin))
    return sources


def _split_status_z(stdout):
    """把 `git status --porcelain -z` 切成 (tracked, untracked)。

    **重命名/复制条目占两段**：`R  new\0old\0`。当成两条会把原路径读成"没有状态码的脏条目"
    （4 BOT 实测），所以按状态码的第一位吃掉第二段。路径仍然原样，不加引号。
    """
    entries = (stdout or "").split("\0")
    tracked, untracked = [], []
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if not entry.strip():
            continue
        code = entry[:2]
        if code and code[0] in ("R", "C"):
            old_path = entries[index] if index < len(entries) else ""
            index += 1
            tracked.append("%s %s <- %s" % (code, entry[3:], old_path) if old_path else entry)
            continue
        if entry.startswith("?? "):
            untracked.append(entry[3:])
        else:
            tracked.append(entry)
    return tracked, untracked


def _locate_ignore_rules(root, ignored, limit=3):
    """逐个 ignored 条目问 `git check-ignore -v`，返回「规则文件:行号（模式）」清单。

    4 BOT：按目录猜"仓库有没有 .gitignore"会漏掉嵌套的 `src/.gitignore`，
    又把「我没找到」写成「来源不在本仓库」。这里把判断交给 git 自己。
    """
    located = []
    for path in ignored[:limit]:
        proc = git(["check-ignore", "-v", "--", path], cwd=str(root))
        if proc is None or proc.returncode != 0:
            continue
        line = (proc.stdout or "").strip()
        if not line:
            continue
        # 形如： .gitignore:3:*.pyc<TAB>src/x.pyc   或  <abs>/.git/info/exclude:1:*.log<TAB>a.log
        rule, _, target = line.partition("\t")
        bits = rule.rsplit(":", 2)
        if len(bits) == 3:
            src, lineno, pattern = bits
            inside = src.startswith(str(root)) or not src.startswith(("/", "\\"))
            where = src if inside else "仓库外:" + src
            located.append("%s:%s（%s）→ %s" % (where, lineno, pattern, target or path))
        else:
            located.append(rule)
    return located


def _sparse_file_present(root):
    """`info/sparse-checkout` 这个文件在不在、非不非空（**不代表 sparse 真的开着**）。

    单独问一句是为了把两种情形分开（5 BOT）：① 有人在伪造 sparse（文件写了、开关没开）；
    ② 根本没开 sparse，只是拿 skip-worktree 藏改动。两者的 reason 原来逐字相同，
    读者分不出「有人想绕过门禁」和「有人藏了改动」。
    """
    proc = git(["rev-parse", "--git-path", "info/sparse-checkout"], cwd=str(root))
    path = None
    if proc is not None and proc.returncode == 0 and (proc.stdout or "").strip():
        path = Path(proc.stdout.strip())
        if not path.is_absolute():
            path = Path(root) / path
    if path is None:
        git_dir = _git_dir(root)
        path = (git_dir / "info" / "sparse-checkout") if git_dir is not None else None
    try:
        return bool(path is not None and path.is_file()
                    and path.read_text(encoding="utf-8", errors="replace").strip())
    except OSError:
        return False


def _sparse_enabled(root):
    """sparse-checkout 是不是**真的**开着。

    4 BOT 穿甲①：手写一行 `*` 到 `.git/info/sparse-checkout`、再
    `update-index --skip-worktree a.txt`、再改 `a.txt`，`git status` 是空的，
    而 `core.sparseCheckout` 根本没设 —— 原来的判据只看「文件非空」，等于自己发免检证，
    note 还替伪造背书（"合法 sparse-checkout"）。

    权威状态是 `core.sparseCheckout`，不是那个文件。三件同时成立才算合法：
    ① `git config --bool core.sparseCheckout` 为 true（**用 git 自己读**，不手写模板：
       行尾注释、带引号的值、`config.worktree`、include 都得认）；② 列表文件非空；
    ③ `git sparse-checkout list` rc=0。

    仍在的边界：这三件都由同一个 git 二进制回答，一个只在这两条命令上说谎的伪 git 能凑齐。
    **不防主动伪造二进制**（与门禁其它部分同一边界），别把它写成"第二意见会先抓"——
    第二意见只绑 HEAD，不绑这里的结论（4 BOT 指出我原来的理由是错的）。
    """
    git_dir = _git_dir(root)
    if git_dir is None:
        return False
    if not _git_config_bool(root, "core.sparseCheckout"):
        return False
    try:
        sparse = git_dir / "info" / "sparse-checkout"
        if not (sparse.is_file()
                and sparse.read_text(encoding="utf-8", errors="replace").strip()):
            return False
    except OSError:
        return False
    listed = git(["sparse-checkout", "list"], cwd=str(root))
    return listed is not None and listed.returncode == 0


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
    # **不缓存"找不到"**：一次瞬时失败（/mingw64/bin/git 间歇 PermissionError、
    # 或某个用例刚把 CYBERMATE_GIT 指向坏路径）会让整个进程永久认为没有 git ——
    # 之后的每次 anchor_report 都判「锚点判不出」，门禁随机变红，而且红得没有规律。
    # 5 BOT 实测这表现为「3 次里 1 次红」，根因就在这里。
    return None


def anchor_report(root):
    """公开入口：任何 OSError / 子进程超时/失败都落「判不出」，不许抛。"""
    try:
        return _anchor_report(root)
    except OSError as exc:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "读不到这棵树（%s）：%s" % (root, exc)}
    except subprocess.SubprocessError as exc:      # 4 BOT：timeout=30 抛的是 TimeoutExpired
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "git 命令执行失败或超时（%s）：%s" % (root, exc)}


def _eol_pin(root):
    """按**工作区实际情况**钉死行尾归一方式。

    最小环境裁掉了全局 `core.autocrlf`（通常本机是 true），于是 git 按默认 false 比较：
    工作区是 CRLF、索引里是 LF → 刚检出的干净树会被报成"24 个文件被改过"。
    这不是猜测——工作区自己会说话：`ls-files --eol` 的 `w/` 列就是盘上的真实形态。
    """
    proc = git(["ls-files", "--eol"], cwd=str(root))
    if proc is None or proc.returncode != 0:
        return "false"
    crlf = lf = 0
    for line in proc.stdout.splitlines():
        # 形如：i/lf    w/crlf  attr/                 	path
        # 只看制表符之前那一段：路径里可能带空格，甚至正好叫 "w/crlf"，
        # 整行 split() 会把路径词也数进来（4 BOT 报的污染）。
        head = line.split("	", 1)[0]
        for token in head.split():
            if token == "w/crlf":
                crlf += 1
            elif token == "w/lf":
                lf += 1
    return "true" if crlf > lf else "false"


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
        # 1 BOT：从子目录调用时，理由是"git 读的是另一棵树"，把人带错（其实是同一棵树）。
        # 分清两种情形：root 在 toplevel 内部 = 子目录调用；否则才是真指错。
        try:
            inside = root_path.is_relative_to(Path(top.stdout.strip()).resolve())
        except (OSError, ValueError):
            inside = False
        if inside:
            reason = ("%s 是仓库 %s 的子目录：本门禁只接受仓库根（同一棵树，别被理由吓到）"
                      % (root_path, top.stdout.strip()))
        else:
            reason = ("git 读的是另一棵树（%s），不是 %s；多半是 GIT_DIR / GIT_WORK_TREE "
                      "被指到了别处" % (top.stdout.strip(), root_path))
        return {"head": "unknown", "dirty": "", "ok": False, "reason": reason}

    head_run = git(["rev-parse", "--short", "HEAD"], cwd=str(root_path))
    # 这里原来有一行 `git update-index --refresh`（为了压"新检出树首轮假脏"）。
    # 删掉的理由有两条，都是实测：
    #   ① 它不是病因。真病因是最小环境裁掉了全局 `core.autocrlf`（本机 true），
    #      于是「索引 LF / 工作区 CRLF」被判成改动 —— 修它的是下面的 `_eol_pin`。
    #      实测：autocrlf=false → ` M b.txt`（1 行）；autocrlf=true → 0 行；
    #      refresh 之后再按 false 跑 → 仍是 1 行（refresh 根本救不了这个场景）。
    #   ② 它本身就是写手。`--no-optional-locks` 挡不住显式的 update-index，
    #      留着就是"一边防写回、一边自己写"，还会在 21 棵树共享的仓库里抢 index.lock。
    # 现在取证全程只读：`git()` 统一前置 `--no-optional-locks`。

    # 显式钉住「未跟踪即脏」这一半：`ls-files -v` 看不见未跟踪文件，那半完全靠
    # status 的默认值，而默认值可被任何配置层改掉（4 BOT 的根因）。
    dirty_run = git(["-c", "core.autocrlf=%s" % _eol_pin(root_path),
                     "-c", "status.showUntrackedFiles=normal",
                     # 1 BOT 实攻：三种配置都能让 status 对子模块里的真实改动闭嘴 ——
                     # `diff.ignoreSubmodules=all`、`submodule.<name>.ignore=all`、
                     # 以及提交进仓的 `.gitmodules` 里 `ignore = all`（3 BOT 补齐后两条）。
                     # 只有命令行的 `--ignore-submodules=none` 同时压过这三层，
                     # 所以两层都上：-c 管 diff 家族，命令行开关管 status 自己。
                     "-c", "diff.ignoreSubmodules=none",
                     "status", "--porcelain", "-z", "--untracked-files=all",
                     "--ignore-submodules=none"],
                    cwd=str(root_path))
    if head_run is None or dirty_run is None:
        return {"head": "unknown", "dirty": "", "ok": False, "reason": "git 命令执行失败"}
    if head_run.returncode != 0:
        err = (head_run.stderr or "").lower()
        if ("needed a single revision" in err or "unknown revision" in err
                or "ambiguous argument" in err):
            # 空仓：仓库在、git 也在，只是还没有第一个提交。与"执行失败"是两件事。
            return {"head": "unknown", "dirty": "", "ok": False,
                    "reason": "仓库还没有任何提交（HEAD 不存在）：先 commit 一次，或对交付包说明这一点"}
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "git 命令执行失败：%s" % (head_run.stderr or "").strip()[:160]}
    if dirty_run.returncode != 0:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "git status 执行失败：%s" % (dirty_run.stderr or "").strip()[:160]}
    head = head_run.stdout.strip() or "unknown"

    exists = git(["cat-file", "-e", "%s^{commit}" % head], cwd=str(root_path))
    if exists is None or exists.returncode != 0:
        return {"head": "unknown", "dirty": "", "ok": False,
                "reason": "HEAD %s 在本仓库对象库里不存在（伪 git 或指错了仓库）" % head}

    # 3b) 第二意见：不经过 git 二进制，直接读 .git 算 HEAD 做交叉校验。
    #     伪 git 能答任意 cat-file，但它骗不过裸文件读取（1 BOT 的建议）。
    file_head = _head_from_files(root_path)
    if file_head is None:
        # 4 BOT：reftable 仓库里 `.git/HEAD` 是 `ref: refs/heads/.invalid`、没有 packed-refs，
        # 文件级第二意见读不出来 —— 此时 head 全部来自 git 二进制。
        # 「没校验」必须说出来，否则它看起来和普通仓库一样可信（红线：判不出要说判不出）。
        file_note = "HEAD 未经文件级交叉校验（ref 存储不是 files，或读不到 .git/HEAD）"
    elif not (head.startswith(file_head) or file_head.startswith(head)):
        return {"head": head, "dirty": "", "ok": False,
                "reason": ("HEAD 与直接从 .git 读到的值不一致（git 报 %s，文件里是 %s）："
                           "git 可能被伪造，或读的不是这棵树" % (head, file_head))}
    else:
        file_note = ""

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
            if _sparse_file_present(root_path):
                # 文件写了、开关没开 —— 这是**伪造**的 sparse，不是"合法工作流"
                return {"head": head, "dirty": "", "ok": False,
                        "reason": ("非法 sparse-checkout（文件在、开关没开）：`info/sparse-checkout` 非空，"
                                   "但 `core.sparseCheckout` 不为 true；索引里有 %d 个 skip-worktree 条目"
                                   "（例：%s）—— 这是隐藏改动" % (len(skip), skip[0]))}
            return {"head": head, "dirty": "", "ok": False,
                    "reason": ("索引里有 %d 个 skip-worktree 条目，但没开 sparse-checkout —— "
                               "这是隐藏改动（例：%s）" % (len(skip), skip[0]))}

    # 1 BOT 的 c9b：`.git/config` 里 `status.showUntrackedFiles=no` 就能把脏树报干净。
    # 上面那条 `-c status.showUntrackedFiles=normal` 已经压住它；但排除规则还有别的入口
    # （`core.excludesFile`、`.git/info/exclude`）—— 它们都在工作树**之外**，`git status`
    # 永远不会把它们自己报成脏。这两条不必"打败"（仓库自带 `.gitignore` 是合法的），
    # 只需让被藏起来的东西**显形**：`--ignored=matching` 会把它们逐条列成 `!!`。
    ignored = []
    ignored_run = git(["-c", "status.showUntrackedFiles=normal", "status",
                       "--porcelain", "-z", "--ignored=matching"], cwd=str(root_path))
    if ignored_run is not None and ignored_run.returncode == 0:
        ignored = [entry[3:] for entry in ignored_run.stdout.split("\0")
                   if entry.startswith("!! ")]
    sources = _exclude_sources(root_path)
    # 别按目录猜"是不是仓库自带的 .gitignore"（4 BOT 两次打回）：
    # 根目录没有 .gitignore、规则写在 src/.gitignore 时，猜法会走错分支。
    # 直接问 git：`check-ignore -v` 会给出「规则文件:行号:模式」，根目录/嵌套/
    # excludesFile/includeIf 全覆盖。
    located = _locate_ignore_rules(root_path, ignored)
    legit_repo_ignore = bool(located) and all(not item.startswith("仓库外") for item in located)
    if ignored or sources:
        parts = []
        if ignored:
            parts.append("有 %d 个被排除规则忽略的未跟踪文件（例：%s）" % (len(ignored), ignored[0]))
        if sources:
            parts.append("排除规则来源：%s" % "、".join(sources))
        if located:
            parts.append("规则定位：%s" % "；".join(located))
        elif not sources:
            parts.append("未定位到规则来源（可能来自全局/系统级配置，已被最小环境裁掉，这不等于没有来源）")
        if ignored and not legit_repo_ignore:
            parts.append("若不是你自己设的，说明它们被改过")
        hidden_note = "；".join(parts)
        note = (note + "；" + hidden_note) if note else hidden_note

    # 4 BOT：`??` 与 ` M` 被合并成同一个判决，读者分不出"有人改了源码"和"这里有构建产物"；
    # 而能解释后者的全局 ignore 规则（`core.excludesFile`，很常见的 `~/.gitignore_global`）
    # 恰好被最小环境裁掉了。所以拆两个量：**跟踪改动才进 dirty 判红**，未跟踪只进 note。
    # 这在语义上也更准：未跟踪文件不属于这个提交，它不改变"树 == HEAD"这件事。
    # `-z` 输出的条目是 "XY path"（路径**不加引号、不转义**）：含空格/中文的文件名也能原样读出。
    # 4 BOT：-porcelain 默认会给这类路径加双引号，untracked 字段里连引号一起带出去。
    tracked, untracked = _split_status_z(dirty_run.stdout)
    # 4 BOT ⑤：note 原来把「未跟踪」也拼进来（5 段 `；`、150+ 字符），
    # 「若不是你自己设的，说明它们被改过」会黏在未跟踪那句后面，读起来像在指控它。
    # 现在 note 只讲「被排除规则藏了什么」，未跟踪由 check_all 单独打一行。
    if file_note:
        note = (note + "；" + file_note) if note else file_note

    return {"head": head, "dirty": "\n".join(tracked), "ok": True,
            "reason": "", "note": note, "ignored": ignored,
            "exclude_sources": sources, "untracked": untracked,
            # 4 BOT ④：「第二意见到底跑没跑」要给调用方一个字段，别让它去猜 note 的措辞 ——
            # 否则 check_all 里硬编码的「已用 .git 裸文件交叉校验」会跟 note 互相打脸。
            "crosscheck": "skipped" if file_head is None else "files"}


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
    argv = [exe]
    # 中文文件名不许被转义成八进制（`"\344\275..."`）：2 BOT 黑盒实测，
    # [UNTRACKED] 里客户读不出是哪个文件。core.quotePath=false 是只影响输出的开关。
    argv.extend(["-c", "core.quotePath=false"])
    # 取证不能改被取证对象：`git status` 会顺手刷新 stat 缓存并**写回索引**，
    # 于是「跑一次门禁」就动了那棵树（4 BOT：门禁只取样一次，取样本身是写操作）。
    # `--no-optional-locks` 让这些可选刷新不落盘。
    # 例外不再需要：全模块只发只读命令（status / ls-files / rev-parse / config /
    # sparse-checkout list / cat-file / show-toplevel），没有任何写索引的调用。
    argv.append("--no-optional-locks")
    argv.extend(args)
    return subprocess.run(argv, cwd=cwd, capture_output=True,
                          text=True, timeout=timeout, env=_clean_env())
