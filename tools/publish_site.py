"""发布站点：把 `docs/site/` 原样推到静态托管，**不在发布时手改内容**。

为什么要有这个脚本（3BOT 的观察）：

    线上 `<a href="mailto:gzx…@outlook.com">`
    仓库 `<a href="mailto:你的邮箱@example.com">`

两边不一致，是因为"发布"这一步是**手工替换**。手工替换必然漂移：从仓库重发就换回占位符，
把线上版提交进仓库就把个人邮箱写进新历史。**发布动作必须可复现，否则它就不是流程，是一次性操作。**

用法：

    python tools/publish_site.py                     # 只检查：站点副本是否与 docs/ 逐字节相同、数字是否一致
    python tools/publish_site.py --sync              # 先把 docs/ 的对外件同步进 docs/site/，再检查
    python tools/publish_site.py --out /path/to/repo # 复制三个文件进去（不替换任何内容）

发布件里**不存在**需要替换的占位符：联系方式指向 GitHub 主页，不写个人邮箱。
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCS = PROJECT_ROOT / "docs"
SITE = DOCS / "site"
# 站点对外提供三个文件，`--out` 必须把**三个**都推过去。
# 原来只有两个，`样例交付件.html` 永远停在第一次手工放进去的版本——
# 脚本 rc=0、日志正常，只是少拷一个文件，客户看到的是旧口径的交付件。
FILES = ("index.html", "样例交付件.html", "样例交付件.pdf")
# 哪两个是「源在 docs/、站内是副本」：发布前必须逐字节相同（sha256），
# 不能靠"我拷过了"。文件存在 ≠ 文件是新的。
SYNCED = ("样例交付件.html", "样例交付件.pdf")
# 发布件里**不允许**出现的东西：个人邮箱、未遮罩的凭据值
EMAIL = re.compile(r"[\w.\-+]+@[\w\-]+\.[\w.\-]+")
SECRET = re.compile(r"(?:Set-Cookie|Cookie|Authorization)\s*:\s*[\w.\-\[\]]+=([^;\s<`|]{6,})", re.I)

# 对外产物的出处行：工具版本 / 规则集 / 提交 sha（可带 +dirty）。
PROVENANCE = re.compile(
    r"工具版本：(\d+\.\d+\.\d+)（规则集 (\d{4}\.\d{2})，提交 ([0-9a-f]{7,40})(\+dirty)?）")
# 「同一批」= (产物性质, 产物自己声明的「输入：N 项」)。两个坑都写在这里，免得下一轮被读成"守卫太严"：
#   1) 不按"都在 docs/ 下"分组：`样例报告.md` 是 25 份全量、`样例交付件.html` 是 2 份样例，
#      不同范围出处行不同是**正常**的；硬比会长期假红，假红到最后一定被人关掉。
#   2) **同批 ≠ 同命令**：`样例报告-含第三方.md` 也是「输入：25 项」，但生成命令带
#      `--third-party data/external/agree_example.json`。只按输入数分组时，两份 25 项产物
#      只要有一份重出，守卫就报"不一致"——而那个不一致是**对的**（命令不同）。
#      所以分组键必须带产物性质。性质手写不猜：从内容反推"是否带第三方"是脆的。
BATCH = re.compile(r"输入：(\d+) 项")
PROVENANCE_FILES = (
    (DOCS / "样例报告.md", "全量"),
    (DOCS / "样例报告-含第三方.md", "全量+第三方"),   # 带 --third-party：与上面**不同组**
    (DOCS / "样例交付件.html", "样例"),
    (SITE / "样例交付件.html", "样例"),               # 站点副本必须与源同组，否则"副本被单独重出"会漏
)


def _tool_versions() -> tuple[str, str]:
    """从 src/version.py 取 (工具版本, 规则集版本)。不 import：避免 tools/ 触发 src 副作用。"""
    text = (PROJECT_ROOT / "src" / "version.py").read_text(encoding="utf-8")
    ver = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.M)
    rs = re.search(r'^RULESET_VERSION\s*=\s*"([^"]+)"', text, re.M)
    return (ver.group(1) if ver else ""), (rs.group(1) if rs else "")


def _provenance_problems() -> list[str]:
    """对外产物出处行三条判据：一致性（同性质 + 同输入数）/ 不许 +dirty / 版本等于 src/version.py。"""
    problems: list[str] = []
    want_ver, want_rs = _tool_versions()
    if not want_ver:
        return ["读不到 src/version.py 的 __version__：出处判据无法判定"]

    rows = []          # (path, kind, batch, line, ver, rs, sha, dirty)
    for path, kind in PROVENANCE_FILES:
        if not path.exists():
            problems.append(f"缺少对外产物：{path.relative_to(PROJECT_ROOT).as_posix()}")
            continue
        text = path.read_text(encoding="utf-8")
        m = PROVENANCE.search(text)
        if not m:
            problems.append(f"{path.name} 找不到出处行（工具版本/规则集/提交）——对外件必须有出处")
            continue
        batch = BATCH.search(text)
        rows.append((path, kind, batch.group(1) if batch else "?",
                     m.group(0), m.group(1), m.group(2), m.group(3), bool(m.group(4))))

    # ① 不许带 +dirty：它把"为出样例改了仓库文件"与"有人正在改 src/"压成同一个词，读的人无法分辨。
    #    修法：干净 worktree 生成 → 拷回 → 提交（不能用 git archive：没有 .git，
    #    出处会退化成 not-a-git-worktree，等于没有出处）。
    for row in rows:
        if row[7]:
            problems.append(f"{row[0].name} 出处行带 +dirty（对外件必须由干净检出生成）")

    # ② 版本号必须等于 src/version.py
    for path, _kind, _batch, _line, ver, rs, _sha, _dirty in rows:
        if ver != want_ver:
            problems.append(f"{path.name} 工具版本 {ver} ≠ src/version.py 的 {want_ver}（产物过期）")
        if rs != want_rs:
            problems.append(f"{path.name} 规则集 {rs} ≠ src/version.py 的 {want_rs}")

    # ③ 同组（同性质 + 同输入数）内出处行必须逐字相同
    groups: dict[tuple[str, str], list] = {}
    for row in rows:
        groups.setdefault((row[1], row[2]), []).append(row)
    for (kind, batch), items in sorted(groups.items()):
        lines = {it[3] for it in items}
        if len(lines) > 1:
            detail = "；".join(f"{it[0].name}={it[3]}" for it in sorted(items, key=lambda x: x[0].name))
            problems.append(f"同一批（{kind} / 输入 {batch} 项）出处行不一致：{detail}")

    # ④ 出处行不得落后于 src/ 与 data/ 的现状
    problems.extend(_provenance_staleness(rows))
    return problems


def _git_short_head() -> str:
    """当前 HEAD 短 sha（走项目自己的 git 定位；PATH 上的 git 会 PermissionError）。"""
    sys.path.insert(0, str(PROJECT_ROOT / "src"))
    from gitinfo import git as _git          # noqa: PLC0415  （延迟导入：tools 不该在 import 期触发 src）
    proc = _git(["rev-parse", "--short", "HEAD"], cwd=str(PROJECT_ROOT))
    if proc is None or proc.returncode != 0:
        return "unknown"
    return (proc.stdout or "").strip() or "unknown"


def _changed_since(sha: str) -> list[str] | None:
    """`sha..HEAD` 之间 src/ 与 data/ 变过的文件；判不出返回 None（不许当成"没变"）。"""
    sys.path.insert(0, str(PROJECT_ROOT / "src"))
    from gitinfo import git as _git          # noqa: PLC0415
    proc = _git(["diff", "--name-only", f"{sha}..HEAD", "--", "src", "data"],
                cwd=str(PROJECT_ROOT))
    if proc is None or proc.returncode != 0:
        return None
    return [line for line in (proc.stdout or "").splitlines() if line.strip()]


def _provenance_staleness(rows) -> list[str]:
    """出处行之后 src/ 或 data/ 是否又变过（变了说明产物反映的不是当前代码/语料）。

    为什么是"这两处有没有变"而不是"sha 必须等于 HEAD"：
    产物生成之后**只改文档**是正常的（README、基线、PROTOCOL 都不会影响产物内容）。
    若要求 sha == HEAD，则每次提交文档都要重出四份产物，否则门禁永远红——
    **永远红的守卫最后一定被人关掉**，那就等于没写。

    为什么包含 `data/`：语料变了产物内容也会变（条数、指纹），只盯 `src/` 会漏。

    2026-11-06 实测这个洞：产物写 `提交 87107f9`，HEAD 已到 `8eb8680`／`195daa4`
    （`src/analyzer.py` 改过），而本条门禁 9/9 全绿——不一致靠人眼看出来。
    """
    problems: list[str] = []
    head = None
    cache: dict[str, list[str] | None] = {}
    for path, _kind, _batch, _line, _ver, _rs, sha, _dirty in rows:
        if sha not in cache:
            cache[sha] = _changed_since(sha)
        changed = cache[sha]
        if changed is None:
            problems.append(
                f"{path.name} 判不出出处是否落后（`git diff {sha}..HEAD -- src data` 失败）")
            continue
        if not changed:
            continue
        if head is None:
            head = _git_short_head()
        shown = "、".join(changed[:4]) + ("…" if len(changed) > 4 else "")
        problems.append(
            f"{path.name} 出处停在 {sha}，但之后 src/ 或 data/ 改了 {len(changed)} 个文件"
            f"（{shown}）→ 产物必须按当前 HEAD {head} 重出")
    return problems


def _digest(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sync_problems() -> list[str]:
    """站点副本与 docs/ 下的源必须逐字节相同。

    复制型发布最阴的失败形态：脚本跑成功、退出码 0、日志正常，只是少拷/没拷，
    于是站点上那份永远停在旧版本（真实发生过：站点 HTML 写着"1 条要立刻处理"，
    而实际是 0 条）。判据只能是 sha256 相等，不能看 mtime、更不能看 rc。
    """
    problems = []
    for name in SYNCED:
        source = DOCS / name
        copy = SITE / name
        if not source.exists():
            problems.append(f"缺少源文件 docs/{name}")
            continue
        if not copy.exists():
            problems.append(f"站点缺少 {name}（先跑 --sync）")
            continue
        if _digest(source) != _digest(copy):
            problems.append(f"站点副本 {name} 与 docs/{name} 不一致（先跑 --sync 再发布）")
    return problems


def sync() -> int:
    """把 docs/ 下的对外件同步进 docs/site/（发布前的固定动作）。"""
    for name in SYNCED:
        source = DOCS / name
        if not source.exists():
            print(f"错误：缺少源文件 docs/{name}", file=sys.stderr)
            return 2
        shutil.copy2(source, SITE / name)
        print(f"已同步 docs/{name} → docs/site/{name}")
    return 0


def check() -> list[str]:
    problems = []
    index = SITE / "index.html"
    if not index.exists():
        return ["缺少 docs/site/index.html"]
    text = index.read_text(encoding="utf-8")

    for mail in EMAIL.findall(text):
        if not mail.endswith("example.com"):
            problems.append(f"index.html 里出现真实邮箱：{mail}（发布件别写个人邮箱，用主页或别名）")

    for value in SECRET.findall(text):
        if value.upper().startswith("REDACTED") or set(value) <= set(".<>*xX"):
            continue
        problems.append(f"index.html 里出现未遮罩的凭据值：{value[:8]}…")

    problems.extend(_sync_problems())
    problems.extend(_provenance_problems())

    if "本样例" in text:
        match = re.search(r"本样例 (\d+) 页", text)
        pdf = SITE / "样例交付件.pdf"
        if not match:
            problems.append("index.html 写了样例页数但没给数字")
        elif pdf.exists():
            data = pdf.read_bytes()
            pages = data.count(b"/Type /Page") - data.count(b"/Type /Pages")
            if int(match.group(1)) != pages:
                problems.append(f"页面声明 {match.group(1)} 页，PDF 实际 {pages} 页")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="publish_site", description="发布站点（可复现，不手改内容）")
    parser.add_argument("--out", help="目标目录（通常是站点仓库的工作副本）")
    parser.add_argument("--sync", action="store_true",
                        help="先把 docs/ 下的对外件同步进 docs/site/，再检查")
    args = parser.parse_args(argv)

    if args.sync:
        rc = sync()
        if rc:
            return rc

    problems = check()
    if problems:
        for line in problems:
            print(f"错误：{line}", file=sys.stderr)
        return 2
    print("检查通过：无真实邮箱、无未遮罩凭据、页数与 PDF 一致、站点副本与源逐字节相同")

    if not args.out:
        return 0

    target = Path(args.out)
    target.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copy2(SITE / name, target / name)
        print(f"已复制 {name} → {target}")
    print("下一步：cd 到目标目录 → git add -A → commit → push")
    return 0


if __name__ == "__main__":                      # pragma: no cover
    raise SystemExit(main())

# --- 门禁自注册：写在这里就等于接进 tools/check_all.py，不需要有人记得登记 ---
GATE_LABEL = "发布件一致性"
GATE_ARGS = ()
GATE_ORDER = 5
