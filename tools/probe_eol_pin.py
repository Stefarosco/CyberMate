"""探针：`_eol_pin` 到底管不管用？—— 一次跑出全部形态，避免"各自搭一半现场"。

背景：同一个现象出现过两个相反结论（1 BOT 说 pin 是惰性的、refresh 才管用；
主管在隔离仓里得到 pin=true → 0 行、refresh 后仍 1 行）。差一点就让"谁对"变成口才问题。
判据必须能**原样复跑**：任何人跑这一份，输出应当逐字相同（除路径与版本号）。

用法：
    python tools/probe_eol_pin.py            # 打印全部形态
    python tools/probe_eol_pin.py --json     # 机器可读

它只碰系统临时目录，不碰本仓库。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# 不许用裸 "git"：本机 PATH 上的 /mingw64/bin/git 会间歇 Permission denied，
# 探针就会随环境红/绿（1 BOT 实测：裸 git → PermissionError [WinError 5]）。
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import gitinfo  # noqa: E402

_GIT_BIN = gitinfo.git_bin()
if _GIT_BIN is None:
    print("本机找不到能跑的 git：这份探针判不出（不是通过）", file=sys.stderr)
    raise SystemExit(3)
GIT = [_GIT_BIN, "-c", "user.name=probe", "-c", "user.email=probe@example.com"]


def run(args, cwd):
    proc = subprocess.run(GIT + list(args), cwd=str(cwd), capture_output=True, text=True)
    return proc.returncode, (proc.stdout or ""), (proc.stderr or "")


def build(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir()
    run(["init", "-q", "-b", "main", "."], repo)
    # blob 是 LF；随后用 autocrlf=true 检出 → 工作区 CRLF，索引 LF（本机真实形态）
    (repo / "a.txt").write_bytes(b"line1\nline2\n")
    run(["add", "a.txt"], repo)
    run(["commit", "-qm", "init"], repo)
    (repo / "a.txt").unlink()
    run(["-c", "core.autocrlf=true", "checkout", "--", "a.txt"], repo)
    return repo


def status_lines(repo, autocrlf, no_locks):
    args = ["-c", "core.autocrlf=%s" % autocrlf]
    if no_locks:
        args.append("--no-optional-locks")
    args += ["status", "--porcelain"]
    rc, out, _ = run(args, repo)
    return rc, [line for line in out.splitlines() if line.strip()]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="cybermate-eol-pin-"))
    try:
        repo = build(tmp)
        _, version, _ = run(["--version"], repo)
        _, eol, _ = run(["ls-files", "--eol"], repo)
        crlf_on_disk = b"\r\n" in (repo / "a.txt").read_bytes()

        matrix = {}
        for no_locks in (False, True):
            for autocrlf in ("false", "true"):
                rc, lines = status_lines(repo, autocrlf, no_locks)
                matrix["autocrlf=%s,no_locks=%s" % (autocrlf, no_locks)] = {
                    "rc": rc, "lines": lines, "dirty": bool(lines)}

        # refresh 之后再看一次（这是 1 BOT 认为"真正修掉"的那一步）
        run(["update-index", "--refresh"], repo)
        rc, after_refresh = status_lines(repo, "false", True)
        refresh_state = {"rc": rc, "lines": after_refresh, "dirty": bool(after_refresh)}

        payload = {
            "git": version.strip(),
            "worktree_has_crlf": crlf_on_disk,
            "ls_files_eol": [line for line in eol.splitlines() if line.strip()],
            "status_matrix": matrix,
            "after_update_index_refresh": refresh_state,
            "verdict": {
                "pin_true_clears_false_dirty":
                    not matrix["autocrlf=true,no_locks=False"]["dirty"],
                "refresh_clears_false_dirty":
                    not refresh_state["dirty"],
            },
        }

        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0

        print("git:", payload["git"])
        print("工作区行尾是 CRLF:", payload["worktree_has_crlf"])
        print("ls-files --eol:")
        for line in payload["ls_files_eol"]:
            print("   ", line)
        print("\nstatus --porcelain 矩阵（dirty=True 表示把干净树报成脏）:")
        for key, row in matrix.items():
            print("   %-28s rc=%d  dirty=%-5s %s" % (key, row["rc"], row["dirty"], row["lines"][:2]))
        print("\nupdate-index --refresh 之后（autocrlf=false + --no-optional-locks）:")
        print("   rc=%d dirty=%-5s %s" % (refresh_state["rc"], refresh_state["dirty"],
                                          refresh_state["lines"][:2]))
        print("\n判据：")
        print("   pin=true 能清掉假脏        :", payload["verdict"]["pin_true_clears_false_dirty"])
        print("   refresh 能清掉假脏         :", payload["verdict"]["refresh_clears_false_dirty"])
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
