"""变异剧本的公共件：**改坏一格 → 判据必须红**。

三条纪律都写进这里，省得每个剧本各踩一遍：

1. **替换必须被证明真的发生**：`assert old in text` + `assert new != old` + 打印长度差。
   （踩过：正则没匹配上、字符串已在上一轮被改过，两次都是"脚本绿了但什么都没变"。）
2. **复原必须逐字节**：先记 `sha256`，改完再 `git checkout --`，最后核对 `sha` 一致。
   不复原的变异留在树里，下一个人会把它当真实行为。
3. **只跑判据，不改生产代码的下游**：变异只活在这一个函数调用期间；每个剧本跑完
   树必须回到锚上（`git status --porcelain <文件>` 为空）。

剧本的判定口径统一为「**新增红**」：以基线的红名单为准，变异后必须冒出**基线里没有的**
红条目（且能对上预期关键字）。这样即使修复还没落地（基线本来就红），剧本仍然可判。
"""

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAIL_LINE = re.compile(r"^\[FAIL\] (.+?)(?:\s+｜.*)?$")


def git_bin():
    sys.path.insert(0, str(ROOT / "src"))
    from gitinfo import git_bin as _gb
    return _gb()


def sha16(path):
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()[:16]


def run_probe(relpath):
    """跑一件判据，返回 (rc, 红名单 set, 末行)。"""
    proc = subprocess.run([PY, relpath], cwd=str(ROOT), capture_output=True, text=True)
    reds = set()
    for line in (proc.stdout or "").splitlines():
        m = FAIL_LINE.match(line.strip())
        if m:
            reds.add(m.group(1))
    tail = (proc.stdout or "").strip().splitlines()[-1] if proc.stdout else ""
    return proc.returncode, reds, tail


def run_cmd(args, timeout=300):
    proc = subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def apply_patch(relpath, old, new, label, occurrence=1):
    """把 relpath 里的 old 换成 new，返回 (备份文本, 备份字节)。做不到就抛。"""
    path = ROOT / relpath
    raw = path.read_bytes()
    before = path.read_text(encoding="utf-8")
    if old not in before:
        raise AssertionError(f"[{label}] 变异点没找到（文件已变？）：{old[:70]!r}")
    hits = before.count(old)
    if hits < occurrence:
        raise AssertionError(f"[{label}] 变异点只有 {hits} 处，要第 {occurrence} 处")
    parts = before.split(old)
    after = old.join(parts[:occurrence]) + new + old.join(parts[occurrence:])
    if after == before:
        raise AssertionError(f"[{label}] 替换后内容未变")
    print(f"    变异点命中 {hits} 处，改第 {occurrence} 处")
    if after == before:
        raise AssertionError(f"[{label}] 替换没生效（old==new？）")
    path.write_text(after, encoding="utf-8")
    delta = len(after) - len(before)
    print(f"    变异已落地：{relpath} 长度 {len(before)} → {len(after)}（{delta:+d} 字符）")
    return before, raw


def restore(relpath, backup, label):
    """先 git checkout 复原，再**按字节**核对（read_text 会把 CRLF 折成 LF，sha 必然不等）。"""
    text, raw = backup if isinstance(backup, tuple) else (backup, backup.encode("utf-8"))
    expect = hashlib.sha256(raw).hexdigest()[:16]
    rc, _, _ = run_cmd([git_bin(), "checkout", "--", relpath])
    if rc != 0:
        (ROOT / relpath).write_bytes(raw)
    got = sha16(relpath)
    ok = got == expect
    print(f"    复原：{relpath} sha={got}（应={expect}）{'✓' if ok else ' ✗ 不一致！'}")
    dirty = run_cmd([git_bin(), "status", "--porcelain", relpath])[1]
    if dirty:
        print(f"    ✗ 复原后仍脏：{dirty}")
    return ok and not dirty


def verdict(label, baseline, mutated, must_have):
    """变异后的红必须包含基线没有的条目，且其中至少一条命中预期关键字。"""
    new = mutated - baseline
    hit = [n for n in new if any(k in n for k in must_have)]
    ok = bool(hit)
    print(f"    {'✓ 有牙' if ok else '✗ 空过'}：新增红 {len(new)} 条"
          + (f"，命中预期 {len(hit)} 条" if ok else f"，无一条命中 {must_have}"))
    for name in sorted(new)[:6]:
        print(f"        + {name[:96]}")
    return ok


def skip(reason, rc=0):
    print(f"    SKIP：{reason}")
    return rc
