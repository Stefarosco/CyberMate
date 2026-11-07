"""1.6.0 P0-1 验收件（三）：`must-fix` 两维规则在**真实语料**上的守卫。

为什么单独一件：前两件验的是文案（`probe_160_coop.py` / `probe_160_p01_cookies.py`），
而两维规则真正的风险是 —— **它没有守卫**：

    两维规则 → 决定 verdict → verdict 进散文/JSON → 不进退出码 → 不进任何断言

`exit_code()`（`src/report.py:2165`）只读 `item.ok` 与 `finding.severity`，**verdict 一个字都不看**。
所以「谁把 `missing-secure` 改回 `must-fix`」或「两维规则写错」，CI 全程绿、没有任何断言会红。

本件把 verdict 分布钉死在三批真实语料上：

    语料        total   must-fix   should-fix
    real          190      0           90        （现 11 / 79；22 条降档 = 11 条搬家）
    wire          418      0          211        （现  8 / 203）
    wire-tls      141      0           76        （现  3 /  73）

**必须同时断 should 的增量**：只断 `must==0` 时，"把这 22 条删掉"也能通过 —— 那是最坏的通过。
算式：`90 − 79 = 11`（= real 的 8 + 3）、`211 − 203 = 8`、`76 − 73 = 3`，合计 `11 + 8 + 3 = 22`。

**边界：语料一改，本件会假红** —— 这 14 条是绝对值，钉在当前三批语料上。届时先分清是哪一种，
三种处置完全不同，混在一起就会把"规则回归"当成"语料漂移"放过去：

    · 语料变了（加/删报文）        → 重算目标值，断言不动
    · 命中口径变了（规则改了）      → 断言不动，改后数字必须重新评审
    · 档位规则变了（两维规则本身）  → 目标值按新规则重推，并把算式写进本 docstring

用法：``python tools/probe_160_p01_verdicts.py``，全过打印 OK，否则以 1 退出。
不注册进门禁：它要起 3 次报告子进程（跑整批语料），属验收件。
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0          # 断言总数（分母）：换版本时分母会变，必须自打印

# 目标状态（两维规则落地 + 1.6.0 P0-2 统计类降档后）
# P0-2（2026-11-05）后 should-fix 再降：real 90→84、wire 211→210、wire-tls 76→75。
# 算式（现算，不估）：
#   real     −6 = 统计类 httponly 6 条（`_ga` 2 + `kndctr_` 2 + `_zap` 2）→ optional
#   wire     −1 = `_ga` 1
#   wire-tls −1 = `_ga` 1
# 同期 CSRF 类 3 条（`_xsrf` 2 + `__Host-js_csrf` 1）**不计入**这 6 条：它们原本就走
# ignore（IGNORE_REASONS["cookie.missing-httponly"] 就是给这批写的），降 severity 不改档位。
# total 仍是 190 / 418 / 141：只改档位与文案，不增删 finding。
TARGET = {
    "real":     {"total": 190, "must-fix": 0, "should-fix": 84,
                 "rules": {"cookie.missing-secure": (0, 12),
                           "request.sensitive-param-in-url": (0, 3)}},
    "wire":     {"total": 418, "must-fix": 0, "should-fix": 210,
                 "rules": {"cookie.missing-secure": (0, 9)}},
    "wire-tls": {"total": 141, "must-fix": 0, "should-fix": 75,
                 "rules": {"cookie.missing-secure": (0, 4)}},
}
VERDICTS = ("must-fix", "should-fix", "optional", "ignore")


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def payload_of(dataset):
    out = Path(tempfile.mkdtemp()) / "r.json"
    proc = subprocess.run([PY, "-m", "src.report", f"data/{dataset}",
                           "--format", "json", "--no-timestamp", "-o", str(out)],
                          cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-600:]
    return json.loads(out.read_text(encoding="utf-8"))


def tally(findings):
    counts = {v: 0 for v in VERDICTS}
    for f in findings:
        v = f.get("verdict")
        counts[v] = counts.get(v, 0) + 1
    return counts


def one_dataset(name):
    want = TARGET[name]
    payload = payload_of(name)
    findings = payload.get("findings") or []
    counts = tally(findings)

    check(f"{name} · 前置：语料真被读到（inputs>0）",
          (payload.get("failed", 0) == 0) and bool(findings),
          f"failed={payload.get('failed', 0)} findings={len(findings)}")

    # 1) 总数不变 —— 防"把 22 条删掉"这种通过
    check(f"{name} · 总数不变（{want['total']}）",
          len(findings) == want["total"], f"实际 {len(findings)}")

    # 2) 分桶守恒 —— 防某处漏记
    check(f"{name} · 四桶相加 == 总数",
          sum(counts.values()) == len(findings),
          f"{'+'.join(str(counts[v]) for v in VERDICTS)} = {sum(counts.values())}")

    # 3) must-fix 归零
    check(f"{name} · must-fix == 0（两维规则生效）",
          counts["must-fix"] == 0, f"实际 {counts['must-fix']}")

    # 4) should-fix 接住增量（不是消失、不是变 optional）
    check(f"{name} · should-fix == {want['should-fix']}（接住降档的条数）",
          counts["should-fix"] == want["should-fix"], f"实际 {counts['should-fix']}")

    # 5) 逐规则：两条受影响规则的 (must, should) 钉死
    for rule_id, (want_must, want_should) in want["rules"].items():
        rows = [f for f in findings if f.get("rule_id") == rule_id]
        rc = tally(rows)
        check(f"{name} · {rule_id} must-fix == {want_must}",
              rc["must-fix"] == want_must, f"实际 {rc['must-fix']}（共 {len(rows)} 条）")
        check(f"{name} · {rule_id} should-fix == {want_should}（条数不许少）",
              rc["should-fix"] == want_should,
              f"实际 {rc['should-fix']}（共 {len(rows)} 条）")
    print()


def main():
    print("=== 1.6.0 P0-1 验收（三）：两维规则在真实语料上的 verdict 守卫 ===")
    for name in TARGET:
        one_dataset(name)

    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        print()
        print("注：本件在 P0-1 落地前**必然红**（当前 must-fix 为 11/8/3）。")
        print("    红 = 修复目标；绿 = 两维规则生效且没有靠删条数过关。")
        return 1
    print("OK：三批语料的 verdict 分布符合两维规则")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")   # 自报退出码：`python x.py | tail` 拿到的是 tail 的 rc
    raise SystemExit(_rc)
