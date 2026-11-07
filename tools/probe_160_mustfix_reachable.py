"""1.6.0 验收件（九）：`must-fix` 这一档**可达**，且三批语料的 0 条是"语料级"而非"结构性"。

背景（V2 指出、主管1 在 `ec576c7` 落地）：
静态 must-fix 只有 4 条规则，而它们在三批 91 份语料上命中数全为 0 —— 于是报告里的
「0 条要立刻处理」可能是**结构性不可达**（这一档根本出不来），而不是"这批抓包没有"。
两种含义对客户完全不同，必须能被机器分开。

本件用**受控样本目录** `data/v16-mustfix/`（不进三批语料，加样本会牵动对外数字）断三件事：

  1. 受控样本上**确实产出 must-fix**（若哪天规则退化，这条立刻红）
  2. 每条 must-fix 的 `evidence` 都是它输入文件里的**逐字子串**（E1：证据必须可定位）
  3. **同一规则在三批语料上是 0 条** —— ① 与 ③ 同时成立，才证明"0 条"是语料结论；
     只断 ③ 会被"结构性不可达"骗过（挡得住），只断 ① 则说明不了三批语料

用法：``python tools/probe_160_mustfix_reachable.py``，全过打印 OK，否则以 1 退出。不上门禁。
"""

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0
SAMPLES = "data/v16-mustfix"
CORPORA = ("real", "wire", "wire-tls")


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def report(dataset):
    proc = subprocess.run([PY, "-m", "src.report", dataset, "--format", "json",
                           "--no-timestamp"], cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-400:]
    return json.loads(proc.stdout)


def main():
    print("=== 1.6.0 验收（九）：must-fix 可达性（受控样本 vs 三批语料）===")
    sample_dir = ROOT / SAMPLES
    check(f"前置：受控样本目录存在（{SAMPLES}）", sample_dir.is_dir())

    payload = report(SAMPLES)
    findings = payload.get("findings") or []
    must = [f for f in findings if f.get("verdict") == "must-fix"]
    print(f"    受控样本：{len(findings)} 条 finding，其中 must-fix {len(must)} 条")
    for f in must:
        print(f"      · {f['rule_id']:38s} severity={f.get('severity')}  title={str(f.get('title'))[:36]}")
    check("① 受控样本上确实产出 must-fix（这一档可达）", bool(must), f"0 条 must-fix → 结构性不可达")

    # ①b 覆盖全部静态 must-fix 规则：新增一条规则却没有样本 → 这条立刻红
    sys.path.insert(0, str(ROOT / "src"))
    from actions import ACTIONS
    static_must = sorted(k for k, v in ACTIONS.items() if v.verdict == "must-fix")
    covered = sorted({f["rule_id"] for f in must})
    uncovered = [r for r in static_must if r not in covered]
    print(f"    静态 must-fix 规则 {len(static_must)} 条：{static_must}")
    print(f"    受控样本覆盖 {len(covered)} 条：{covered}")
    check("①b 每条静态 must-fix 规则都有可达样本（否则该档对它结构性不可达）",
          not uncovered, f"无样本：{uncovered}")

    # ② 证据可定位：evidence 必须是输入文件里的逐字子串
    files = {p.name: p for p in sample_dir.rglob("*") if p.is_file()}
    unlocatable = []
    for f in must:
        path = files.get(f.get("input"))
        needle = (f.get("evidence") or "").encode("utf-8")
        if path is None or not needle or needle not in path.read_bytes():
            unlocatable.append((f.get("input"), (f.get("evidence") or "")[:40]))
    check("② 每条 must-fix 的 evidence 都是输入文件里的逐字子串", not unlocatable, str(unlocatable[:3]))

    # ③ 同一规则在三批语料上必须是 0 条
    rule_ids = sorted({f["rule_id"] for f in must})
    corpus_hits = Counter()
    for dataset in CORPORA:
        for f in report(f"data/{dataset}").get("findings") or []:
            if f.get("rule_id") in rule_ids and f.get("verdict") == "must-fix":
                corpus_hits[(dataset, f["rule_id"])] += 1
    check("③ 这些规则在三批语料上 must-fix 必须为 0（「0 条」是语料结论）",
          not corpus_hits, str(dict(corpus_hits)))
    print(f"    ① + ③ 同时成立 ⇒ 「0 条要立刻处理」= 本批 91 份语料没出现该形态，"
          f"不是这一档出不来（可达规则：{rule_ids}）")

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：must-fix 档可达，且三批语料的 0 条是语料级结论")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")
    raise SystemExit(_rc)
