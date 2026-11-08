"""比较两份 CyberMate JSON 报告，给出**按 rule_id 的**增量，而不是只比总数。

为什么要有这个脚本
------------------

2026-11-07 现场：`docs/2.5-真实样本.md` 上并排写着

    2.5.2 = 137 条（24 份口径）    1.6 规则集现跑 = 190 条（25 份口径）

读者自然会减出「+53 条」，然后顺口解释成「新规则多命中 53 条」。
**这是两个错误叠在一起**：

    ① 分母不同（24 份 vs 25 份），差值里混着"多一份样本"的贡献；
    ② 即使分母相同，"总数 +53" 也不等于"某条规则 +53"——
       severity 分布同时变了（137 = 0/20/86/31 → 190 = 0/23/91/76），
       做归因需要 rule_id 级的差集。

这份脚本就是补上 ②：把两次运行的 `findings[]` 按 `rule_id` 聚合后相减。
分母不一致时它**不会**替你消掉 ①，只在顶部打一条显式警告。

用法
----

    python tools/compare_reports.py 旧.json 新.json
    python tools/compare_reports.py 旧.json 新.json --top 15
    python tools/compare_reports.py 旧.json 新.json --json

退出码：0 = 比较完成（不管有没有差异）；2 = 文件或格式问题。
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

SEVERITIES = ("high", "medium", "low", "info")


def load(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        print(f"错误：文件不存在：{path}", file=sys.stderr)
        raise SystemExit(2)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"错误：{path} 不是合法 JSON（{exc}）", file=sys.stderr)
        raise SystemExit(2)
    if "findings" not in data or "summary" not in data:
        print(f"错误：{path} 不像 CyberMate 报告（缺 findings/summary）", file=sys.stderr)
        raise SystemExit(2)
    return data


def rule_hits(report: dict) -> collections.Counter:
    return collections.Counter(f.get("rule_id", "?") for f in report["findings"])


def sev_counts(report: dict) -> collections.Counter:
    return collections.Counter(f.get("severity", "?") for f in report["findings"])


def coverage_counts(report: dict) -> collections.Counter:
    c: collections.Counter = collections.Counter()
    for i in report.get("inputs", []):
        c.update((i.get("coverage") or {}).values())
    return c


def meta_of(report: dict, key: str, default: str = "?") -> str:
    return str((report.get("meta") or {}).get(key, default))


def compare(old: dict, new: dict, top: int | None) -> dict:
    o_hits, n_hits = rule_hits(old), rule_hits(new)
    all_rules = sorted(set(o_hits) | set(n_hits))
    rows = []
    for r in all_rules:
        a, b = o_hits.get(r, 0), n_hits.get(r, 0)
        if a == b:
            continue
        rows.append({"rule_id": r, "old": a, "new": b, "delta": b - a})
    rows.sort(key=lambda x: (-abs(x["delta"]), x["rule_id"]))
    if top:
        rows = rows[:top]

    o_sev, n_sev = sev_counts(old), sev_counts(new)
    o_cov, n_cov = coverage_counts(old), coverage_counts(new)

    o_in = (old.get("summary") or {}).get("inputs", 0)
    n_in = (new.get("summary") or {}).get("inputs", 0)
    same_corpus = o_in == n_in

    return {
        "old": {"path": None, "version": meta_of(old, "version"), "ruleset": meta_of(old, "ruleset_version"),
                "commit": meta_of(old, "commit"), "inputs": o_in, "findings": len(old["findings"])},
        "new": {"path": None, "version": meta_of(new, "version"), "ruleset": meta_of(new, "ruleset_version"),
                "commit": meta_of(new, "commit"), "inputs": n_in, "findings": len(new["findings"])},
        "same_corpus": same_corpus,
        "total_delta": len(new["findings"]) - len(old["findings"]),
        "severity": [{"severity": s, "old": o_sev.get(s, 0), "new": n_sev.get(s, 0),
                      "delta": n_sev.get(s, 0) - o_sev.get(s, 0)} for s in SEVERITIES],
        "coverage": [{"state": s, "old": o_cov.get(s, 0), "new": n_cov.get(s, 0),
                      "delta": n_cov.get(s, 0) - o_cov.get(s, 0)}
                     for s in sorted(set(o_cov) | set(n_cov))],
        "rules": rows,
        "rules_changed": len([r for r in all_rules if o_hits.get(r, 0) != n_hits.get(r, 0)]),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="compare_reports", description=__doc__.splitlines()[0])
    ap.add_argument("old", help="旧报告 JSON")
    ap.add_argument("new", help="新报告 JSON")
    ap.add_argument("--top", type=int, default=None, help="只显示变化最大的前 N 条规则")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    args = ap.parse_args(argv)

    old, new = load(args.old), load(args.new)
    r = compare(old, new, args.top)
    r["old"]["path"], r["new"]["path"] = args.old, args.new

    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    o, n = r["old"], r["new"]
    print(f"  旧：{o['path']}")
    print(f"      {o['version']} / 规则集 {o['ruleset']} / 提交 {o['commit']} ｜ 输入 {o['inputs']} 份 ｜ {o['findings']} 条")
    print(f"  新：{n['path']}")
    print(f"      {n['version']} / 规则集 {n['ruleset']} / 提交 {n['commit']} ｜ 输入 {n['inputs']} 份 ｜ {n['findings']} 条")
    print()

    if not r["same_corpus"]:
        print(f"  ⚠ 分母不同（{o['inputs']} 份 → {n['inputs']} 份）：下面的差值里混着"
              f"「样本集变化」的贡献，**不能直接归因于规则或代码变化**。")
        print(f"    要归因，请先用同一语料各跑一次再比。")
        print()

    print(f"  总条数：{o['findings']} → {n['findings']}（{r['total_delta']:+d}）")
    print()
    print("  severity 分布：")
    for row in r["severity"]:
        mark = "  " if row["delta"] == 0 else ("▲" if row["delta"] > 0 else "▼")
        print(f"    {mark} {row['severity']:<7} {row['old']:>4} → {row['new']:>4}  ({row['delta']:+d})")
    print()
    if r["coverage"]:
        print("  coverage 态分布：")
        for row in r["coverage"]:
            mark = "  " if row["delta"] == 0 else ("▲" if row["delta"] > 0 else "▼")
            print(f"    {mark} {row['state']:<15} {row['old']:>5} → {row['new']:>5}  ({row['delta']:+d})")
        print()

    print(f"  按 rule_id 的变化（共 {r['rules_changed']} 条规则命中数变了）：")
    if not r["rules"]:
        print("    （无）")
    for row in r["rules"]:
        print(f"    {row['delta']:+4d}  {row['rule_id']:<42} {row['old']:>4} → {row['new']:>4}")
    if args.top and r["rules_changed"] > len(r["rules"]):
        print(f"    … 另有 {r['rules_changed'] - len(r['rules'])} 条未显示（--top 限制）")

    print()
    print("  注：rule_id 级差集只是「哪条规则的命中数变了」，不解释**为什么**变；"
          "判据变化与样本变化的区分仍要看两次运行的输入清单。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
