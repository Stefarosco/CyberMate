#!/usr/bin/env python3
"""结论与聚合的独立核算（不复用 src 内部逻辑，只看 JSON + 渲染文本）。

盯三件事（对应 3.0-B.5 / 3.0-B.7-C）：

  A 聚合行   `verdicts` 之和 == count，且覆盖该规则在 findings 里的全部档位
  B 混档渲染 混档行必须在正文里逐档出现（条数也要出现）
  C 结论句   五个数必须由 verdict 现算，且 `有空再修 + 可选加固 == optional 总数`

用法：
  python tools/check_totals.py data/real
  python tools/check_totals.py data/real --json out.json --md out.md
"""

import argparse
import collections
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SECTIONS = ("现在就要动手", "可选加固", "有空再修", "可以忽略")


def render(target, outdir):
    md = Path(outdir) / "r.md"
    js = Path(outdir) / "r.json"
    subprocess.run([sys.executable, "-m", "src.report", target,
                    "--no-timestamp", "-o", str(md)], check=True, capture_output=True)
    subprocess.run([sys.executable, "-m", "src.report", target,
                    "--no-timestamp", "--format", "json", "-o", str(js)],
                   check=True, capture_output=True)
    return md.read_text(encoding="utf-8"), json.loads(js.read_text(encoding="utf-8"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--json")
    ap.add_argument("--md")
    args = ap.parse_args()

    if args.md and args.json:
        md = Path(args.md).read_text(encoding="utf-8")
        payload = json.loads(Path(args.json).read_text(encoding="utf-8"))
    else:
        with tempfile.TemporaryDirectory() as td:
            md, payload = render(args.target, td)

    fails, notes = [], []
    findings = payload["findings"]
    by_rule = collections.defaultdict(collections.Counter)
    for f in findings:
        by_rule[f["rule_id"]][f["verdict"]] += 1
    total = payload["summary"]["findings"]

    # ---- A 聚合行 ----
    rows = list(payload.get("top_actions") or [])
    aggs = (payload.get("aggregates") or {})
    for item in aggs.get("items", []) if isinstance(aggs, dict) else []:
        rows.append(item)

    seen = 0
    for row in rows:
        rule, cnt = row.get("rule_id"), row.get("count")
        if rule not in by_rule:
            continue
        seen += 1
        vs = row.get("verdicts")
        if vs is None:
            fails.append(f"A：{rule} 没有 verdicts 构成（3.0-B.5-D1）")
            continue
        if sum(vs.values()) != cnt:
            fails.append(f"A：{rule} verdicts 之和 {sum(vs.values())} != count {cnt}")
        missing = set(by_rule[rule]) - set(vs)
        extra = set(vs) - set(by_rule[rule])
        if missing:
            fails.append(f"A：{rule} verdicts 缺档位 {sorted(missing)}")
        if extra:
            fails.append(f"A：{rule} verdicts 多出档位 {sorted(extra)}")
        if len(vs) > 1:
            notes.append(f"混档：{rule} = " + " / ".join(f"{k} {v}" for k, v in vs.items()))

    print(f"聚合行核对：{seen} 行")

    # ---- B 混档渲染 ----
    if notes:
        for line in notes:
            rule = line.split("：", 1)[1].split(" =")[0]
            vs = next(r["verdicts"] for r in rows if r.get("rule_id") == rule)
            for v, n in vs.items():
                # 该行在 Markdown 里必须同时出现档位词与条数
                pattern = re.compile(rf"{re.escape(rule)}[^\n]*", re.M)
                m = pattern.search(md)
                if not m:
                    fails.append(f"B：{rule} 在 Markdown 里找不到行")
                    continue
                segment = m.group(0)
                if v not in segment:
                    fails.append(f"B：{rule} 混档但正文缺档位 {v}")
                elif str(n) not in segment:
                    fails.append(f"B：{rule} 混档但正文缺条数 {n}（{v}）")
        print(f"混档行 {len(notes)} 条，已核对渲染")

    # ---- C 结论句 ----
    m = re.search(r"共 (\d+) 条信号：(\d+) 条要立刻处理、(\d+) 条尽快修、(\d+) 条可选加固、"
                  r"(\d+) 条加固建议、(\d+) 条可忽略", md)
    if not m:
        fails.append("C：找不到结论句（五段式）")
    else:
        got_total, must, should, hard, fine, ignore = (int(x) for x in m.groups())
        verdicts = collections.Counter(f["verdict"] for f in findings)
        want = {
            "total": total,
            "must-fix": verdicts.get("must-fix", 0),
            "should-fix": verdicts.get("should-fix", 0),
            "optional": verdicts.get("optional", 0),
            "ignore": verdicts.get("ignore", 0),
        }
        print("结论句：", dict(zip(
            ["total", "must", "should", "hard", "fine", "ignore"],
            [got_total, must, should, hard, fine, ignore])))
        print("实算  ：", {"total": want["total"], "must-fix": want["must-fix"],
                         "should-fix": want["should-fix"], "optional": want["optional"],
                         "ignore": want["ignore"]})

        if got_total != total:
            fails.append(f"C：结论句总数 {got_total} != summary.findings {total}")
        if must != want["must-fix"]:
            fails.append(f"C：要立刻处理 {must} != must-fix {want['must-fix']}")
        if ignore != want["ignore"]:
            fails.append(f"C：可忽略 {ignore} != ignore {want['ignore']}")
        if fine + hard != want["optional"]:
            fails.append(f"C：加固建议 {fine} + 可选加固 {hard} = {fine + hard} "
                         f"!= optional {want['optional']}（3.0-B.7-C）")
        if should != want["should-fix"]:
            fails.append(f"C：尽快修 {should} != should-fix {want['should-fix']}"
                         f"（差 {want['should-fix'] - should}）")

    if fails:
        print(f"\n{len(fails)} 条失败：")
        for x in fails[:15]:
            print("  -", x)
        return 1
    print("\n全过：聚合构成 / 混档渲染 / 结论句算式")
    return 0


if __name__ == "__main__":
    sys.exit(main())
