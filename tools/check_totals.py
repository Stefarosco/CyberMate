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
    # 聚合行优先用 aggregates（覆盖全部 finding）；没有时才退回 top_actions。
    # 两者不能相加——同一批 finding 会在两处各出现一次。
    aggs = payload.get("aggregates") or []
    rows = list(aggs.get("items", []) if isinstance(aggs, dict) else aggs)
    if not rows:      # 没有 aggregates 时才退回 top_actions（它有截断，不能当全集）
        rows = list(payload.get("top_actions") or [])

    seen = 0
    union = {}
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
        # 聚合可能按 (规则, 目标) 分行 → 同一规则的多行要合并后再与该规则的真实分档比
        union.setdefault(rule, collections.Counter()).update(vs)
        if len(vs) > 1:
            notes.append(f"混档：{rule} = " + " / ".join(f"{k} {v}" for k, v in vs.items()))

    for rule, merged in union.items():
        missing = set(by_rule[rule]) - set(merged)
        extra = set(merged) - set(by_rule[rule])
        if missing:
            fails.append(f"A：{rule} verdicts 缺档位 {sorted(missing)}")
        if extra:
            fails.append(f"A：{rule} verdicts 多出档位 {sorted(extra)}")
        if sum(merged.values()) != sum(by_rule[rule].values()):
            fails.append(f"A：{rule} 合并后 {sum(merged.values())} 条 "
                         f"!= findings 实际 {sum(by_rule[rule].values())} 条")
    print(f"聚合行核对：{seen} 行 / {len(union)} 条规则")

    # ---- B 混档渲染 ----
    # 判据：**存在一行**同时给出该规则的每个档位与条数。
    # 不能要求"第一条提到该规则的行就完整"——同一规则可能跨节，某一节的行只数本节条数。
    if notes:
        lines = md.splitlines()
        for note in notes:
            rule = note.split("：", 1)[1].split(" =")[0]
            vs = next(r["verdicts"] for r in rows if r.get("rule_id") == rule)
            candidates = [ln for ln in lines if f"`{rule}`" in ln]
            if not candidates:
                fails.append(f"B：{rule} 在 Markdown 里找不到行")
                continue
            ok = any(all(v in ln and str(n) in ln for v, n in vs.items()) for ln in candidates)
            if not ok:
                fails.append(f"B：{rule} 混档 {vs}，但没有一行把档位与条数写全")
        print(f"混档行 {len(notes)} 条，已核对渲染")

    # ---- C 结论句 ----
    # 标签措辞会改（"加固建议" / "加固建议（有空再修）"），只锁顺序与数字
    m = re.search(r"共 (\d+) 条信号：(\d+) 条要立刻处理、(\d+) 条尽快修、"
                  r"(\d+) 条[^、]*、?(\d+) 条[^、]*?、(\d+) 条可忽略", md)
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

    # ---- C2 不相交（4 BOT）：证明"可选加固 ⊆ optional"是不够的——
    # "同一批既算进 optional 总数、又单列一次"恰好满足子集关系。
    # 真正要证的是 可选加固 与 有空再修 两组不相交。
    marks = list(re.finditer(r"^## (?P<h>[^\n]+)$", md, re.M))
    buckets = {"可选加固": set(), "有空再修": set()}
    for i, mk in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(md)
        head = mk.group("h").strip()
        for name in buckets:
            if head.startswith(name):
                for line in md[mk.end():end].splitlines():
                    row = re.match(r"^\| `([a-z0-9.\-]+)`", line)
                    if row:
                        buckets[name].add(row.group(1))
    overlap = buckets["可选加固"] & buckets["有空再修"]
    if overlap:
        fails.append(f"C：可选加固 与 有空再修 规则相交 {sorted(overlap)}"
                     f"（子集关系成立也可能重叠 —— 4 BOT）")
    else:
        print(f"✓ C2 不相交：可选加固 {len(buckets['可选加固'])} 条规则 / "
              f"有空再修 {len(buckets['有空再修'])} 条规则")

    if fails:
        print(f"\n{len(fails)} 条失败：")
        for x in fails[:15]:
            print("  -", x)
        return 1
    print("\n全过：聚合构成 / 混档渲染 / 结论句算式")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# --- 门禁自注册：写在这里就等于接进 tools/check_all.py，不需要有人记得登记 ---
GATE_LABEL = "结论与聚合探针"
GATE_ARGS = ("data/real",)
GATE_ORDER = 4
