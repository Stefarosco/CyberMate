"""复检差异（3.0-C 形态 C）：比较两份 `--format json` 报告，回答"还差几条"。

判据只有一条，但必须做对：**差异要按 (输入, 规则) 的条数比，不能按"规则是否还在"比。**

反例（真实会发生的）：客户把 `Set-Cookie` 从 3 条降到 1 条——规则名还在，
按"还在不在"比会判成"未修"，按条数比才知道修了 2 条、还剩 1 条。

三节输出固定为：已修（减少）/ 仍差（未变）/ 新增（增加）。
**"新增"必须单独一节**：客户改 A 头时顺手把 B 头删了很常见，混在"仍差"里就看不出来。
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

__all__ = ["load_findings", "compare", "render_markdown", "main"]


def load_findings(path) -> Counter:
    """读一份 JSON 报告，返回 ``{(input, rule_id): 条数}``。

    只认 `findings`（逐条明细）——**不许读 `aggregates`**：聚合是索引，
    拿它比会把"同规则多目标"的差异抹平（一个 (规则, 目标) 组合的减少会被另一组合抵消）。
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError(f"{path} 不是 --format json 的报告：缺 findings 数组")
    counter = Counter()
    for item in findings:
        counter[(item.get("input"), item.get("rule_id"))] += 1
    return counter


def realign(old: Counter, new: Counter) -> Counter:
    """把旧报告的输入名按**排序后一一对应**改成新报告的名字。

    复检时最常见的情况是文件名不同（`改前.har` / `改后.har`），但页面是同一批。
    这里只做一件事：两次输入数量相同 → 按文件名排序配对；数量不同 → 原样返回，
    让上层的"输入集合不同"告警继续生效（**不猜**）。
    """
    old_inputs = sorted({key[0] for key in old})
    new_inputs = sorted({key[0] for key in new})
    if len(old_inputs) != len(new_inputs):
        return old
    mapping = dict(zip(old_inputs, new_inputs))
    return Counter({(mapping[key[0]], key[1]): count for key, count in old.items()})


def compare(old: Counter, new: Counter) -> dict:
    """三节差异。返回 ``{"fixed": [...], "remaining": [...], "added": [...], ...}``。"""
    fixed, remaining, added = [], [], []
    for key in sorted(set(old) | set(new), key=lambda k: (str(k[0]), str(k[1]))):
        before, after = old.get(key, 0), new.get(key, 0)
        row = {"input": key[0], "rule_id": key[1], "before": before, "after": after}
        if after < before:
            row["delta"] = after - before
            fixed.append(row)
        elif after > before:
            row["delta"] = after - before
            added.append(row)
        elif before:
            remaining.append(row)
    # 输入集合不同 → 差异里混进了"这次没抓那个站"，那不是修复。
    old_inputs = {key[0] for key in old}
    new_inputs = {key[0] for key in new}
    return {"fixed": fixed, "remaining": remaining, "added": added,
            "inputs_only_old": sorted(old_inputs - new_inputs),
            "inputs_only_new": sorted(new_inputs - old_inputs)}


def _sum_delta(rows) -> int:
    return sum(row["delta"] for row in rows)


def render_markdown(diff: dict, *, old_label="复检前", new_label="复检后") -> str:
    fixed, remaining, added = diff["fixed"], diff["remaining"], diff["added"]
    total_fixed = -_sum_delta(fixed)
    total_added = _sum_delta(added)
    total_left = sum(row["after"] for row in remaining) + sum(row["after"] for row in fixed)

    lines = [
        "# 复检差异报告",
        "",
    ]
    only_old = diff.get("inputs_only_old") or []
    only_new = diff.get("inputs_only_new") or []
    if only_old or only_new:
        lines += [
            "> ⚠️ **两份报告的输入集合不同，下面的差异不能直接当「修复」读。**",
        ]
        if only_old:
            lines += [f"> 只在改前出现（{len(only_old)} 个）：{', '.join(map(str, only_old[:8]))}"
                      + (" …" if len(only_old) > 8 else "")]
        if only_new:
            lines += [f"> 只在改后出现（{len(only_new)} 个）：{', '.join(map(str, only_new[:8]))}"
                      + (" …" if len(only_new) > 8 else "")]
        lines += ["> 复检必须对**同一批抓包**重跑，否则「消失了」只说明这次没抓，不说明修好了。", ""]
    lines += [
        f"- 对比：`{old_label}` → `{new_label}`",
        f"- 已修：**{total_fixed} 条**（{len(fixed)} 个 规则×输入 组合）",
        f"- 仍差：**{total_left} 条**（未减少的保持原样）",
        f"- 新增：**{total_added} 条**（{len(added)} 个组合）——**这一类必须解释**",
        "",
    ]

    def _table(rows, headers):
        if not rows:
            return ["（没有这一类）", ""]
        out = ["| " + " | ".join(headers) + " |",
               "| " + " | ".join("---" for _ in headers) + " |"]
        for row in rows:
            out.append("| " + " | ".join(str(cell) for cell in row) + " |")
        out.append("")
        return out

    lines += ["## 已修（条数减少）", ""]
    lines += _table([[r["input"], f"`{r['rule_id']}`", r["before"], r["after"],
                      f"−{-r['delta']}"] for r in fixed],
                    ["输入", "规则", "改前", "改后", "减少"])
    lines += ["## 仍差（条数未变）", ""]
    lines += _table([[r["input"], f"`{r['rule_id']}`", r["after"]] for r in remaining],
                    ["输入", "规则", "仍为"])
    lines += ["## 新增（条数增加）", ""]
    lines += _table([[r["input"], f"`{r['rule_id']}`", r["before"], r["after"],
                      f"+{r['delta']}"] for r in added],
                    ["输入", "规则", "改前", "改后", "增加"])
    if added:
        lines += ["> 新增通常有两种来源：① 客户改 A 头时误删了 B 头；② 这次抓包覆盖到了之前没抓的页面。",
                  "> **不要默认它一定是坏事**，但每条都要能解释。", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.diff",
        description="比较两份 --format json 报告，输出复检差异（已修 / 仍差 / 新增）")
    parser.add_argument("old", help="改之前的 JSON 报告")
    parser.add_argument("new", help="改之后的 JSON 报告")
    parser.add_argument("-o", "--output", help="写到文件；不给则输出到 stdout")
    parser.add_argument("--allow-rename", action="store_true",
                        help="两次抓包文件名不同但是同一批页面：按文件名排序一一对应后再比"
                             "（数量不同则不猜，仍告警）")
    parser.add_argument("--old-label", default="复检前")
    parser.add_argument("--new-label", default="复检后")
    args = parser.parse_args(argv)

    try:
        old, new = load_findings(args.old), load_findings(args.new)
    except (OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.allow_rename:
        renamed = realign(old, new)
        if renamed is not old:
            print("已按文件名排序把改前/改后一一对应（--allow-rename）", file=sys.stderr)
        old = renamed
    text = render_markdown(compare(old, new),
                           old_label=args.old_label, new_label=args.new_label)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"已写入 {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":                      # pragma: no cover
    raise SystemExit(main())
