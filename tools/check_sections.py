#!/usr/bin/env python3
"""四节守恒探针（主管独立实现，不复用 src 内部逻辑）。

用途：3.0-B.3-D3 的独立复核。测试由 2 BOT 写在其黑盒里，本探针只看**渲染出来的 Markdown**
和 JSON，两边对照，避免"测试与实现同源一起错"。

判据：
  A 完备  四节里出现的每条 finding 都能在 JSON findings 里找到
  B 互斥  同一条 finding 不同时出现在两节
  C 闭合  Σ 四节条数 == summary.findings
  D 节头  Markdown 节头数字 == 该节实际条目数（含折叠区）

用法：
  python tools/check_sections.py data/real
  python tools/check_sections.py data/real --json out.json --md out.md
"""

import argparse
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
                    "--no-timestamp", "-o", str(md)],
                   check=True, capture_output=True)
    subprocess.run([sys.executable, "-m", "src.report", target,
                    "--no-timestamp", "--format", "json", "-o", str(js)],
                   check=True, capture_output=True)
    return md.read_text(encoding="utf-8"), json.loads(js.read_text(encoding="utf-8"))


def section_blocks(md):
    """按 `## ` 切块，返回 {节名: (节头数字或 None, 块正文)}。

    以**任意二级标题**为边界（摘要/聚合视图/输入明细都不是节，但必须截断，
    否则最后一节的块会吞掉整份明细表，把明细里的数字算进条数）。
    """
    marks = list(re.finditer(r"^## (?P<h>[^\n]+)$", md, re.M))
    out = {}
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(md)
        head = m.group("h").strip()
        num = re.fullmatch(r"(.+?)（(\d+) 条）", head)
        name = num.group(1).strip() if num else head
        if name in SECTIONS:
            out[name] = (int(num.group(2)) if num else None, md[m.end():end])
    return out


def row_counts(block):
    """严格识别"明细行"：第一格是序号、第二格是 `rule.id`、最后一格是条数。

    交叉引用（how 文本里出现的 `other.rule`）不会被误算——它们不在第二格。
    """
    counts = {}
    for line in block.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        # 两种表形态都认：`| 序号 | 规则 | … | 条数 |` 与 `| 规则 | 条数 | severity |`
        rule = None
        for c in cells[:2]:
            cand = c.strip("`")
            if re.fullmatch(r"[a-z0-9.\-]+", cand) and "." in cand:
                rule = cand
                break
        if rule:
            # 条数格可能是 "3"、"3（该规则共 4 条：…）" 这类带说明的形态，
            # 只取开头那个整数；尾部说明属展示层，不影响核对。
            nums = [re.match(r"^(\d+)", c) for c in cells]
            nums = [m.group(1) for m in nums if m]
            if nums:
                counts[rule] = counts.get(rule, 0) + int(nums[-1])
    return counts


def folded_counts(block):
    """折叠区：行首 `- rule（N 条）`，只认行首，不吃正文里的交叉引用。"""
    counts = {}
    for line in block.splitlines():
        m = re.match(r"^\s*[-*]\s*`([a-z0-9.\-]+)`[^\n]*?（(\d+) 条）", line)
        if m:
            counts[m.group(1)] = counts.get(m.group(1), 0) + int(m.group(2))
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--json")
    ap.add_argument("--md")
    args = ap.parse_args()

    fails = []
    if args.md and args.json:
        md = Path(args.md).read_text(encoding="utf-8")
        payload = json.loads(Path(args.json).read_text(encoding="utf-8"))
    else:
        with tempfile.TemporaryDirectory() as td:
            md, payload = render(args.target, td)

    findings = payload["findings"]
    total = payload["summary"]["findings"]
    blocks = section_blocks(md)

    print(f"报告的节：{list(blocks)}")
    for name, (n, _) in blocks.items():
        print(f"  节头 {name}（{'缺数字' if n is None else str(n) + ' 条'}）" if n is not None
              else f"  节头 {name}（缺数字）")

    for name, (n, _) in blocks.items():
        if n is None:
            fails.append(f"E：{name} 节头没有数字（读者无法与明细对账）")

    # 节头合计 vs 总数
    head_sum = sum(n for n, _ in blocks.values() if n is not None)
    if head_sum != total:
        fails.append(f"C：Σ 节头 {head_sum} != summary.findings {total}")
    else:
        print(f"✓ C 算术闭合：Σ 节头 {head_sum} == {total}")

    # 节头 vs 明细（表格 + 折叠区）
    for name, (n, block) in blocks.items():
        detail = sum(row_counts(block).values()) + sum(folded_counts(block).values())
        if n is None or detail != n:
            fails.append(f"D：{name} 节头 {n} 条，明细 {detail} 条")
        else:
            print(f"✓ D {name}：节头 {n} == 明细 {detail}")

    # A′/B′：按 (节, 规则) 核对条数——渲染是规则级的，所以核对也只能在这一级做
    #     must-fix / should-fix → 现在就要动手 ；ignore → 可以忽略
    #     optional → 可选加固（若该规则出现在那一节）否则 有空再修
    rendered = {name: {**row_counts(b), **folded_counts(b)} for name, (_, b) in blocks.items()}
    optional_rules = set(rendered.get("可选加固", {}))

    def section_of(f):
        v = f["verdict"]
        if v in ("must-fix", "should-fix"):
            return "现在就要动手"
        if v == "ignore":
            return "可以忽略"
        if v == "optional":
            return "可选加固" if f["rule_id"] in optional_rules else "有空再修"
        return None

    expected = {}
    for f in findings:
        sec = section_of(f)
        if sec is None:
            fails.append(f"A：{f['rule_id']} 的 verdict={f['verdict']} 不属于任何一节")
            continue
        expected.setdefault(sec, {})
        expected[sec][f["rule_id"]] = expected[sec].get(f["rule_id"], 0) + 1

    for sec in SECTIONS:
        exp, got = expected.get(sec, {}), rendered.get(sec, {})
        for rule in sorted(set(exp) | set(got)):
            e, g = exp.get(rule, 0), got.get(rule, 0)
            if e != g:
                fails.append(f"B：{sec} / {rule} 渲染 {g} 条，实际 {e} 条")

    # A″：findings 里出现的规则必须至少在某一节出现（防整类被藏）
    placed = set().union(*[set(v) for v in rendered.values()]) if rendered else set()
    for rule in sorted({f["rule_id"] for f in findings} - placed):
        fails.append(f"A：{rule} 不在任何一节（整类被藏）")

    if fails:
        print(f"\n{fails.__len__()} 条失败：")
        for x in fails[:15]:
            print("  -", x)
        return 1
    print("\n全过：完备 / 互斥 / 闭合 / 节头与明细一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# --- 门禁自注册：写在这里就等于接进 tools/check_all.py，不需要有人记得登记 ---
GATE_LABEL = "四节守恒探针"
GATE_ARGS = ("data/real",)
GATE_ORDER = 3
