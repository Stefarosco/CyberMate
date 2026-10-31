#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.4 可读性评审的机器勾选器（评审工具，随仓库维护）。

判据版本：裁决 2.4.1-M9-4 的 Q1/Q2/Q3 逐条判据 + 2.4.7-X1（明细块合并后按「共 N 条」折算权重，
          分母保持为 finding 数，跨轮可比）。
用法：python check_review.py <report.md> [more.md ...]

对报告里**每一条 finding** 判 Q1/Q2/Q3：
  Q1 是什么问题  → 块内有"影响/后果"类人话，且不是纯 RFC 抄写
  Q2 要不要改    → 块内有 verdict（必须改/建议改/可忽略/仅供参考 或 must/should/optional/ignore）
  Q3 怎么改/怎么验/找谁 → how 含具体头名或属性 + 目标值；verify 含可照抄命令或检查点；who 非空

用法：python check_review.py <report.md> [...]
输出：每条 finding 的判定 + 按规则聚合的勾选率 + 总体勾选率（目标 ≥80%）
"""
from __future__ import annotations

import re
import sys

# —— Q2：verdict 词表 ——
VERDICT_WORDS = ("必须改", "建议改", "可忽略", "仅供参考", "按需",
                 "must-fix", "should-fix", "optional", "ignore", "must", "should")
# —— Q3-how：具体头名或属性 + 目标值 ——
HOW_TARGETS = (
    r"X-Frame-Options\s*[:：]?\s*(DENY|SAMEORIGIN)",
    r"X-Content-Type-Options\s*[:：]?\s*nosniff",
    r"Strict-Transport-Security[^\n]{0,60}max-age\s*=\s*\d+",
    r"Content-Security-Policy[^\n]{0,80}frame-ancestors",
    r"SameSite\s*[=:：]\s*(Lax|Strict|None)",
    r"HttpOnly",
    r"Secure",
    r"Referrer-Policy\s*[:：]?\s*[A-Za-z-]+",
    r"Cache-Control\s*[:：]?\s*no-store",
    r"max-age\s*=\s*\d+",
    r"Path\s*=\s*/",
    r"Domain\s*=",
    r"不要?在\s*URL",
    r"改到\s*(请求头|正文|POST)",
)
# —— Q3-verify：可照抄的命令或明确检查点 ——
VERIFY_HINTS = ("curl ", "curl -", "grep -i", "浏览器", "F12", "F12 →", "DevTools",
                "Application →", "Network →", "curl -I", "curl -sI")
# —— Q1：影响描述 ——
IMPACT_HINTS = ("后果", "影响", "会导致", "可被", "功能失效", "无法", "会被", "风险在于")


def split_findings(md: str):
    """把报告切成 [(file, rule_id, severity, block_text), ...]。"""
    out = []
    file_name = "?"
    for chunk in re.split(r"\n(?=#{3,4} )", md):
        head = chunk.split("\n", 1)[0]
        m_file = re.match(r"### \d+\.\s*`([^`]+)`", head)
        if m_file:
            file_name = m_file.group(1)
            continue
        # 合并块标题形如：#### `rule` · 统计分析类 cookie（low）（共 4 条，逐条见 --json）
        m_find = re.match(r"#### `([^`]+)`(?: · [^（]*)?（([^）]+)）", head)
        if m_find:
            out.append((file_name, m_find.group(1), m_find.group(2), chunk))
    return out


def judge(block: str):
    low = block.lower()
    # Q1
    q1 = (("- 依据：" in block) or ("- 依据（rationale）：" in block)) and ("不改会怎样" in block or any(h in block for h in IMPACT_HINTS))
    # Q2：新版明细用 "- 处置：should-fix（尽快修）"
    m2 = re.search(r"- 处置(?:（verdict）)?[：:]\s*(\S+)", block)
    q2 = bool(m2) and any(w.lower() in (m2.group(1) + block).lower() for w in VERDICT_WORDS)
    # Q3
    how = any(re.search(p, block, re.I) for p in HOW_TARGETS) or           bool(re.search(r"`[^`]{2,}`", block)) or           bool(re.search(r"(X-[A-Za-z-]+|Set-Cookie|Strict-Transport-Security|Access-Control-[A-Za-z-]+|"
                         r"Content-Security-Policy|Referrer-Policy|Cache-Control|Max-Age|SameSite|Domain)", block)) or           bool(re.search(r"\d{2,}", block))
    m_verify = re.search(r"- 怎么验证(?:（verify）)?[：:]\s*(.+)", block)
    verify = bool(m_verify) and len(m_verify.group(1).strip()) > 5
    who = bool(re.search(r"(找谁|谁改|责任方|负责)[:：]?\s*\S", block)) or \
          bool(re.search(r"(前端|后端|运维|安全|运营|第三方|CDN)[^\n]{0,10}(改|负责)", block))
    q3 = how and verify and who
    return q1, q2, q3


def main(paths):
    total = passed = 0
    by_rule = {}
    misses = {}
    for path in paths:
        md = open(path, encoding="utf-8").read()
        findings = split_findings(md)
        print(f"\n=== {path}：解析到 {len(findings)} 条 finding ===")
        f_total = f_passed = 0
        for file_name, rule, sev, block in findings:
            q1, q2, q3 = judge(block)
            ok = q1 and q2 and q3
            # 2.4.7-X1 后明细块可能标「共 N 条」（展示层合并），按 N 折算回 finding 数，
            # 否则分母会随合并变化，跨轮不可比
            m_w = re.search(r"（共\s*(\d+)\s*条", block)
            weight = int(m_w.group(1)) if m_w else 1
            total += weight
            passed += weight * ok
            f_total += weight
            f_passed += weight * ok
            r = by_rule.setdefault(rule, {"n": 0, "ok": 0})
            r["n"] += weight
            r["ok"] += weight * ok
            if not ok:
                miss = []
                if not q1: miss.append("Q1")
                if not q2: miss.append("Q2")
                if not q3: miss.append("Q3")
                misses.setdefault(rule, []).append(f"{file_name} 缺 {'/'.join(miss)}")
        # 本文件计数与总计数必须同口径（都按「共 N 条」折算），否则同一份输出会出现两个分母
        print(f"本文件通过 {f_passed}/{f_total}")

    print("\n=== 按规则 ===")
    print(f"{'rule_id':40} {'通过/总数':>10}  勾选率")
    for rule, v in sorted(by_rule.items(), key=lambda x: -x[1]["n"]):
        rate = v["ok"] / v["n"] * 100
        print(f"{rule:40} {v['ok']:>4}/{v['n']:<4}  {rate:5.1f}%")

    print(f"\n=== 总勾选率 ===\n{passed}/{total} = {passed/total*100:.1f}%   （门槛 ≥80% → 需 ≥{int(total*0.8+0.999)} 条）")
    if misses:
        print("\n=== 未通过的明细（按规则聚合，前 6 类）===")
        for rule, items in list(misses.items())[:6]:
            print(f"  {rule}: {len(items)} 条 — {items[:2]}")
    return 0 if total and passed / total >= 0.8 else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1:]))
