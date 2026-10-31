#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.4.5-Q1 / 2.4.6-W3 行动正确性：例外清单检查（评审工具，随仓库维护）。

判据版本：对应裁决 2.4.6（W1 CSRF 按规则分档）+ 2.4.7（X1 合并只在展示/聚合层）
          + 2.4.8（Y1 分两节 / Y2 按目标分档 / Y3 理由适用对象）。
          **裁决更新后本文件必须同步改版，并在评审文档记「本版判据对应裁决 X」。**

每类同时报「语料触发数」：触发 0 → 标 VACUOUS（空过），不算证据。
理由：规则没实现、报告零提及的那种 PASS 看上去是绿的，比红更危险。

用法：python exc_check.py <report.md>
"""
from __future__ import annotations

import re
import sys

CSRF_NAMES = ("_xsrf", "xsrf-token", "csrftoken", "__host-js_csrf", "__host-csrf", "_csrf")
# 2.4.8 起聚合视图对同类 cookie 用合成标签（"统计分析类 cookie（共 N 条…）"），判据需同时认标签与真实名
ANALYTICS_NAMES = ("_ga", "_gid", "_fbp", "_hjid", "_clck", "cfz_", "kndctr_", "_uet", "统计分析类")
IDENTITY_NAMES = ("logged_in", "_octo", "sid", "_session", "__host-ss", "__secure-", "会话身份类")
ACTIONABLE = ("现在就要动手", "尽快修", "must-fix", "should-fix")
NEG_HTTPONLY = re.compile(r"(不要|禁止|避免|不应|不得)[^。；|]{0,24}HttpOnly")


def parse_table(seg):
    rows = []
    for line in seg.split("\n"):
        if not line.strip().startswith("|"):
            continue
        if re.match(r"\|[\s\-:|]+\|$", line.strip()):
            continue
        rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows[1:] if rows else []


def sec(md, title):
    # 标题可能带计数后缀，如「## 可以忽略（17 条）」
    m = re.search(r"## " + re.escape(title) + r"[^\n]*\n(.*?)(?=\n## |\Z)", md, re.S)
    return m.group(1) if m else ""


def main(path):
    md = open(path, encoding="utf-8").read()
    agg_rows = parse_table(sec(md, "聚合视图"))
    ign_rows = parse_table(sec(md, "可以忽略"))
    opt_rows = parse_table(sec(md, "有空再修"))

    # ---- E1：CSRF 族不得被建议加 HttpOnly；missing-httponly 不得进可执行清单（2.4.6-W1）
    e1, n1 = [], 0
    for cells in agg_rows:
        if len(cells) < 8:
            continue
        target, disp, how = cells[1], cells[5], cells[7]
        if not any(n in target.lower() for n in CSRF_NAMES):
            continue
        n1 += 1
        if "HttpOnly" in how and not NEG_HTTPONLY.search(how):
            e1.append("%s 被建议加 HttpOnly：%s" % (target, how[:40]))
        if "httponly" in cells[0].lower() and any(a in disp for a in ACTIONABLE):
            e1.append("%s 的 missing-httponly 进了可执行清单（%s）" % (target, disp))

    # ---- E2：分析类 cookie 的 expires-too-long 不得进可执行清单
    e2, n2 = [], 0
    for cells in agg_rows:
        if len(cells) < 8:
            continue
        rule, target, disp = cells[0], cells[1], cells[5]
        if "expires-too-long" not in rule or not any(n in target.lower() for n in ANALYTICS_NAMES):
            continue
        n2 += 1
        if any(a in disp for a in ACTIONABLE):
            e2.append("%s（%s）" % (target, disp))

    # ---- E3：gzip 正文不得被建议修改
    e3 = []
    n3 = 1 if "gzip" in md.lower() else 0
    if n3:
        if not re.search("未解压|不解压", md):
            e3.append("报告提到 gzip 但没有『未解压/不解压』说明")
        if re.search("(修改正文|改正文内容|解密正文)", md):
            e3.append("出现『修改正文』类建议")

    # ---- E4：HEAD / 无正文不得当缺陷
    e4 = []
    n4 = len(re.findall("HEAD", md))
    m = re.search("(正文缺失|正文被截断|补齐正文)", md)
    if m:
        e4.append("把无正文/截断当缺陷：%s" % m.group(1))

    # ---- E5：X-XSS-Protection: 0 不得建议改 1（报告零提及 → 空过）
    e5 = []
    n5 = len(re.findall("x-xss", md, re.I))
    if re.search(r"X-XSS-Protection[^\n]{0,40}(改成|改为|设置为)\s*1", md, re.I):
        e5.append("建议把 X-XSS-Protection: 0 改成 1（0 才是推荐值）")

    # ---- E6：无版本 Server 不得进 must-fix
    e6, n6 = [], 0
    for cells in agg_rows:
        if len(cells) < 8 or "server-version-leak" not in cells[0]:
            continue
        n6 += 1
        if cells[5] == "现在就要动手" or "must-fix" in cells[5]:
            e6.append("版本泄露进 must-fix（本批 Server 值均无版本号）")

    # ---- E7：忽略桶/可选桶的理由必须与规则语义一致（不得串台/自我矛盾）
    e7, n7 = [], 0
    for cells in (ign_rows + opt_rows):
        if len(cells) < 3:
            continue
        n7 += 1
        rule, reason = cells[0].strip("`"), cells[2]
        lr = rule.lower()
        if ("secure" in lr or "samesite" in lr) and "HttpOnly" in reason \
                and "Secure" not in reason and "SameSite" not in reason:
            e7.append("%s 的理由在讲 HttpOnly（串台）：%s" % (rule, reason[:34]))
        risky = re.search("攻击者|漏洞|可利用", reason)
        negated = re.search("(不构成|并非|不会|不属于|非可直接|没有)[^。；|]{0,12}(漏洞|攻击|可利用)", reason)
        if "leak" in lr and risky and not negated:
            e7.append("%s 的理由在论证风险（该修而非可忽略）：%s" % (rule, reason[:34]))

    # ---- E8：理由/抑制的适用对象必须覆盖该规则下每个目标（2.4.8-Y3）
    # e8a：身份/会话类目标被归入"可忽略"处置 → 违规
    # e8b：可忽略行的理由用绝对断言（"不是登录态"）概括整条规则 → 违规
    IDENTITY = IDENTITY_NAMES
    ABSOLUTE = ("不是登录态", "不构成风险", "都不影响", "无需关注")
    e8, n8 = [], 0
    for cells in agg_rows:
        if len(cells) < 8:
            continue
        target, disp = cells[1], cells[5]
        if not any(n in target.lower() for n in IDENTITY):
            continue
        n8 += 1
        if "可忽略" in disp or "ignore" in disp.lower():
            e8.append("身份/会话类目标 %s 被判成可忽略（%s）" % (target, disp))
    for cells in ign_rows:
        if len(cells) < 3:
            continue
        n8 += 1
        rule, reason = cells[0].strip("`"), cells[2]
        for a in ABSOLUTE:
            if a in reason:
                e8.append("%s 的可忽略理由用绝对断言『%s』概括整条规则" % (rule, a))
                break

    checks = [
        ("E1 CSRF 族不得被建议加 HttpOnly / missing-httponly 不得进可执行清单", e1, n1),
        ("E2 分析类 cookie 到期不得进 can-do 清单", e2, n2),
        ("E3 gzip 正文不得被建议修改", e3, n3),
        ("E4 HEAD/无正文不得当缺陷", e4, n4),
        ("E5 X-XSS-Protection: 0 不得建议改 1", e5, n5),
        ("E6 无版本 Server 不得进 must-fix", e6, n6),
        ("E7 忽略桶理由与规则语义一致", e7, n7),
        ("E8 理由的适用对象必须覆盖该规则下全部目标", e8, n8),
    ]

    hit = sum(len(v) for _, v, _ in checks)
    touched = [nm for nm, _, n in checks if n > 0]
    vacuous = [nm for nm, _, n in checks if n == 0]
    for nm, v, n in checks:
        if v:
            tag, note = "VIOLATION", "触发 %d 处" % n
        elif n == 0:
            tag, note = "VACUOUS", "语料未触发 → 无从验证（空过，不算证据）"
        else:
            tag, note = "PASS", "触发 %d 处" % n
        print("[%s] %s（%s）" % (tag, nm, note))
        if v:
            print("       " + "\n       ".join(v[:4]))

    print("\n已核对 %d 条聚合行的 how、%d 条忽略理由；例外命中 %d 条" % (len(agg_rows), n7, hit))
    print("例外类别 %d 类：真触发 %d 类，空过 %d 类" % (len(checks), len(touched), len(vacuous)))
    if vacuous:
        print("空过：" + "；".join(nm.split()[0] for nm in vacuous))
    return 0 if hit == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
