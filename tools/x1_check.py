#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.4.7-X1 四项核验（评审工具，随仓库维护）。

判据版本：对应裁决 2.4.7-X1（findings 永不合并；合并只发生在 aggregates 与展示表）。
          X1-b 与「展示表标注的共 N 条」对齐，**不自行复刻实现的分类名单**（复刻即漂移源）。

X1 裁定：findings 是唯一事实源永不合并；合并只许在 aggregates 与展示表。
所以核四项：
  X1-a findings 条目不降（26 条 expires-too-long 仍 26 条），evidence 各自完整
  X1-b aggregates 里分析类合成 1 行，该行 count == 明细条数之和
  X1-c 展示表该行注明"共 N 条"
  X1-d 计数守恒 sum(aggregates.count) == len(findings) == summary.findings

用法：python x1_check.py <json> <md>
"""
from __future__ import annotations

import json
import re
import sys

ANALYTICS = ("_ga=", "_gid=", "_fbp=", "_hjid=", "_clck=", "cfz_", "kndctr_",
             "_zap=", "nid=", "aec=", "wmf-uniq=", "gvc=", "统计分析类")


def main(json_path, md_path):
    d = json.load(open(json_path, encoding="utf-8"))
    md = open(md_path, encoding="utf-8").read()
    findings = d.get("findings") or []
    aggs = d.get("aggregates") or []
    summary = d.get("summary") or {}
    fails = []

    # X1-a
    ex = [f for f in findings if f["rule_id"] == "cookie.expires-too-long"]
    ana = [f for f in ex if any(a in f.get("evidence", "") for a in ANALYTICS)]
    print("X1-a findings 条数：expires-too-long 共 %d 条，其中分析类 %d 条" % (len(ex), len(ana)))
    if len(ana) <= 1 and len(ex) > 1:
        fails.append("X1-a：findings 被合并了（分析类只剩 %d 条）" % len(ana))
    bad = [f for f in findings if not f.get("evidence")]
    if bad:
        fails.append("X1-a：%d 条 finding 无 evidence" % len(bad))

    # X1-b
    ana_agg = [a for a in aggs if a.get("rule_id") == "cookie.expires-too-long"
               and any(n in str(a.get("target", "")).lower() for n in ANALYTICS)]
    print("X1-b aggregates 里分析类行数：%d；count 之和：%s"
          % (len(ana_agg), sum(a.get("count", 0) for a in ana_agg)))
    if len(ana_agg) > 1:
        fails.append("X1-b：aggregates 分析类未合成 1 行（%d 行）" % len(ana_agg))
    # 与展示表标注的"共 N 条"对齐（findings 侧的分类由实现定义，本工具不重复实现那份名单）
    m_n = re.search(r"统计分析类 cookie（共\s*(\d+)\s*条", md)
    if m_n and ana_agg and sum(a.get("count", 0) for a in ana_agg) != int(m_n.group(1)):
        fails.append("X1-b：aggregates count 之和 %d ≠ 展示表标注 %s 条"
                     % (sum(a.get("count", 0) for a in ana_agg), m_n.group(1)))

    # X1-c
    m = re.search(r"expires-too-long[^\n]*共\s*(\d+)\s*条", md)
    print("X1-c 展示表『共 N 条』：%s" % (m.group(0)[:60] if m else "未找到"))
    if not m:
        fails.append("X1-c：展示表没有『共 N 条』说明")

    # X1-d
    total = sum(a.get("count", 0) for a in aggs)
    sf = summary.get("findings")
    print("X1-d 守恒：sum(aggregates)=%d  len(findings)=%d  summary.findings=%s"
          % (total, len(findings), sf))
    if not (total == len(findings) == sf):
        fails.append("X1-d：三个数不相等（%d / %d / %s）" % (total, len(findings), sf))

    print()
    if fails:
        for f in fails:
            print("[FAIL] " + f)
        return 1
    print("[PASS] X1-a/b/c/d 四项全过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
