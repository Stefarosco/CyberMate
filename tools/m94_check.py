#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.4.1-M9-4 五项 + 2.4.4 两项门槛（评审工具，随仓库维护）。

判据版本：裁决 2.4.1（M9-4 五项）+ 2.4.4（⑥ CSRF 提醒、⑦ CSRF 族清单）
          + 2.4.6-W1（⑦ 只对 missing-httponly 判）+ 2.4.7-X1（⑤ 按合并权重折算）
          + 2.4.8-Y1（⑤b 结论分项校验）。
用法：python m94_check.py <report.md>
输出：每项 PASS/FAIL + 支撑计数。全部 7 项 PASS 才算过。
"""
from __future__ import annotations

from pathlib import Path
import re
import sys


def section(md, title):
    m = re.search(r"## " + re.escape(title) + r"\n(.*?)(?=\n## |\Z)", md, re.S)
    return m.group(1) if m else ""


def main(path):
    md = open(path, encoding="utf-8").read()
    concl = section(md, "结论")
    todo = section(md, "现在就要动手")
    summ = section(md, "摘要")
    agg = section(md, "聚合视图")
    res = []

    # ① CORS 分层
    hits = {k: bool(re.search("功能失效|配置矛盾", v))
            for k, v in (("结论", concl), ("清单", todo), ("摘要", summ))}
    res.append(("① CORS 分层进决策层", any(hits.values()),
                "命中位置 " + str([k for k, v in hits.items() if v])))

    # ② severity 图例四档
    legend = re.search("severity 口径[^\n]*", md)
    four = 0
    if legend:
        t = legend.group(0)
        for sev, kw in (("high", "可被利用|必须"), ("medium", "配置错误|人工确认|建议"),
                        ("low", "加固|按需"), ("info", "提示|参考|忽略")):
            if re.search(sev, t, re.I) and re.search(kw, t):
                four += 1
    res.append(("② severity 图例四档齐全", four == 4,
                "图例行=%s 命中档=%d/4" % (bool(legend), four)))

    # ③ 清单存在 / 仅 must|should / <=10 条
    rows = [l for l in todo.split("\n")
            if l.startswith("|") and not re.match(r"\|[\s\-:|]+\|$", l.strip())
            and not l.startswith("| # ") and not l.startswith("| 问题 ")]
    rules = re.findall("`((?:cookie|header|request)\\.[a-z-]+)`", todo)
    verdicts = {}
    probe_error = ""
    try:
        # 2.4.x 修复：原写法硬编码 `D:/CyberMate-Project/CyberMate`，在 worktree / CI / 别的克隆里
        # 会 import **别人那棵树**的 actions（两棵树同一天可能已经不同），
        # 于是这条判据实际是在用主树的答案验这棵树的报告。改成按脚本位置定根。
        root = str(Path(__file__).resolve().parent.parent)
        if root not in sys.path:
            sys.path.insert(0, root)
        from src import actions as A
        verdicts = {k: v.verdict for k, v in A.ACTIONS.items()}
    except Exception as exc:                                 # noqa: BLE001
        probe_error = "%s: %s" % (type(exc).__name__, exc)
    # 判不出 ≠ 通过：拿不到 verdict 时，只要清单里出现了规则 ID，就必须判失败。
    # 旧写法 `only_ms = None` 配 `only_ms is not False` 等于把"查不了"算成"过了"——
    # 与「门禁三态：不许把判不出说成干净」同源的病，只是长在门禁自己身上。
    only_ms = (all(verdicts.get(r, "?") in ("must-fix", "should-fix") for r in rules)
               if verdicts else None)
    ok3 = bool(rows) and len(rows) <= 10 and (only_ms is True or (only_ms is None and not rules))
    detail3 = "清单行=%d 规则=%d 仅must/should=%s" % (len(rows), len(rules), only_ms)
    if probe_error:
        detail3 += "｜判不出（%s）" % probe_error
    res.append(("③ 清单存在/仅 must|should/<=10 条", ok3, detail3))

    # ④ 一句话结论
    one = re.search(r"(\d+\s*份[^\n]{0,140}条信号[^\n]*)", concl)
    txt = one.group(1) if one else ""
    has_action = bool(re.search("立刻|尽快|要动|必须|建议", txt))
    has_ignore = bool(re.search("加固建议|可忽略|无需|按需", txt))
    res.append(("④ 一句话结论消解两种误读", bool(txt) and has_action and has_ignore,
                "要改=%s 可忽略=%s 原文=%s" % (has_action, has_ignore, txt[:70])))

    # ⑤ 同文件数字自洽（2.4.7-X1 后：明细块可合并，需按"块标题里的共 N 条"折算回 finding 数）
    n_concl = re.search(r"共\s*(\d+)\s*条信号", concl)
    n_summ = re.search(r"信号总数 \| (\d+)", summ)
    sev = {k: int(v) for k, v in re.findall(r"severity：(high|medium|low|info) \| (\d+)", summ)}
    blocks = re.findall(r"^#### `", md, re.M)
    merged = [int(n) for n in re.findall(r"^#### .*?（共\s*(\d+)\s*条", md, re.M)]
    # 一个标了"共 N 条"的块代表 N 条 finding，折算：块数 + Σ(N-1)
    n_detail = len(blocks) + sum(n - 1 for n in merged)
    # ⑤b：结论句里的分项/忽略数必须与两个桶的实际条数一致
    m_ign = re.search(r"## 可以忽略（(\d+) 条）", md)
    m_opt = re.search(r"## 有空再修（(\d+) 条）", md)
    m_cign = re.search(r"其中\s*(\d+)\s*条.*?已归入可忽略", concl)
    m_copt = re.search(r"(\d+)\s*条(?:加固建议|可选)", concl)
    b_ok = True
    b_bad = []
    if m_ign and m_cign and m_ign.group(1) != m_cign.group(1):
        b_ok = False
        b_bad.append("结论『其中 %s 条已归入可忽略』≠ 可以忽略节 %s 条"
                     % (m_cign.group(1), m_ign.group(1)))
    if m_opt and m_copt and m_opt.group(1) != m_copt.group(1):
        b_ok = False
        b_bad.append("结论『%s 条加固建议』≠ 有空再修节 %s 条"
                     % (m_copt.group(1), m_opt.group(1)))
    agg_sum = 0
    for line in agg.split("\n"):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and cells[2].isdigit():
            agg_sum += int(cells[2])
    nums = {"结论": int(n_concl.group(1)) if n_concl else None,
            "摘要": int(n_summ.group(1)) if n_summ else None,
            "sev之和": sum(sev.values()) if sev else None,
            "明细": n_detail, "聚之和": agg_sum}
    vals = [v for v in nums.values() if v is not None]
    res.append(("⑤ 同文件数字自洽", len(set(vals)) == 1 and b_ok,
                str(nums) + ("；" + "；".join(b_bad) if b_bad else "")))

    # ⑥ CSRF 提醒
    n_csrf = len(re.findall("CSRF", md))
    res.append(("⑥ 报告出现 CSRF 提醒 >= 1 次", n_csrf >= 1, "CSRF 出现 %d 次" % n_csrf))

    # ⑦ CSRF 族的 missing-httponly 不得进可执行清单（2.4.6-W1：Secure 保持 should-fix、
    #    SameSite 降 optional —— 整枚豁免已撤回，所以只对 httponly 规则判违规）
    names = ("_xsrf", "xsrf-token", "csrftoken", "__host-js_csrf", "__host-csrf", "_csrf", "csrf")
    offenders = []
    for line in agg.split("\n"):
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(cells) < 6:
            continue
        target = cells[1].lower()
        rule = cells[0].lower()
        verdict_cell = cells[5]
        if "httponly" in rule and any(n in target for n in names) \
                and re.search("现在就要动手|尽快修|必须|建议改", verdict_cell):
            offenders.append(cells[1])
    res.append(("⑦ CSRF 的 missing-httponly 不得进可执行清单（W1 口径）",
                not offenders, "违规目标 %s" % (offenders or "无")))

    for name, ok, ev in res:
        print("[%s] %s\n       支撑：%s" % ("PASS" if ok else "FAIL", name, ev))
    bad = sum(1 for _, ok, _ in res if not ok)
    print("\n合计 %d 项，PASS %d，FAIL %d" % (len(res), len(res) - bad, bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
