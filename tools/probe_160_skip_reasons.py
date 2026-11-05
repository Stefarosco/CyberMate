"""1.6.0 验收件（七）：`skipped` 的**理由**必须机器可读（可信度）。

发现过程：`inputs[].coverage` 只给状态（`not-applicable` / `skipped` / …），**不给理由**；
而 `ctx.skip(rule_id, reason)` 计算出来的理由是有的，它落在
`Markdown` 的「skipped 原因（逐条）」表里（`| 输入 | 规则 | 原因 |`）。

于是同一条报告出现两套可得性：

    人读 Markdown  → 能看到「为什么跳过」（例：传输方式未知（https_hint=None），无法判断 HSTS 是否生效）
    机器读 JSON    → 只有字符串 "skipped"，理由丢了

1.6.0 审的是"可信度"：**客户问「为什么这条没查」时，答案不能只活在渲染层。**
本件因此断四件事：

  1. 前置：Markdown 的「skipped 原因」表里**每一行都有非空原因**（不许出现空原因行）
  2. 前置：Markdown 表里的 (输入, 规则) 对 == JSON coverage 里标为 skipped 的对（两边必须同源）
  3. **JSON 必须暴露 skipped 理由**（`inputs[].skip_reasons[rule] = [...]`）—— 现在缺
  4. 三批合计量化：多少对是 skipped（给人一个分母）

用法：``python tools/probe_160_skip_reasons.py``，全过打印 OK，否则以 1 退出。不上门禁。
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0
CORPORA = ("real", "wire", "wire-tls")

TABLE_ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*(.*?)\s*\|$")


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def run(dataset, fmt):
    proc = subprocess.run([PY, "-m", "src.report", f"data/{dataset}",
                           "--format", fmt, "--no-timestamp"],
                          cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-500:]
    return proc.stdout


def md_reasons(md):
    """只解析「skipped 原因（逐条）」那张表 → {(input, rule): reason}。"""
    at = md.find("skipped 原因")
    if at < 0:
        return {}
    out = {}
    for line in md[at:].splitlines():
        m = TABLE_ROW.match(line.strip())
        if not m:
            continue
        name, rule, reason = m.group(1), m.group(2), m.group(3)
        # Markdown 把理由渲染成行内代码（前后带反引号），JSON 里是裸字符串 ——
        # 比较前去掉包裹符，否则"逐条相同"会永远失败（格式差异冒充内容差异）。
        out[(name, rule)] = reason.strip().strip("`").strip()
    return out


def json_skip_reasons(payload):
    """从 JSON 取 skipped 理由。**两种形态都接受**：

      · 顶层扁平列表   skip_reasons = [{"input","rule_id","reason"}, …]
      · 逐输入字典     inputs[i].skip_reasons = {rule_id: [reason, …]}

    早先本件只认第二种，于是把一个"用第一种实现"的正确补丁判成红 ——
    **断言钉的是字段位置而不是"理由有没有出口"**，那是假红。改法：形态中立，内容对齐。
    """
    out = {}
    top = payload.get("skip_reasons")
    if isinstance(top, list):
        for row in top:
            if isinstance(row, dict) and row.get("input") and row.get("rule_id"):
                out[(row["input"], row["rule_id"])] = (row.get("reason") or "")
    for item in payload.get("inputs") or []:
        label = item.get("label") or item.get("input")
        per = item.get("skip_reasons")
        if isinstance(per, dict):
            for rule, reasons in per.items():
                text = reasons if isinstance(reasons, str) else "；".join(str(x) for x in (reasons or []))
                out[(label, rule)] = text
    return out


def json_skipped(payload):
    pairs = set()
    for item in payload.get("inputs") or []:
        label = item.get("label") or item.get("input")
        for rule, status in (item.get("coverage") or {}).items():
            if status == "skipped":
                pairs.add((label, rule))
    return pairs


def one(dataset):
    payload = json.loads(run(dataset, "json"))
    md = run(dataset, "markdown")
    md_map = md_reasons(md)
    js_pairs = json_skipped(payload)

    check(f"{dataset} · 前置：Markdown 有 skipped 原因表", bool(md_map), f"{len(md_map)} 行")
    empty = [k for k, v in md_map.items() if not v.strip()]
    check(f"{dataset} · Markdown 每行都有非空原因", not empty, f"空原因 {len(empty)} 行：{empty[:3]}")

    # 两边同源：JSON 标 skipped 的对，Markdown 必须给理由
    only_json = sorted(js_pairs - set(md_map))
    check(f"{dataset} · JSON 标 skipped 的对在 Markdown 里都有理由",
          not only_json, f"缺 {len(only_json)} 对：{only_json[:3]}")

    # JSON 侧：必须能读到理由（形态中立），且与 Markdown 逐条相同
    js_map = json_skip_reasons(payload)
    check(f"{dataset} · JSON 必须暴露 skipped 的理由（顶层或逐输入，形态不限）",
          bool(js_map) if md_map else True,
          "JSON 里取不到任何 skip_reasons" if not js_map and md_map else f"{len(js_map)} 条")
    if js_map and md_map:
        check(f"{dataset} · JSON 与 Markdown 的理由**逐条相同**",
              js_map == md_map, f"键差异 {len(set(js_map) ^ set(md_map))} 个")
        empty_js = [k for k, v in js_map.items() if not v.strip()]
        check(f"{dataset} · JSON 里的理由不得为空", not empty_js, f"空 {len(empty_js)} 条")
    elif md_map:
        # 前置不成立时把"没跑"说出来，别让断言数悄悄变少（12 vs 18 会被当成松紧变化）
        print(f"    {dataset} · 逐条相同/非空 两条**未执行**：JSON 侧取不到理由（前置不成立）")
    return len(js_pairs)


def main():
    print("=== 1.6.0 验收（七）：skipped 的理由必须机器可读 ===")
    total = 0
    for dataset in CORPORA:
        total += one(dataset)
        print()
    print(f"三批合计 skipped 对：{total}")
    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        print("\n注：理由本身没丢（Markdown 里逐条写着），缺的是 JSON 出口。")
        return 1
    print("OK：Markdown 与 JSON 两侧都能读到 skipped 理由")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")
    raise SystemExit(_rc)
