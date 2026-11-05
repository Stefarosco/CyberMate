"""1.6.0 验收件（八）：**门槛与 title 的形态词不得互斥**（构造性判据）。

为什么单独一件：CORP 这条不是"命中里挑出几条假话"，而是**构造上必然假**：

    analyzer.py   CORP 的门：  if is_2xx and not is_html:        ← 只可能在"非 HTML"时产生
    analyzer.py   共用 emit：  title=… else f"HTML 响应未声明 {header_name}"  ← 写死"HTML 响应"

`not is_html` 与「HTML 响应」互斥 ⇒ 该规则的**每一条** finding 的 title 都与前提矛盾，
不需要抽样。这类缺陷用"抽查 title 对不对"是抓不全的（抽查会漏掉"恰好没命中"的规则）。

本件断（数据层，能做的部分）：
  1. 前置：三批语料上确有 `header.missing-corp` 命中
  2. **`header.missing-corp` 的 title 不得含「HTML 响应」** —— 现在红

**做不了的另一半（必须说出来）**：V2 建议的反向锚是
「assert is_html == False  且  assert "HTML 响应" not in title」。
前半句在 JSON 里**做不到** —— `findings[]` 没有 content-type / is_html 字段，
只有 `evidence=HTTP/1.1 200 OK`。所以本件只能断后半句；前半句要么加字段，要么在
静态层断（CORP 调用点必须显式传形态词）。判不出就写判不出，不假装断全。

用法：``python tools/probe_160_title_gate.py``，全过打印 OK，否则以 1 退出。不上门禁。
"""

import json
import subprocess
import sys

ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0
CORPORA = ("real", "wire", "wire-tls")

# (rule_id, 门槛互斥的形态词) —— 门槛排除什么，title 就不许断言什么
GATE_EXCLUDES = (
    ("header.missing-corp", "HTML 响应"),      # 门：not is_html
)


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def findings(dataset):
    proc = subprocess.run([PY, "-m", "src.report", f"data/{dataset}",
                           "--format", "json", "--no-timestamp"],
                          cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-400:]
    return json.loads(proc.stdout).get("findings") or []


def static_guard():
    """静态层断「门 ⊥ 形态词」，以及「形态词只有一个来源」。

    为什么必须补这一半：数据层只能证明"现在这批是绿的"。真正防复发的是
    **门与措辞在同一张表里、且调用点从表里取**；否则下一笔改门（CORP 扩到 HTML）
    或改措辞（有人把 CORP 那句改回「HTML 响应」）都不会被数据层抓到。
    """
    sys.path.insert(0, str(ROOT / "src"))
    import analyzer

    table = getattr(analyzer, "CROSS_ORIGIN_TITLE_TYPE", None)
    check("静态：analyzer 里存在形态词表 CROSS_ORIGIN_TITLE_TYPE", isinstance(table, dict))
    if not isinstance(table, dict):
        return

    for rule_id, _word in GATE_EXCLUDES:
        check(f"静态：{rule_id} 在形态词表里", rule_id in table)

    for rule_id, (gate, word) in sorted(table.items()):
        if gate == "non-html":
            check(f"静态：{rule_id} 的门是 non-html，形态词不得以「HTML」开头",
                  not word.startswith("HTML"), f"实际「{word}」")
        elif gate == "html":
            check(f"静态：{rule_id} 的门是 html，形态词必须保留「HTML」限定词",
                  word.startswith("HTML"), f"实际「{word}」")
        else:
            check(f"静态：{rule_id} 的门取值落在 {{html, non-html}}", False, f"实际 {gate!r}")

    src = (ROOT / "src" / "analyzer.py").read_text(encoding="utf-8")
    reads = src.count("CROSS_ORIGIN_TITLE_TYPE[rule_id][1]")
    check("静态：调用点从形态词表取（≥2 处 emit），不是自己拼字面量",
          reads >= 2, f"命中 {reads} 处")
    check("静态：共用 helper 里不再写死「HTML 响应未声明 {header_name}」",
          'HTML 响应未声明 {header_name}' not in src)


def main():
    print("=== 1.6.0 验收（八）：门槛与 title 形态词不得互斥 ===")
    total = 0
    for rule_id, word in GATE_EXCLUDES:
        for dataset in CORPORA:
            hits = [f for f in findings(dataset) if f.get("rule_id") == rule_id]
            total += len(hits)
            if not hits:
                print(f"    {dataset} · {rule_id}：0 条（该规则在本批不适用，无断言）")
                continue
            bad = [f for f in hits if word in (f.get("title") or "")]
            check(f"{dataset} · {rule_id} 的 title 不得断言「{word}」（门槛已排除该形态）",
                  not bad, f"{len(bad)}/{len(hits)} 条违反 ｜ 例：{bad[0].get('title') if bad else ''}")
    print(f"\n该规则三批合计命中 {total} 条")
    static_guard()
    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：没有与门槛互斥的 title")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")
    raise SystemExit(_rc)
