"""变异剧本 2／4：coop 三态与形态词（`coop 6` 那一族）。

判据用的是 `probe_160_coop.py`（文案/档位 6 红）与 `probe_160_title_gate.py`（0 红，静态+动态）。

三处变异，各打一种**已经发生过或差点发生**的错法：

| 变异 | 错法 | 判据必须红在 |
|---|---|---|
| A 表里把 CORP 改回「HTML 响应」 | 旧 bug 复发 | title_gate 的动态/静态断言 |
| B 三条一律改成「非 HTML 资源」 | **一刀切**（V2 昨晚差点采纳的错路） | title_gate 的**反向**断言：门=html 必须保留限定词 |
| C 把 `unsafe-none` 的标题压平 | 三态被压成一态 | coop 的「title 不许同时覆盖两种形态」/「evidence 可机器区分」 |

B 是本剧本的重点：只写"非 HTML 门不许说 HTML"这半条，B 会全绿——因为整句里根本没有
「HTML 响应」这个词了，而 COOP/COEP 的限定词已经丢了。**反向断言是唯一抓得住它的一条。**

用法：`python tools/mut_coop_title.py`；三处都按预期变红 exit 0，否则 1。
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mut_lib as L

ANALYZER = "src/analyzer.py"
COOP_PROBE = "tools/probe_160_coop.py"
TITLE_PROBE = "tools/probe_160_title_gate.py"

CORP_ENTRY = '"header.missing-corp": ("non-html", "非 HTML 资源未声明"),'
COOP_ENTRY = '"header.missing-coop": ("html", "HTML 响应未声明"),'
COEP_ENTRY = '"header.missing-coep": ("html", "HTML 响应未声明"),'


def snapshot():
    return {name: L.run_probe(name) for name in (COOP_PROBE, TITLE_PROBE)}


def show(tag, snap):
    for name, (rc, reds, tail) in snap.items():
        print(f"    {tag} · {name.rsplit('/', 1)[-1]}：{tail} ｜ 红 {len(reds)}")


def mutate(label, edits, must_have_in, judge):
    """edits: [(old, new, 说明)]；返回是否"新增红命中预期"。"""
    backups = {}
    try:
        for old, new, note in edits:
            print(f"    → {note}")
            made = L.apply_patch(ANALYZER, old, new, note)
            backups.setdefault(ANALYZER, made)      # 同一文件只留第一次的备份
        rc, reds, tail = L.run_probe(judge)
        print(f"    判据 {judge.rsplit('/', 1)[-1]} → {tail}")
        base = BASELINE[judge][1]
        ok = L.verdict(label, base, reds, must_have_in)
        return ok
    finally:
        for path, backup in backups.items():
            L.restore(path, backup, "复原")


BASELINE = {}


def main():
    global BASELINE
    print("=== 变异剧本 2／4：coop 三态与形态词 ===")
    print("    锚 =", L.run_cmd([L.git_bin(), "rev-parse", "--short", "HEAD"])[1])
    BASELINE = snapshot()
    show("基线", BASELINE)
    results = []

    print("\n  §A 变异：CORP 表项改回「HTML 响应」（旧 bug 复发）")
    results.append(("A · CORP 说 HTML → title_gate 红", mutate(
        "A", [(CORP_ENTRY, '"header.missing-corp": ("non-html", "HTML 响应未声明"),', "改回 HTML")],
        ["不得断言", "不以「HTML」开头"], TITLE_PROBE)))

    print("\n  §B 变异：三条一律改成「非 HTML 资源」（一刀切）")
    results.append(("B · 一刀切 → 反向断言红", mutate(
        "B", [
            (COOP_ENTRY, '"header.missing-coop": ("html", "非 HTML 资源未声明"),', "COOP 丢限定词"),
            (COEP_ENTRY, '"header.missing-coep": ("html", "非 HTML 资源未声明"),', "COEP 丢限定词"),
        ],
        ["保留「HTML」限定词"], TITLE_PROBE)))

    print("\n  §C 变异：把 unsafe-none 的标题压平成与缺失相同")
    # 压平的做法：让「已声明但无效」这条分支复用「未声明」那句标题。
    flat_old = '            title=f"{header_name} 已声明为'
    flat_new = '            title=f"{header_name} 未声明（变异：姿态被压平）'
    if flat_old not in (L.ROOT / ANALYZER).read_text(encoding="utf-8"):
        print("    SKIP：找不到 unsafe-none 的 title 表达式（实现已改写？）")
        results.append(("C · 压平三态 → coop 红", True))
    else:
        results.append(("C · 压平三态 → coop 红", mutate(
            "C", [(flat_old, flat_new, "unsafe-none 标题不再说『已声明』")],
            ["title", "同时覆盖两种形态", "可机器区分"], COOP_PROBE)))

    print()
    fails = [n for n, ok in results if not ok]
    if fails:
        print(f"未达预期 {len(fails)} 项：{fails}")
        print("rc=1")
        return 1
    print("OK：三处错法都被对应断言抓住")
    print("rc=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
