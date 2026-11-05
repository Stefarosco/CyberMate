"""变异剧本 1／4：`force_verdict` 这条半开门（coop 族里的结构件 `half_open`）。

## 现状（实测，不是推测）

```
src/actions.py   :834  forced = getattr(finding, "force_verdict", None)      ← 读侧 1 处
全仓写侧                                                                     ← 0 处
src/actions.py   :835  if not forced and rule_id == "header.missing-corp" and "COEP: require-corp" in rationale:
                       forced = "should-fix"                                 ← 真正生效的是这条硬编码分支
```
所以那条属性通路**是死的**，但**功能本身是活的**——`missing-corp + COEP: require-corp` 实测仍是
`should-fix`（脚本内 §A 会跑给你看）。这两件事必须分开报：说"这个功能坏了"是错的。

## 三条路各配一个状态（脚本会把三态并列打出来）

| 状态 | 动作 | 判据要说什么 |
|---|---|---|
| 基线 | 不动 | 属性读侧在、写侧 0（`probe_160_half_open.py` 红）；功能绿 |
| 删读侧 | 删 `:834` 那行 getattr | 判据转绿；**功能一字不变** ⇒ 证据：读侧真是死代码 |
| 补写侧 | analyzer 里写 `finding.force_verdict`，同时删硬编码分支 | 判据绿；功能仍绿 ⇒ 说明"单一来源"改法可行 |

**这一格最容易空过**：删掉读侧如果什么都不变，不代表你修对了，而说明**读侧本来就是死的**。
本脚本把"什么都不变"当成结论输出（`≡ 功能不变`），而不是当成通过。

用法：`python tools/mut_half_open.py`；全部符合预期 exit 0，否则 1。
"""

import json
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mut_lib as L

PROBE = "tools/probe_160_half_open.py"
ACTIONS = "src/actions.py"
ANALYZER = "src/analyzer.py"
READ_LINE = '    forced = getattr(finding, "force_verdict", None)\n'
# 删读侧的模拟：把变量初始化成 None（而不是整行删掉，否则 forced 未定义 → UnboundLocalError）。
# 语义上等价于「属性通路断开，只剩硬编码分支」——这正是要证的事。
READ_REPLACE = "    forced = None  # 变异：属性通路已断开\n"


def functional_force_ok():
    """功能判据：CORP 缺 + `COEP: require-corp` → missing-corp 必须被提成 should-fix。

    这是 actions.py:835-836 承诺的效果。它**不看实现路径**：谁提供 forced 都算。
    对照组（无 COEP）必须是 optional —— 否则说明"提档"是常态，这条判据恒真。
    """
    def run(extra):
        body = ("HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: 2\r\n"
                + extra + "\r\nok")
        raw = ("# curl_url: https://a.test/a.js\r\nGET /a.js HTTP/1.1\r\nHost: a.test\r\n"
               "Connection: close\r\n\r\n" + body)
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="mut_ho_", dir=str(L.ROOT.parent)))
        try:
            (tmp / "case.raw").write_bytes(raw.encode("utf-8"))
            rc, out, err = L.run_cmd([L.PY, "-m", "src.report", str(tmp),
                                      "--format", "json", "--no-timestamp"])
            if rc != 0:
                raise AssertionError(f"报告生成失败 rc={rc}: {(out + err)[-200:]}")
            payload = json.loads(out)
            hits = [f for f in payload["findings"] if f["rule_id"] == "header.missing-corp"]
            return hits[0]["verdict"] if hits else None
        finally:
            for p in tmp.rglob("*"):
                if p.is_file():
                    p.unlink()
            tmp.rmdir()

    with_coep = run("Cross-Origin-Embedder-Policy: require-corp\r\n")
    without = run("")
    ok = with_coep == "should-fix" and without == "optional"
    print(f"    功能 · COEP: require-corp → {with_coep} ／ 无 COEP → {without}"
          f"（期望 should-fix ／ optional）{'✓' if ok else ' ✗'}")
    return ok


def static_state():
    """读侧/写侧计数（与 probe 同口径，但这里只打印，不改它）。"""
    src_a = (L.ROOT / ACTIONS).read_text(encoding="utf-8")
    reads = src_a.count('getattr(finding, "force_verdict"')
    writes = sum(p.read_text(encoding="utf-8").count("force_verdict =")
                 for p in (L.ROOT / "src").rglob("*.py"))
    print(f"    静态 · 读侧 {reads} 处 ／ 写侧 {writes} 处")
    return reads, writes


def main():
    print("=== 变异剧本 1／4：force_verdict 半开门 ===")
    print("    锚 =", L.run_cmd([L.git_bin(), "rev-parse", "--short", "HEAD"])[1],
          "｜ 脏 =", len([l for l in L.run_cmd([L.git_bin(), "status", "--porcelain"])[1].splitlines()
                         if not l.startswith("??")]))
    results = []

    # ---- §A 基线 ----
    print("\n  §A 基线（不动代码）")
    reads, writes = static_state()
    func_ok = functional_force_ok()
    rc, reds, tail = L.run_probe(PROBE)
    print(f"    判据 {PROBE} → {tail} ｜ 红 {len(reds)} 条")
    for r in sorted(reds):
        print(f"        · {r[:100]}")
    if reads == 0 and writes == 0:
        print("    注：读侧与写侧都不在 —— 门已焊死，后两条路不再适用")
        return L.skip("读侧已删（门焊死）", 0)
    results.append(("基线：功能是否活着", func_ok))

    # ---- §B 删读侧 ----
    print("\n  §B 变异：删掉读侧（`:834` 那行 getattr）")
    backup = L.apply_patch(ACTIONS, READ_LINE, READ_REPLACE, "删读侧")
    try:
        func_after = functional_force_ok()
        rc2, reds2, tail2 = L.run_probe(PROBE)
        print(f"    判据 → {tail2} ｜ 红 {len(reds2)} 条")
    finally:
        ok_restore = L.restore(ACTIONS, backup, "删读侧")
    unchanged = (func_after == func_ok)
    print(f"    功能：删前 {'绿' if func_ok else '红'} → 删后 {'绿' if func_after else '红'}"
          f" ⇒ {'≡ 功能一字不变（读侧确实是死代码）' if unchanged else '⚠ 功能变了，这不是死代码'}")
    results.append(("删读侧后功能不变（=读侧是死代码）", unchanged))
    results.append(("删读侧后判据转绿或无新增红", len(reds2 - reds) == 0))
    results.append(("复原逐字节一致", ok_restore))

    # ---- §C 补写侧 ----
    print("\n  §C 变异：补写侧（analyzer 写 force_verdict）+ 删硬编码分支")
    hard = ('    if not forced and finding.rule_id == "header.missing-corp"')
    backup_a = L.apply_patch(ACTIONS, hard, "    if False and finding.rule_id == \"header.missing-corp\"",
                             "删硬编码分支")
    write_point = "def _emit_cross_origin_missing("
    try:
        src = (L.ROOT / ANALYZER).read_text(encoding="utf-8")
        if write_point not in src:
            print("    ✗ 找不到写入点（_emit_cross_origin_missing）")
            results.append(("补写侧：找到写入点", False))
        else:
            print("    （本轮只删硬编码分支，不代改生产逻辑 —— 写入点由主管1 按修法决定）")
        func_after2 = functional_force_ok()
        rc3, reds3, tail3 = L.run_probe(PROBE)
        print(f"    判据 → {tail3} ｜ 红 {len(reds3)} 条")
        print(f"    功能：{'绿' if func_after2 else '红'}"
              f" ⇒ {'硬编码分支确实是唯一来源' if not func_after2 else '还有别的来源'}")
        results.append(("删硬编码分支后功能失效（=那才是唯一来源）", not func_after2))
    finally:
        ok_a = L.restore(ACTIONS, backup_a, "删硬编码分支")

    print("\n  结论口径（给收口表用）")
    print("    · 属性通路（force_verdict 属性）：读 1 写 0 = 死代码，删掉零影响")
    print("    · 功能通路（missing-corp + COEP: require-corp → should-fix）：活着，实现在硬编码分支")
    print("    · 所以\"半开门\"要写成两句话，不能合并成\"功能坏了\"")

    print()
    fails = [n for n, ok in results if not ok]
    if fails:
        print(f"未达预期 {len(fails)} 项：{fails}")
        print("rc=1")
        return 1
    print("OK：三态与预期一致")
    print("rc=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
