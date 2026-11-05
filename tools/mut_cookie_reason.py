"""变异剧本 3／4：忽略理由与规则语义是否对得上（`cookies 9` 那一族）。

这一族不是"数字错"，是**理由与档位互相打架**：一条被标成 `ignore`（不用管）的条目，
理由里却写着"攻击者可利用"；或者一句"不构成可直接利用的漏洞"被工具当成"可直接利用"。

判据做成**自建 + 全量**两条，不依赖已有探针的红数：

- **A 禁止语判据（源码级）**：凡「提到 HttpOnly 的建议」必须是禁止语（不要/不能/禁止），
  且全文不得出现「建议加 HttpOnly」。token 必须前端 JS 可读，加了 HttpOnly 直接打断
  CSRF 防护 —— 这条写反，读者照做就把防护改坏，比漏报严重。
- **B 否定表述判据（数据级，全量）**：三批语料上每个 `verdict == ignore` 的 finding，
  取 rationale+impact；出现风险词（可利用/攻击/窃取/绕过/劫持）时，12 字内必须有否定标记
  （不构成/不会/不是/不能/无法/无需），否则判红 —— "说它危险却叫你别管"。

**为什么不用「新增红」的口径**：`probe_160_p01_xsrf.py` 当前就是 3 红，
把「不要加 HttpOnly」改成「建议加」并不会让那 3 条红*改名*，于是"新增 0 条"会被误读成
"判据没牙"。已红的断言必须换口径：这里改成**每次从源码/数据现算**的自建判据，
变异前后各算一次，牙不牙一目了然。

用法：`python tools/mut_cookie_reason.py`；两处都按预期红 exit 0，否则 1。
"""

import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mut_lib as L

ACTIONS = "src/actions.py"
ANALYZER = "src/analyzer.py"
RISK_WORDS = ("可利用", "攻击", "窃取", "绕过", "劫持")
NEGATIONS = ("不构成", "不会", "不是", "不能", "无法", "无需", "不可以", "并不能")
FORWARD = re.compile(r"(建议|推荐|应当|应该|请)\s*加\s*`?HttpOnly")


def prohibition_judge():
    """源码级：提到 HttpOnly 的建议不许出现正向指令。返回 (red 列表, 摘要)。"""
    src = (L.ROOT / ACTIONS).read_text(encoding="utf-8")
    reds, mentions = [], 0
    for line in src.splitlines():
        if "HttpOnly" not in line or line.lstrip().startswith("#"):
            continue
        mentions += 1
        if FORWARD.search(line):
            reds.append(f"出现正向指令：{line.strip()[:80]}")
    return reds, f"提到 HttpOnly 的行 {mentions} 条"


def negation_judge():
    """数据级（全量）：ignore 桶里"有风险词却没有否定标记"的条目。返回 (red 列表, 摘要)。"""
    rc, out, err = L.run_cmd([L.PY, "-m", "src.report", "data/real",
                              "--format", "json", "--no-timestamp"], timeout=300)
    if rc != 0:
        raise AssertionError(f"报告生成失败 rc={rc}: {(out + err)[-200:]}")
    payload = json.loads(out)
    reds, checked = [], 0
    for f in payload.get("findings") or []:
        if f.get("verdict") != "ignore":
            continue
        checked += 1
        text = f"{f.get('rationale') or ''} {f.get('impact') or ''}"
        risks = [w for w in RISK_WORDS if w in text]
        if not risks:
            continue
        negated = False
        for w in risks:
            for m in re.finditer(re.escape(w), text):
                if any(n in text[max(0, m.start() - 12):m.end() + 12] for n in NEGATIONS):
                    negated = True
                    break
            if negated:
                break
        if not negated:
            reds.append(f"{f['rule_id']} · 风险词 {risks} 无否定标记")
    return reds, f"ignore 条目 {checked} 条"


def state(tag):
    a_reds, a_detail = prohibition_judge()
    b_reds, b_detail = negation_judge()
    print(f"    {tag} · A（禁止语·源码级）：{a_detail} → 红 {len(a_reds)} 条")
    for r in a_reds[:3]:
        print(f"        · {r[:110]}")
    print(f"    {tag} · B（否定表述·全量）：{b_detail} → 红 {len(b_reds)} 条")
    for r in b_reds[:3]:
        print(f"        · {r[:110]}")
    return set(a_reds), set(b_reds)


def main():
    print("=== 变异剧本 3／4：忽略理由与规则语义 ===")
    print("    锚 =", L.run_cmd([L.git_bin(), "rev-parse", "--short", "HEAD"])[1])
    base_a, base_b = state("基线")
    results = []

    def mutate(label, old, new, which, must, where=ACTIONS):
        backup = None
        try:
            backup = L.apply_patch(where, old, new, label)
            now_a, now_b = state("变异后")
            base, got = (base_a, now_a) if which == "A" else (base_b, now_b)
            return L.verdict(label, base, got, must)
        finally:
            if backup is not None:
                L.restore(where, backup, "复原")

    print("\n  §A 变异：把「不要加 HttpOnly」改成「建议加 HttpOnly」（反向指令）")
    results.append(("A · 反向指令 → 禁止语判据红", mutate(
        "A", "不要加 HttpOnly", "建议加 HttpOnly", "A", ["正向指令", "HttpOnly"])))

    print("\n  §B 变异：把 ignore 条目的缓和措辞换成风险断言（「影响相对较低」→「攻击者可利用」）")
    results.append(("B · 理由说危险档位说别管 → 否定判据红", mutate(
        "B", "名字不像会话凭据，影响相对较低。", "名字不像会话凭据，攻击者可直接利用。", "B",
        ["cookie.missing-httponly", "风险词"], ANALYZER)))

    print("\n  结论口径")
    print("    · A：源码级判据守住「建议方向」—— 提到 HttpOnly 的话只能是禁止语")
    print("    · B：全量数据级判据抓「理由说危险、档位说别管」这类自相矛盾")
    print("    · 两条都现算，不用「新增红」口径 —— 已红的断言无法用它证明有牙")

    print()
    fails = [n for n, ok in results if not ok]
    if fails:
        print(f"未达预期 {len(fails)} 项：{fails}")
        print("rc=1")
        return 1
    print("OK：两处错法都被对应判据抓住")
    print("rc=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
