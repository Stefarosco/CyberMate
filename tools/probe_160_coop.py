"""1.6.0 P0-1 验收件：`header.missing-coop` 形态 × COEP 的 2×2 真值表。

为什么另写一个：`missing-coop` 的文案有两种形态（缺失 / 显式 unsafe-none）× 两个升档理由
（unsafe-none 自证 / COEP 白配），组合出四格，而**四格的期望输出各不相同**。合成语料里
"既配 COEP 又显式 unsafe-none"这格在真实语料里 0 次出现（3 批 749 条），只能靠本脚本验。

判据来自 4 BOT 的审计（`1.6.0-审计-coop真值表.md`）：
  A 缺失 + 无 COEP   → low    ｜不许出现 unsafe-none / COEP 白配字样
  B 缺失 + 有 COEP   → medium ｜必须出现「缺 COOP」（这一格真的缺，这句是对的）
  C unsafe-none/无COEP→ medium ｜必须「已声明」，**不许**出现「COOP 缺失」
  D unsafe-none/+COEP → medium ｜两个理由都要在，且**不许**出现「缺 COOP」「COOP 缺失」

用法：``python tools/probe_160_coop.py``，全过打印 OK，否则以 1 退出。
不注册进门禁（GATE_LABEL）：它要起 4 次报告子进程，属验收件不属门禁项。

注意：样本必须用**二进制**写。文本模式会把 `\\r\\n` 变成 `\\r\\r\\n`，响应行被顶歪，
解析失败 → 没有 finding → 断言全部"因为找不到对象"而跳过（2 BOT 踩过一次）。
所以每个语料先断言 `inputs == 1 and failed == 0`，再做形态断言 —— 不许空过。
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0          # 断言总数（分母）：换版本时分母会变，必须自打印


# `emit()` 里 `title=title or spec.title`（analyzer.py:606），`Finding.title: str` 非 Optional
# → 没传 title 的 emit 点会**静默拿到**这句静态话。它正是 C/D/E2 三格的假话。
STATIC_TITLE = "HTML 响应缺少 Cross-Origin-Opener-Policy"


def kind_of(name):
    """把失败按处置方式分组：缺字段 / 文案错 / 档位与措辞。"""
    if "必须存在" in name or "回落到" in name:
        return "数据层缺字段"
    if "文案" in name or "title" in name:
        return "文案错"
    return "档位/措辞"


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def make_raw(directory, headers):
    """写一份 HTML 响应；二进制写，避免 CRLF 被二次翻译。"""
    body = "<html><body>hi</body></html>"
    lines = ["HTTP/1.1 200 OK", "Content-Type: text/html",
             f"Content-Length: {len(body)}"] + list(headers)
    raw = ("GET /p HTTP/1.1\r\nHost: t.example\r\nAccept: */*\r\nConnection: close\r\n\r\n"
           + "\r\n".join(lines) + "\r\n\r\n" + body)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "in.raw").write_bytes(raw.encode("utf-8"))


def report_of(directory):
    out = Path(tempfile.mkdtemp()) / "r.json"
    proc = subprocess.run([PY, "-m", "src.report", str(directory),
                           "--format", "json", "--no-timestamp", "-o", str(out)],
                          cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-600:]
    return json.loads(out.read_text(encoding="utf-8"))


def coop_findings(payload):
    return [f for f in (payload.get("findings") or [])
            if f.get("rule_id") == "header.missing-coop"]


SEEN_SEVERITY = {}


def one_cell(name, headers, expect):
    """跑一格，返回 (payload, finding)。expect 是 {"severity":..., 若干断言}。"""
    tmp = Path(tempfile.mkdtemp()) / name
    make_raw(tmp, headers)
    payload = report_of(tmp)

    # 前置断言：样本必须真被吃掉，否则后面全是空过。
    inputs = payload.get("inputs")
    n_inputs = inputs if isinstance(inputs, int) else len(inputs or [])
    failed = payload.get("failed", 0)
    check(f"{name} · 前置：样本被解析（inputs=1/failed=0）",
          n_inputs == 1 and failed == 0, f"inputs={n_inputs} failed={failed}")

    hits = coop_findings(payload)
    check(f"{name} · 前置：产出了 missing-coop finding", len(hits) == 1,
          f"命中 {len(hits)} 条")
    if len(hits) != 1:
        return payload, None
    f = hits[0]
    rat = f.get("rationale") or ""
    _want = expect["severity"]
    _want_set = _want if isinstance(_want, tuple) else (_want,)
    check(f"{name} · severity ∈ {_want_set}",
          f.get("severity") in _want_set,
          f"实际 {f.get('severity')!r}")
    SEEN_SEVERITY[name] = f.get("severity")

    for want in expect.get("must", []):
        check(f"{name} · 文案必须含 {want!r}", want in rat, rat[:90] + "…")
    for bad in expect.get("forbid", []):
        check(f"{name} · 文案不许含 {bad!r}", bad not in rat, rat[:90] + "…")

    # 逐条 title。
    # 实测（快照 = 49c311d + 主管1 未提交的 3 个 src 文件）：
    #   findings[].title 存在；同一规则 header.missing-hsts 在 JSON 里产出 3 个不同 title
    #   （未声明 / 已声明但无效 / 被显式关闭）→ **title 天生可以按形态分叉**。
    # 早先版本我按「title 是规则级静态」写过断言，那是错的世界模型，已撤。
    title = f.get("title")
    if title is None:
        check(f"{name} · finding.title 必须存在（数据层）", False, "本锚 JSON 无 title 键")
    else:
        any_of = expect.get("title_must_any") or []
        if any_of:
            check(f"{name} · title 必须含其一 {any_of}",
                  any(w in title for w in any_of), title[:70])
        for want in expect.get("title_must", []):
            check(f"{name} · title 必须含 {want!r}", want in title, title[:70])
        for bad in expect.get("title_forbid", []):
            check(f"{name} · title 不许含 {bad!r}", bad not in title, title[:70])
        # 忘了传 title= 时 emit 会回落成静态那句 —— 与"文案写错"是两件事，分开报
        if expect.get("not_static"):
            check(f"{name} · title 不得回落到规则级静态句",
                  title != STATIC_TITLE, f"回落了：{title[:60]}")
        # 一句通吃两形态必然对其中一类是假话：两个方向都断
        check(f"{name} · title 不许同时覆盖两种形态",
              not (any(k in title for k in ("未声明", "缺少")) and
                   ("unsafe-none" in title or "已声明" in title)), title[:70])
    return payload, f


CELLS = [
    ("A_缺失_无COEP", [], {
        "severity": "low",
        "must": [],
        "forbid": ["unsafe-none", "白配"],
        "title_must_any": ["未声明", "缺少"],
        "title_forbid": ["unsafe-none", "已声明"],
    }),
    ("B_缺失_有COEP",
     ["Cross-Origin-Embedder-Policy: require-corp"], {
        "severity": "medium",
        "must": ["缺 COOP"],          # 这一格真的缺，这句必须留着
        "forbid": ["unsafe-none"],
        "title_must_any": ["未声明", "缺少"],
        "title_forbid": ["unsafe-none", "已声明"],
     }),
    ("C_unsafe-none_无COEP",
     ["Cross-Origin-Opener-Policy: unsafe-none"], {
        "severity": ("low", "medium"),  # 待裁决：真判据是"三格同档"，见 same_strength_guard
        "must": ["已声明"],            # 首句必须改成"已声明"
        "forbid": ["COOP 缺失"],       # 首句的假话
        "not_static": True,
        "title_must_any": ["已声明", "unsafe-none"],
        "title_forbid": ["缺少", "未声明", "COOP 缺失"],
     }),
    ("D_unsafe-none_有COEP",
     ["Cross-Origin-Opener-Policy: unsafe-none",
      "Cross-Origin-Embedder-Policy: require-corp"], {
        "severity": "medium",
        "must": ["unsafe-none", "白配", "理由 2 条"],   # 两个理由都要在，且可枚举
        "forbid": ["COOP 缺失", "缺 COOP"],             # 两个词分别在两句里，都要禁
        "not_static": True,
        "title_must_any": ["已声明", "unsafe-none"],
        "title_forbid": ["缺少", "未声明", "COOP 缺失"],
     }),
    # 真实语料 `wire_coop-param.raw` 的形态：`unsafe-none; report-to=default`。
    # 任何用「整串相等」判 unsafe-none 的实现都会漏掉这一格（不是假设，语料里就有）。
    ("E2_unsafe-none_带参数",
     ["Cross-Origin-Opener-Policy: unsafe-none; report-to=default"], {
        "severity": ("low", "medium"),  # 同 C：与 A 同强度，必须同档
        "must": ["已声明"],
        "forbid": ["COOP 缺失"],
        "not_static": True,
        "title_must_any": ["已声明", "unsafe-none"],
        "title_forbid": ["缺少", "未声明", "COOP 缺失"],
     }),
]


def same_strength_guard():
    """A／C／E2 三格**实际保护强度都是 0**（COOP 未生效）→ 档位必须一致。

    争议记录（2026-11-05，已裁决）：
      4 BOT 主张 C／E2 应为 medium（"声明了但关掉会给人假安全感"）；
      V2 主张三格同为 low，理由：A 是真缺、C 是显式关掉，**隔离强度相同**。
      按"缺得越明确、档位越低"定档，等于按读者心理定档而不是按风险定档。
      **4 BOT 接受这个等式**（A/C/E2 同 low），但把 D 拿出来单列，理由成立，见下。

    所以这里不写死档位，只断**三格相等**：将来定 low 还是 medium 都行，
    但必须一起动。写死某一个值会让"该一起动"这件事没人守 ——
    最坏结果是 A 改了、C 没改，同一份报告里同一份风险两个价。

    D 为什么**不进**这个等式（4 BOT 的反驳，V2 采纳）
    ------------------------------------------------
    D = `COOP: unsafe-none` + `COEP: require-corp`。COEP 的 require-corp **照旧生效**，
    但 COOP 未建立隔离 → 没有 CORP 的跨源资源被拦 → 图片/脚本/字体当场取不到。

    也就是说 D 不是"少一层防护"，而是**现在就已经坏**（用户能看见的功能故障）。
    "已发生可见故障"与"少一层防护"不是同一档，这是唯一站得住的升档理由 ——
    它跟"显式 vs 缺省"无关，也跟读者心理无关。

    一句话口径：**档位按"是否可观测功能故障"分裂，不按"显式 vs 缺省"分裂。**
    """
    keys = ("A_缺失_无COEP", "C_unsafe-none_无COEP", "E2_unsafe-none_带参数")
    got = {k: SEEN_SEVERITY.get(k) for k in keys}
    check("A／C／E2 同隔离强度必须同档位", len(set(got.values())) == 1, str(got))

    # D 单列：≥ medium，且必须严格高于 A/C/E2 那一档。
    # 写成不等式而不是写死 "medium"：写死只记住结论，不等式记住的是理由。
    _rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
    d_sev = SEEN_SEVERITY.get("D_unsafe-none_有COEP")
    others = [v for v in got.values() if v is not None]
    check("D（COEP 生效 + COOP 关掉 = 已在拦资源）档位 ≥ medium 且高于 A／C／E2",
          d_sev in _rank
          and _rank[d_sev] >= _rank["medium"]
          and bool(others) and all(_rank[d_sev] > _rank[o] for o in others if o in _rank),
          f"D={d_sev!r} ｜ A/C/E2={others}")


def static_title_guard():
    """`_RuleSpec` 的静态 title 是"遗忘时的安全网"，不许它自己断言某一种形态。

    实测（快照）：`title=title or spec.title` → 没传 title 的 emit 点静默拿到静态句。
    若静态句写「HTML 响应缺少 COOP」，安全网本身就成了陷阱：将来新增分支忘了传 title，
    降级的是一句假话，不是一句中立话。
    """
    src = (ROOT / "src" / "analyzer.py").read_text(encoding="utf-8")
    at = src.find('_RuleSpec("header.missing-coop"')
    block = src[at:at + 500]
    quoted = __import__("re").findall(r'"([^"]+)"', block)
    bad = [q for q in quoted if "缺少" in q and "Cross-Origin-Opener-Policy" in q]
    check("静态 · _RuleSpec 的 COOP title 必须形态中立（安全网不许断言一种形态）",
          not bad, f"仍断言缺头：{bad[0][:50]}" if bad else "")


def main():
    print("=== 1.6.0 P0-1 验收：missing-coop 2×2 真值表 ===")
    for name, headers, expect in CELLS:
        one_cell(name, headers, expect)
        print()

    # 第五组：形态可机器区分（同一份报告里两类并存）
    tmp = Path(tempfile.mkdtemp()) / "both"
    make_raw(tmp / "missing", [])
    make_raw(tmp / "unsafe", ["Cross-Origin-Opener-Policy: unsafe-none"])
    payload = report_of(tmp)
    hits = coop_findings(payload)
    check("E · 两类并存时产出 2 条", len(hits) == 2, f"命中 {len(hits)}")
    forms = sorted("unsafe-none" if "unsafe-none" in (h.get("evidence") or "").lower()
                   else "missing" for h in hits)
    check("E · evidence 可机器区分两种形态", forms == ["missing", "unsafe-none"], str(forms))

    print()
    print()
    static_title_guard()
    same_strength_guard()

    if FAILS:
        from collections import Counter
        groups = Counter(kind_of(n) for n in FAILS)
        print(f"未通过 {len(FAILS)} 项（" +
              " ／ ".join(f"{k} {v}" for k, v in groups.items()) + "）：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：四格 + 形态可区分 全部通过")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")   # 自报退出码：`python x.py | tail` 拿到的是 tail 的 rc
    raise SystemExit(_rc)
