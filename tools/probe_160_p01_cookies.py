"""1.6.0 P0-1 验收件（二）：`cookie.missing-{httponly,samesite,secure}` 按口径 B。

口径依据（管理员已拍）：
  · `must-fix` = ① 暴露面由证据确证 ∩ ② 受影响对象已确证；缺一最高 should-fix。
  · 名字表只作提示：可降 `optional`、必须写明"名字推断，抓包未证实"；**不可升档、不可降 `ignore`**。
  · 三规则改后 `must-fix` 必须为 0；`impact` 里不许有完成态断言（除非同一子句带前提词）。

三份合成语料（名字是唯一变量）：
  ga    `_ga`   统计类名字（项目 `ANALYTICS_COOKIE_MARKERS` 认它）
  octo  `_octo` 会话类名字（项目 `_SESSION_COOKIE_NAMES` 认它）
  plain `foo`   两张表都不中 → 用途未确认

用法：``python tools/probe_160_p01_cookies.py``，全过打印 OK，否则以 1 退出。
不注册进门禁：它起 3 次报告子进程，属验收件。

两条防空过的硬约束（2 BOT / V2 都踩过）：
  1. 样本用**二进制**写，`\\r\\n` 不许被二次翻译；
  2. 断言前先验 `inputs==1 and failed==0` 且目标规则**确实产出了 finding**，
     否则"找不到对象"会被误读成"符合预期"。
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
CHECKS = 0          # 断言总数（分母）：换版本时分母会变，必须自打印

RULES = ("cookie.missing-httponly", "cookie.missing-samesite", "cookie.missing-secure")

# 完成态断言扫描：确定性/完成态词，除非同子句带前提词
CERTAIN = ("会", "确认", "已证实", "必然", "等于")
COND = ("若", "一旦", "可能", "取决于", "除非", "如果", "未确认", "未证实")
NEG = ("不会", "不能", "不必", "无法", "不等于", "不要", "不构成", "不再", "不含", "不需")
# 复合词里的"会"不是断言：**会话** / 机会 —— 不掩掉会把"会话类 Cookie"整句判成断言
MASK = ("会话", "机会")


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def make_raw(directory, cookie_line):
    body = "<html><body>hi</body></html>"
    lines = ["HTTP/1.1 200 OK", "Content-Type: text/html",
             f"Content-Length: {len(body)}", f"Set-Cookie: {cookie_line}"]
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


def findings_for(payload, rule_id):
    return [f for f in (payload.get("findings") or []) if f.get("rule_id") == rule_id]


def clauses(text):
    return [p.strip() for p in re.split(r"[。；;，,、]", text or "") if p.strip()]


def absolute_claims(text):
    """返回没有前提词的完成态子句（空列表=合格）。"""
    clean = text or ""
    for word in MASK:
        clean = clean.replace(word, "　")      # 掩掉复合词，位置留空避免粘连
    bad = []
    for c in clauses(clean):
        if any(k in c for k in COND):
            continue
        if any(k in c for k in NEG):
            continue
        if any(k in c for k in CERTAIN):
            bad.append(c)
    return bad


def cell(name, cookie_line):
    tmp = Path(tempfile.mkdtemp()) / name
    make_raw(tmp, cookie_line)
    payload = report_of(tmp)
    inputs = payload.get("inputs")
    n_inputs = inputs if isinstance(inputs, int) else len(inputs or [])
    check(f"{name} · 前置：样本被解析（inputs=1/failed=0）",
          n_inputs == 1 and payload.get("failed", 0) == 0,
          f"inputs={n_inputs} failed={payload.get('failed', 0)}")
    got = {r: findings_for(payload, r) for r in RULES}
    for r in RULES:
        check(f"{name} · 前置：{r} 产出 finding", len(got[r]) == 1, f"命中 {len(got[r])}")
    return {r: (hits[0] if len(hits) == 1 else None) for r, hits in got.items()}, payload


def verdict_of(f):
    return f.get("verdict") if f else None


def main():
    print("=== 1.6.0 P0-1 验收（二）：三条 Cookie 规则按口径 B ===")

    ga, _ = cell("ga", "_ga=abc123; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/")
    print()
    octo, _ = cell("octo", "_octo=abc123; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/")
    print()
    plain, _ = cell("plain", "foo=abc123; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/")
    print()

    # ---- 口径 B 的共同判据：三条规则一律 must-fix == 0 ----
    for tag, got in (("ga", ga), ("octo", octo), ("plain", plain)):
        for r in RULES:
            check(f"{tag} · {r} 不得是 must-fix（口径 B）",
                  verdict_of(got[r]) != "must-fix", f"实际 {verdict_of(got[r])!r}")

    # ---- httponly：统计类降 optional + 写明名字推断；会话类保持；未知保持但说未确认 ----
    h = ga["cookie.missing-httponly"]
    check("ga · httponly 降为 optional（统计类名字）",
          verdict_of(h) == "optional", f"实际 {verdict_of(h)!r}")
    check("ga · httponly 文案写明『名字推断』", h and "名字推断" in (h.get("rationale") or ""),
          (h.get("rationale") or "")[:80])
    h2 = octo["cookie.missing-httponly"]
    check("octo · httponly 保持 should-fix（会话类名字）",
          verdict_of(h2) == "should-fix", f"实际 {verdict_of(h2)!r}")
    h3 = plain["cookie.missing-httponly"]
    check("plain · httponly 保持 should-fix（用途未确认）",
          verdict_of(h3) == "should-fix", f"实际 {verdict_of(h3)!r}")
    check("plain · httponly 文案写明未确认/名字推断",
          h3 and ("未确认" in (h3.get("rationale") or "") or "名字推断" in (h3.get("rationale") or "")),
          (h3.get("rationale") or "")[:80])

    # ---- samesite：必须写现代默认 Lax 的实际行为 ----
    s = ga["cookie.missing-samesite"]
    imp = (s or {}).get("impact") or ""
    check("ga · samesite impact 写了现代默认 Lax", "Lax" in imp, imp[:90])
    check("ga · samesite impact 说明『跨站顶层 GET 导航仍会带』",
          ("顶层" in imp or "导航" in imp), imp[:90])
    check("ga · samesite impact 不再笼统说『可被用于跨站请求伪造』",
          "可被用于跨站请求伪造" not in imp, imp[:90])

    # ---- secure：按 B 全降 should-fix + impact 改条件式 ----
    for tag, got in (("ga", ga), ("octo", octo), ("plain", plain)):
        sec = got["cookie.missing-secure"]
        check(f"{tag} · secure 必须是 should-fix（口径 B 全降）",
              verdict_of(sec) == "should-fix", f"实际 {verdict_of(sec)!r}")
        sim = (sec or {}).get("impact") or ""
        check(f"{tag} · secure impact 删掉断言句『会在明文链路上被发送』",
              "会在明文链路上被发送" not in sim, sim[:90])
        check(f"{tag} · secure impact 改成条件式（含『若』且点名明文/HTTP）",
              "若" in sim and ("明文" in sim or "HTTP" in sim), sim[:90])

    # ---- 共同判据：impact / rationale 不得有完成态断言 ----
    for tag, got in (("ga", ga), ("octo", octo), ("plain", plain)):
        for r in RULES:
            f = got[r]
            if not f:
                continue
            for field in ("impact", "rationale"):
                bad = absolute_claims(f.get(field) or "")
                check(f"{tag} · {r} · {field} 无完成态断言",
                      not bad, f"命中 {bad[:2]}")

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：三条规则按口径 B 全部符合")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")   # 自报退出码：`python x.py | tail` 拿到的是 tail 的 rc
    raise SystemExit(_rc)
