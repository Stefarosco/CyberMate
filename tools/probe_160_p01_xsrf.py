"""1.6.0 P0-1 验收件（四）：CSRF token Cookie 的例外链（`_xsrf`）。

例外链是**最容易被写错方向**的地方：一条 `ignore` 如果放得太宽，会整枚 Cookie 静默；
放得太窄，又会让客户给 CSRF token 加 HttpOnly、直接打断防护。本件钉三条：

  1. `_xsrf` 的 `missing-httponly` → `verdict == "ignore"`
  2. **写出为什么不能加**（前端 JS 要读 token 回显到请求头，加了打断防护）——
     而且这句话必须落在读者先看到的那一段里，不许与 verdict 互相矛盾
  3. **反向锚**：同一枚 `_xsrf` 的 `missing-secure` 仍须 `should-fix`（只豁免那一维，不许整枚豁免）

另有两条增强（4BOT 补）：
  4. 反向锚（整枚豁免检测）：同一枚 `_xsrf` 的**任何其它** `cookie.*` 规则不得是 `ignore`
  5. 对照：非 CSRF 名字（`sid`）的 `missing-httponly` 必须仍是 `should-fix` —— 证明例外按名字生效，不是全局

静态守卫（V2 ④ 的落库要求）：
  6. `cookie.missing-secure` 在 `effective_action` 里**不得**再出现 `replace(action, verdict=...)`
     —— 两维规则落地后基档就是 `should-fix`，A2 那条分支成了空转的第二个档位来源。

**样本是人工构造的，不冒充真实抓包**：`_xsrf` 故意给 `Expires=2031`，只为让
`expires-too-long` 也产出 finding，用来验 ④ 那条「不许整枚豁免」的反向锚。
真实语料里 `_xsrf` 的过期时间不是这个形态 —— 别把本件当"真实命中样本"引用。

用法：``python tools/probe_160_p01_xsrf.py``，全过打印 OK，否则以 1 退出。不上门禁。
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


def report_for(name, cookie_line):
    tmp = Path(tempfile.mkdtemp()) / name
    make_raw(tmp, cookie_line)
    out = Path(tempfile.mkdtemp()) / "r.json"
    proc = subprocess.run([PY, "-m", "src.report", str(tmp),
                           "--format", "json", "--no-timestamp", "-o", str(out)],
                          cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-600:]
    payload = json.loads(out.read_text(encoding="utf-8"))
    inputs = payload.get("inputs")
    n_inputs = inputs if isinstance(inputs, int) else len(inputs or [])
    check(f"{name} · 前置：样本被解析（inputs=1/failed=0）",
          n_inputs == 1 and payload.get("failed", 0) == 0,
          f"inputs={n_inputs} failed={payload.get('failed', 0)}")
    return {f["rule_id"]: f for f in (payload.get("findings") or [])
            if f.get("rule_id", "").startswith("cookie.")}


EXPIRED = "Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/"


def static_guard():
    """静态守卫：`cookie.missing-secure` 不许再有第二个 `replace(action, verdict=...)`。"""
    src = (ROOT / "src" / "actions.py").read_text(encoding="utf-8").splitlines()
    hits = []
    for index, line in enumerate(src):
        if "cookie.missing-secure" in line:
            window = "\n".join(src[index:index + 5])
            if "replace(action, verdict=" in window:
                hits.append(index + 1)
    check("静态 · cookie.missing-secure 不得再有 replace(action, verdict=…)",
          not hits, f"命中行号 {hits}" if hits else "")


def main():
    print("=== 1.6.0 P0-1 验收（四）：CSRF token Cookie 例外链（_xsrf）===")

    xsrf = report_for("xsrf", f"_xsrf=abc123; {EXPIRED}")
    print()

    httponly = xsrf.get("cookie.missing-httponly")
    check("前置：_xsrf 产出了 missing-httponly", httponly is not None)
    if httponly:
        check("① _xsrf · missing-httponly == ignore",
              httponly.get("verdict") == "ignore", f"实际 {httponly.get('verdict')!r}")
        rat = httponly.get("rationale") or ""
        how = httponly.get("how") or ""
        # ② 为什么不能加：读者先看 rationale，再看 how —— 两处至少 rationale 要说清
        check("② _xsrf · rationale 写明『不能加 HttpOnly』+ 理由",
              ("不能加" in rat or "不要加" in rat or "不许" in rat)
              and ("CSRF" in rat or "前端" in rat or "token" in rat),
              rat[:100])
        check("② _xsrf · how 同样写明理由（前端 JS 读取 / 打断防护）",
              ("前端" in how and "读取" in how) or "打断" in how, how[:100])
        # 反例：rationale 若把它描述成"普通 Cookie、影响较低"，就是与 verdict 打架
        # 「普通 Cookie」单独出现是合法的（_EXPIRES_UNKNOWN 就用它）；
        # 与「影响相对较低」组合才是"引导读者去补 HttpOnly"。
        # 注意这两个写法在逻辑上等价 —— 组合式已含后者 —— 所以只留一条断言（总数 13）。
        check("② _xsrf · rationale 不得以『影响相对较低』定性（禁组合）",
              "影响相对较低" not in rat and not ("普通 Cookie" in rat and "影响相对较低" in rat),
              rat[:100])
        # 「建议加 HttpOnly」式指令：**必须按动词判**，不能按子串判。
        # 原写法是 `"加 HttpOnly" not in rat` —— 它把"**不能**加 HttpOnly"也判红，
        # 而这正是我们要让客户看到的那句话（_xsrf 加了就打断登录）。
        #
        # 动词表刻意**不含「请」「应」**：它们撞常见词 —— 实测「**请求**头或表单，
        # 不能加 HttpOnly」被判成了指令，因为 `请` 命中了 `请求`。这与 `nid`
        # 撞 `jsessionid` 是同一族的子串陷阱，结论同一条：判据要按词位、不按子串。
        def _has_directive(text):
            return bool(re.search(
                r"(?<![不无禁和或])(建议|应该|需要|可以|务必|最好|记得)"
                r"[^。；\n]{0,16}?加\s*HttpOnly", text)) or bool(re.search(
                r"(?<![不无禁])加\s*HttpOnly\s*(?:即可|就行|即可解决)", text))

        # 判据自检（反向锚）：先证明它抓得住真指令，再拿它判产品文案。
        # 只断"产品文案里没出现指令"不够 —— 一个永远返回 False 的判据也全绿。
        check("② · 判据自检：真指令必红、否定式不误伤",
              _has_directive("建议给这枚 Cookie 加 HttpOnly")
              and not _has_directive("**不能加 HttpOnly** —— 加了前端读不到 token")
              and not _has_directive("不建议加 HttpOnly")
              and not _has_directive("回填到请求头或表单，不能加 HttpOnly"))
        check("② _xsrf · rationale 不得出现『建议加 HttpOnly』式指令",
              not _has_directive(rat), rat[:100])
        # ③ 必须明写"不是漏配"，而且**只认 rationale**：
        #    how = "怎么改"（会被 effective_action 的 replace 覆盖），
        #    rationale = "为什么这样判"（定性句的家）。
        check("② _xsrf · rationale 必须明写『不是漏配』",
              ("不是漏配" in rat) or ("按不加记录" in rat), rat[:120])

    # ③ 反向锚：只豁免那一维
    secure = xsrf.get("cookie.missing-secure")
    check("③ 反向锚 · 同一枚 _xsrf 的 missing-secure 仍是 should-fix",
          secure is not None and secure.get("verdict") == "should-fix",
          f"实际 {(secure or {}).get('verdict')!r}")

    # ④ 反向锚：整枚豁免检测
    others = {rid: f.get("verdict") for rid, f in xsrf.items()
              if rid != "cookie.missing-httponly"}
    check("④ 反向锚 · 其它 cookie.* 规则不得是 ignore（不许整枚豁免）",
          all(v != "ignore" for v in others.values()), str(others))

    # ⑤ 对照：例外按名字生效
    print()
    plain = report_for("sid", f"sid=abc123; {EXPIRED}")
    sid_httponly = plain.get("cookie.missing-httponly")
    check("⑤ 对照 · 非 CSRF 名字（sid）的 missing-httponly 仍是 should-fix",
          sid_httponly is not None and sid_httponly.get("verdict") == "should-fix",
          f"实际 {(sid_httponly or {}).get('verdict')!r}")

    # ⑥ 静态守卫
    print()
    static_guard()

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：CSRF 例外链与两条反向锚全部符合")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")   # 自报退出码：`python x.py | tail` 拿到的是 tail 的 rc
    raise SystemExit(_rc)
