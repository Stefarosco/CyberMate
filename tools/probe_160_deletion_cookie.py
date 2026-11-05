"""1.6.0 验收件（十）：**删除型 Cookie 不报缺属性**，且不是把整个 cookie 族关掉。

背景（`3ce1e20`）：`Set-Cookie: sid=; Max-Age=0` 是**删除指令**——它并不携带一个要
长期保存的 cookie，报「缺 HttpOnly / 缺 Secure / 缺 SameSite / 有效期过长」是在要求
给一个正在被删掉的东西加属性。修法是把这四条判定记成 `not-applicable`。

本件断四件事，缺一条都会让"修好了"变成空话：

  1. **可达**：受控样本 `data/v16-deletion/` 上，四条判定确实落到 `not-applicable`
     —— 否则"改了没生效"和"改了但语料里没有这种形态"分不清
  2. **不是整族关掉**（反向控制）：临时造一份**活 cookie**（`sid=abc; Path=/`，无
     Max-Age/Expires），同一批判定必须**恢复 hit**。只断 ① 会被"直接跳过所有 cookie"
     骗过——那种改法能让 ① 全绿而功能没了
  3. **命中侧**：删除型输入上，这四条规则不得出现任何 finding（coverage 与 findings
     两侧同源，别只信一边）
  4. **语料侧**：三批语料里 `Set-Cookie` + `Max-Age=0` 的行数为 0 ⇒ 这次修复在三批
     语料上**不可观测**。这句话必须写进对外口径，否则读者会以为样本数字变了

一个陷阱，本件顺便钉住：`max-age=0` 这个 token 在语料里出现在 **`Cache-Control`** 上
（11 份文件），不是 `Set-Cookie`。**只按 token grep 会把分母写成 11，按载体点名才是 0。**

用法：``python tools/probe_160_deletion_cookie.py``，全过打印 OK，否则以 1 退出。不上门禁。
"""

import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0
SAMPLES = "data/v16-deletion"
CORPORA = ("data/real", "data/wire", "data/wire-tls")
DELETION_RULES = (
    "cookie.missing-httponly",
    "cookie.missing-secure",
    "cookie.missing-samesite",
    "cookie.expires-too-long",
)

def _resp(set_cookie):
    return ("# curl_url: https://a.test/\r\nGET / HTTP/1.1\r\nHost: a.test\r\n"
            "Connection: close\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n"
            f"Set-Cookie: {set_cookie}\r\n\r\nok")


# ③ 的四组对照：同一批判定，只有「删除 vs 存活」这一维在变。
# RFC 6265 §5.3 两条最容易写错的细节都覆盖：
#   · Max-Age 优先：Max-Age=3600 + Expires=1970 → 还活着（按「或」判会误当删除）
#   · 值不参与判定：`sid=still-here; Max-Age=0` 照样是删除指令
CONTROLS = (
    ("活 cookie（无 Max-Age/Expires）", "sid=abc; Path=/", "hit"),
    ("Max-Age 优先：正 Max-Age + 过期 Expires",
     "sid=abc; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "hit"),
    ("值非空但 Max-Age=0", "sid=still-here; Max-Age=0; Path=/", "not-applicable"),
    ("Max-Age 非整数 → 忽略，落到 Expires",
     "sid=abc; Max-Age=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "not-applicable"),
    # 反方向也要断：Max-Age=0 必须压过「很远的将来」的 Expires。
    # 按「或」判会把它当存活 → 对一条删除指令报缺属性（假阳性），与上面那组对称。
    ("Max-Age 优先反向：Max-Age=0 + 远期 Expires",
     "sid=abc; Max-Age=0; Expires=Wed, 09 Jun 2100 10:18:14 GMT", "not-applicable"),
)


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def report(dataset):
    proc = subprocess.run([PY, "-m", "src.report", str(dataset), "--format", "json",
                           "--no-timestamp"], cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-400:]
    return json.loads(proc.stdout)


def main():
    print("=== 1.6.0 验收（十）：删除型 Cookie 记 not-applicable，且不是整族关掉 ===")
    sample_dir = ROOT / SAMPLES
    check(f"前置：受控样本目录存在（{SAMPLES}）", sample_dir.is_dir())

    payload = report(sample_dir)
    inputs = payload.get("inputs") or []
    check("前置：样本真被读到（2 份输入，failed=0）",
          len(inputs) == 2 and all(i.get("ok") for i in inputs),
          f"inputs={len(inputs)}")

    # ① 四条判定在删除型样本上必须是 not-applicable
    for item in inputs:
        cov = item.get("coverage") or {}
        label = item.get("label")
        bad = {r: cov.get(r) for r in DELETION_RULES if cov.get(r) != "not-applicable"}
        check(f"① {label}：四条判定都记 not-applicable", not bad, str(bad))

    # ② 命中侧：这四条规则不得产出 finding
    hits = [f for f in payload.get("findings") or [] if f.get("rule_id") in DELETION_RULES]
    check("② 删除型样本上这四条零命中（coverage 与 findings 同源）",
          not hits, f"{len(hits)} 条命中：{sorted({f['rule_id'] for f in hits})}")

    # ③ 四组对照：既拦"整族关掉"，也钉 RFC 6265 §5.3 的两条细节
    judge_rules = [r for r in DELETION_RULES if r != "cookie.expires-too-long"]
    for name, set_cookie, expect in CONTROLS:
        tmpdir = pathlib.Path(tempfile.mkdtemp(prefix="probe_del_", dir=str(ROOT.parent)))
        try:
            (tmpdir / "case.raw").write_bytes(_resp(set_cookie).encode("utf-8"))
            cov = (report(tmpdir).get("inputs") or [{}])[0].get("coverage") or {}
            actual = {r: cov.get(r) for r in judge_rules}
            bad = {r: v for r, v in actual.items() if v != expect}
            check(f"③ 对照[{name}] 三条判定应全部 {expect}（{set_cookie}）",
                  not bad, str(bad) if bad else str(actual))
        finally:
            for q in tmpdir.rglob("*"):
                if q.is_file():
                    q.unlink()
            tmpdir.rmdir()

    # ④ 语料侧：三批里该形态为 0，且要说清载体（不是"token 出现 0 次"）
    deletion_lines = 0
    cache_lines = 0
    for dataset in CORPORA:
        for path in (ROOT / dataset).rglob("*"):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                low = line.lower()
                if "set-cookie" in low and "max-age=0" in low:
                    deletion_lines += 1
                elif low.lstrip().startswith("cache-control") and "max-age=0" in low:
                    cache_lines += 1
    print(f"    三批语料：`Set-Cookie`+`Max-Age=0` 行数 = {deletion_lines} ｜ "
          f"`Cache-Control: max-age=0` 行数 = {cache_lines}")
    check("④ 三批语料里删除型 Cookie 为 0（这次修复在三批语料上不可观测）",
          deletion_lines == 0, f"{deletion_lines} 行")
    check("④b 同 token 出现在 Cache-Control 上不算删除型（载体必须点名）",
          cache_lines > 0, f"{cache_lines} 行 —— 只按 token grep 会把分母写成 {cache_lines}")

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：删除型 Cookie 记 not-applicable，活 cookie 仍照报，三批语料该形态为 0")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")
    raise SystemExit(_rc)
