# -*- coding: utf-8 -*-
"""按 `D:/cybermate_out/1.6.0-问题清单-v1.md` 的 P 项逐条实测。

用法：python tools/probe_160_p_items.py
退出码：0 = 全部达最小验收；1 = 有红格；2 = 判不出（环境问题）。

每格只回答"文档说的这件事现在成立吗"，判据取自文档本身的验收列，
不额外发明标准。所有输入都是构造报文，写进临时目录，不碰仓库。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROWS: list[tuple[str, str, str, bool]] = []   # (格子, 期望, 实际, 通过)


def run(text: str) -> dict:
    """跑一次 CLI，返回 JSON。"""
    with tempfile.TemporaryDirectory(prefix="cm-p160-") as tmp:
        path = Path(tmp) / "case.raw"
        path.write_bytes(text.encode("utf-8"))
        out = subprocess.run([sys.executable, "-m", "src.report", str(path),
                              "--no-timestamp", "--format", "json", "--no-coverage"],
                             cwd=str(ROOT), capture_output=True)
        if out.returncode != 0:
            raise SystemExit(f"CLI 失败：{out.stderr.decode('utf-8', 'replace')[:400]}")
        return json.loads(out.stdout.decode("utf-8"))


def run_with_coverage(text: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="cm-p160c-") as tmp:
        path = Path(tmp) / "case.raw"
        path.write_bytes(text.encode("utf-8"))
        out = subprocess.run([sys.executable, "-m", "src.report", str(path),
                              "--no-timestamp", "--format", "json"],
                             cwd=str(ROOT), capture_output=True)
        if out.returncode != 0:
            raise SystemExit(f"CLI 失败：{out.stderr.decode('utf-8', 'replace')[:400]}")
        return json.loads(out.stdout.decode("utf-8"))


def finds(payload: dict, rule_id: str) -> list[dict]:
    return [f for f in payload["findings"] if f["rule_id"] == rule_id]


def rec(cell: str, expect: str, actual, ok: bool) -> None:
    ROWS.append((cell, expect, str(actual), ok))


def resp(*lines: str) -> str:
    return "HTTP/1.1 200 OK\r\n" + "".join(f"{l}\r\n" for l in lines)


HTTPS_GET = "GET https://shop.example/p HTTP/1.1\r\nHost: shop.example\r\n\r\n"

# ---------------------------------------------------------------- P0-1 文案
def check_p0_1() -> None:
    sys.path.insert(0, str(ROOT))
    from src.actions import ACTIONS
    premise = ("若", "一旦", "取决于", "可能", "当", "如果")
    for rule in ("header.missing-coop", "cookie.missing-samesite",
                 "cookie.missing-secure", "cookie.missing-httponly"):
        action = ACTIONS[rule]
        impact = action.impact or ""
        ok = any(w in impact for w in premise)
        rec(f"P0-1 {rule}", "impact 含前提词", "含" if ok else "缺（绝对句）", ok)


# ------------------------------------------------- P0-2 会话 Cookie 不进 ignore
def check_p0_2() -> None:
    for name in ("JSESSIONID", "sessionid", "unid", "snid", "PHPSESSID", "SID"):
        payload = run(HTTPS_GET + resp(
            "Content-Type: text/html",
            f"Set-Cookie: {name}=abc; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/"))
        hit = finds(payload, "cookie.expires-too-long")
        verdict = hit[0]["verdict"] if hit else "未命中"
        text = (hit[0].get("rationale") or "") + (hit[0].get("impact") or "") if hit else ""
        ok = verdict in ("optional", "should-fix", "must-fix") and "不影响安全" not in text
        rec(f"P0-2 {name}", "非 ignore 且无「不影响安全」", f"{verdict}／{'含' if '不影响安全' in text else '无'}该句", ok)


# ------------------------------------------------------------ P0-3 HSTS 无效
def check_p0_3() -> None:
    for label, header in (("max-age=abc", "Strict-Transport-Security: max-age=abc"),
                          ("空值", "Strict-Transport-Security: "),
                          ("缺 max-age", "Strict-Transport-Security: includeSubDomains")):
        payload = run(HTTPS_GET + resp("Content-Type: text/html", header))
        ok = bool(finds(payload, "header.missing-hsts"))
        rec(f"P0-3 {label}", "missing-hsts 命中", "命中" if ok else "未命中", ok)


# ------------------------------------------- P1-4 反射任意来源但不放凭据
def check_p1_4() -> None:
    text = ("GET https://shop.example/api HTTP/1.1\r\nHost: shop.example\r\n"
            "Origin: https://evil.test\r\n\r\n")
    text += resp("Content-Type: application/json",
                 "Access-Control-Allow-Origin: https://evil.test")
    payload = run_with_coverage(text)
    hit = finds(payload, "header.cors-reflect-origin")
    cov = (payload.get("inputs") or [{}])[0].get("coverage", {}).get("header.cors-reflect-origin")
    ok = bool(hit) or cov != "clean"
    rec("P1-4 反射无凭据", "出 finding 或 coverage≠clean",
        f"findings={len(hit)}／coverage={cov}", ok)
    if hit:
        ev = hit[0]["evidence"]
        ok2 = ev in text
        rec("P1-4 证据是原文子串", "evidence in 原文", "是" if ok2 else "否", ok2)


# --------------------------------------------------- P1-5 null + 凭据 → high
def check_p1_5() -> None:
    text = ("GET https://shop.example/api HTTP/1.1\r\nHost: shop.example\r\n"
            "Origin: null\r\n\r\n")
    text += resp("Content-Type: application/json",
                 "Access-Control-Allow-Origin: null",
                 "Access-Control-Allow-Credentials: true")
    payload = run(text)
    hit = finds(payload, "header.cors-null-origin")
    sev = hit[0]["severity"] if hit else "未命中"
    rec("P1-5 null+凭据", "severity = high", sev, sev == "high")


# ------------------------------------------------ P1-6 CSP 关键字大小写
def check_p1_6() -> None:
    for label, policy in (("小写", "script-src 'unsafe-inline'"),
                          ("大写", "script-src 'UNSAFE-INLINE'"),
                          ("混合", "script-src 'Unsafe-Inline'")):
        payload = run(HTTPS_GET + resp("Content-Type: text/html",
                                       f"Content-Security-Policy: {policy}"))
        ok = bool(finds(payload, "header.weak-csp"))
        rec(f"P1-6 {label}", "weak-csp 命中", "命中" if ok else "未命中", ok)


# --------------------------------------------- P2-7 CSP header 跟随命中行
def check_p2_7() -> None:
    payload = run(HTTPS_GET + resp(
        "Content-Type: text/html",
        "Content-Security-Policy-Report-Only: script-src * 'unsafe-inline'"))
    hits = finds(payload, "header.csp-wildcard-allowlist") + finds(payload, "header.weak-csp")
    if not hits:
        rec("P2-7 只有 RO 弱策略", "出 finding 且 header 指向 RO", "未命中", False)
        return
    bad = [h["header"] for h in hits if h.get("header") != "Content-Security-Policy-Report-Only"]
    rec("P2-7 只有 RO 弱策略", "header = …-Report-Only", bad or "全部正确", not bad)


# ------------------------------------- P2-8 URL 参数表（api_key/password…）
def check_p2_8() -> None:
    for param in ("api_key", "password", "secret", "authorization", "sig", "apikey"):
        payload = run(f"GET https://shop.example/p?{param}=S3CRET HTTP/1.1\r\n"
                      "Host: shop.example\r\n\r\n" + resp("Content-Type: text/html"))
        ok = bool(finds(payload, "request.sensitive-param-in-url"))
        rec(f"P2-8 ?{param}=", "命中 sensitive-param-in-url", "命中" if ok else "零命中", ok)


# ------------------------------------------- P2-9① 第二条 Cookie 头也算
def check_p2_9a() -> None:
    body = "<html><body>hello</body></html>"
    text = ("GET https://shop.example/p HTTP/1.1\r\nHost: shop.example\r\n"
            "Cookie: theme=dark\r\n"
            "Cookie: PHPSESSID=abc\r\n\r\n")
    text += ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
             f"Content-Length: {len(body)}\r\n"
             "Cache-Control: public, max-age=600\r\n\r\n" + body)
    payload = run_with_coverage(text)
    ok = bool(finds(payload, "header.cache-on-sensitive"))
    rec("P2-9① 两行 Cookie", "cache-on-sensitive 命中", "命中" if ok else "零命中", ok)


# ---------------------------------------- P2-9② 证据必须是原文（多空格）
def check_p2_9b() -> None:
    body = "<html><body>hello</body></html>"
    text = ("GET https://shop.example/p HTTP/1.1\r\nHost: shop.example\r\n"
            "Cookie:   PHPSESSID=abc\r\n\r\n")
    text += ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
             f"Content-Length: {len(body)}\r\n"
             "Cache-Control: public, max-age=600\r\n\r\n" + body)
    payload = run(text)
    hits = finds(payload, "header.cache-on-sensitive")
    if not hits:
        rec("P2-9② 三空格", "命中且 evidence 可搜", "零命中", False)
        return
    ev = hits[0]["evidence"]
    rec("P2-9② 三空格", "evidence in 原文", "是" if ev in text else f"否：{ev!r}", ev in text)


# --------------------------------- P2-11 非 HTML 不判 missing-frame-options
def check_p2_11() -> None:
    payload = run(HTTPS_GET + resp("Content-Type: application/json", '{"a":1}'))
    hits = finds(payload, "header.missing-frame-options")
    ok = not hits or all(h["verdict"] in ("optional", "ignore") for h in hits)
    rec("P2-11 JSON 响应", "不报或仅 optional", f"{len(hits)} 条／{[h['verdict'] for h in hits]}", ok)


def main() -> int:
    for fn in (check_p0_1, check_p0_2, check_p0_3, check_p1_4, check_p1_5,
               check_p1_6, check_p2_7, check_p2_8, check_p2_9a, check_p2_9b,
               check_p2_11):
        fn()
    width = max(len(r[0]) for r in ROWS)
    print(f"{'格子'.ljust(width)}  {'期望'.ljust(34)} 实际")
    print("-" * (width + 60))
    red = 0
    for cell, expect, actual, ok in ROWS:
        print(f"{cell.ljust(width)}  {expect.ljust(34)} {actual}  {'PASS' if ok else 'RED'}")
        red += 0 if ok else 1
    print("-" * (width + 60))
    print(f"红格 {red} / {len(ROWS)}（judgement: 0 = 全部达最小验收）")
    return 0 if red == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
