"""E2 第二轮：给「触发条件存在」的 9 条规则造夹具（只读）。

第一轮的 10 种「观测缺失」形态里，这 9 条恒为 not-triggered：
    header.cors-null-origin / cors-reflect-origin / cors-wildcard-with-credentials /
    cross-domain-policies-not-none / csp-report-only-only / csp-wildcard-allowlist /
    referrer-policy-unsafe / weak-csp / x-xss-protection-legacy
它们的触发条件（Origin 头 / CSP 头 / Referrer-Policy 值 / X-XSS-Protection）在第一批夹具里根本不存在，
所以"没动"不等于"落对了"。这一轮把触发条件放进去，看它们落到哪一态。
"""
import json
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(r"D:/CyberMate-Project/CyberMate")
sys.path.insert(0, str(ROOT))
from src import analyzer, loader  # noqa: E402

BASE_REQ = "GET /x HTTP/1.1\nHost: h.example\n"


def raw(t: str) -> bytes:
    return t.replace("\n", "\r\n").encode("latin-1")


def resp(*headers, body="hi", cl=None):
    h = "".join(f"{k}: {v}\n" for k, v in headers)
    n = len(body) if cl is None else cl
    return f"HTTP/1.1 200 OK\n{h}Content-Type: text/html\nContent-Length: {n}\n\n{body}"


FIXTURES = {
    "⑪ Origin: null（CORS null）": raw(BASE_REQ + "\n" + resp(("Origin", "null"))),
    "⑫ Origin + ACAO 回显": raw(BASE_REQ.replace("Host: h.example", "Host: h.example\nOrigin: https://evil.example")
                              + "\n" + resp(("Access-Control-Allow-Origin", "https://evil.example"),
                                           ("Access-Control-Allow-Credentials", "true"))),
    "⑬ ACAO * + 凭据": raw(BASE_REQ + "\n" + resp(("Access-Control-Allow-Origin", "*"),
                                                  ("Access-Control-Allow-Credentials", "true"))),
    "⑭ COEP/CORP 非 none": raw(BASE_REQ + "\n" + resp(("Cross-Origin-Embedder-Policy", "require-corp"),
                                                     ("Cross-Origin-Resource-Policy", "same-origin"))),
    "⑮ CSP report-only": raw(BASE_REQ + "\n" + resp(("Content-Security-Policy-Report-Only", "default-src 'self'"))),
    "⑯ CSP default-src *": raw(BASE_REQ + "\n" + resp(("Content-Security-Policy", "default-src *"))),
    "⑰ Referrer-Policy: unsafe-url": raw(BASE_REQ + "\n" + resp(("Referrer-Policy", "unsafe-url"))),
    "⑱ CSP script-src unsafe-inline": raw(BASE_REQ + "\n" + resp(("Content-Security-Policy",
                                                                  "script-src 'unsafe-inline'"))),
    "⑲ X-XSS-Protection: 0": raw(BASE_REQ + "\n" + resp(("X-XSS-Protection", "0"))),
    "⑳ 触发条件存在但正文 truncated": raw(
        BASE_REQ + "\n" + "HTTP/1.1 200 OK\nContent-Security-Policy: default-src *\n"
        "Cross-Origin-Embedder-Policy: require-corp\nContent-Length: 9999\n\nshort"),
}

TARGETS = (
    "header.cors-null-origin", "header.cors-reflect-origin", "header.cors-wildcard-with-credentials",
    "header.cross-domain-policies-not-none", "header.csp-report-only-only", "header.csp-wildcard-allowlist",
    "header.referrer-policy-unsafe", "header.weak-csp", "header.x-xss-protection-legacy",
)


def cov_of(data: bytes):
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "p.raw"
        p.write_bytes(data)
        try:
            ex = loader.load_exchange(p)
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"
        rep = analyzer.analyze(ex.exchange, https_hint=None)
        return rep.coverage, None


print("  第二轮：触发条件存在时的落点")
moved = {r: [] for r in TARGETS}
for name, data in FIXTURES.items():
    cov, err = cov_of(data)
    if err:
        print(f"    {name:34} 失败：{err}")
        continue
    row = {r: cov.get(r, "?") for r in TARGETS}
    print(f"    {name:34} " + " ".join(f"{r.split('.')[-1][:12]}={s[:4]}" for r, s in row.items() if s != "not-triggered"))
    for r, s in row.items():
        if s != "not-triggered":
            moved[r].append((name, s))

print("\n  9 条规则最终落点")
inert = []
for r in TARGETS:
    if not moved[r]:
        inert.append(r)
        print(f"    {r:38} 仍未动（not-triggered）← 夹具没打到")
    else:
        states = sorted({s for _, s in moved[r]})
        print(f"    {r:38} {states}  例：{moved[r][0][0]} → {moved[r][0][1]}")

out = pathlib.Path(os.environ["LOCALAPPDATA"]) / "Temp" / "e2_round2.json"
out.write_text(json.dumps({k: v for k, v in moved.items()}, ensure_ascii=False, indent=1), encoding="utf-8")
print(f"\n  仍为 not-triggered 的规则 = {len(inert)} ｜ 原始 → {out}")
