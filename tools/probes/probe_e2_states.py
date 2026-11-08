"""E2：五态落点穷举探针（只读，产物落 %TEMP%）。

对每种「观测对象缺失」的形态，逐条规则记录它落到哪一态。
判据是**实测**，不是读代码推断。

状态只能由四个 API 产生（src/analyzer.py 的 _Context）：
    checked() → clean ｜ na() → not-applicable ｜ emit() → hit ｜ skip() → skipped
一个都没调 = not-triggered（默认）
"""
import json
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(r"D:/CyberMate-Project/CyberMate")
sys.path.insert(0, str(ROOT))

from src import analyzer, loader  # noqa: E402

CRLF = b"\r\n"


def raw(text: str) -> bytes:
    return text.replace("\n", "\r\n").encode("latin-1")


# 每种夹具 = 一种「观测对象缺失」
FIXTURES = {
    "①正常响应（对照组）": raw(
        "GET /a HTTP/1.1\nHost: h.example\nAccept: */*\n\n"
        "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 5\nSet-Cookie: sid=1; Path=/\n\nhello"),

    "②响应无任何头": raw(
        "GET /b HTTP/1.1\nHost: h.example\n\n"
        "HTTP/1.1 200 OK\n\nhi"),

    "③只有响应（无请求）": raw(
        "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 2\n\nhi"),

    "④只有请求（无响应）": raw(
        "GET /c HTTP/1.1\nHost: h.example\nCookie: sid=abc\n\n"),

    "⑤正文 truncated（CL 声明 > 实际）": raw(
        "GET /d HTTP/1.1\nHost: h.example\n\n"
        "HTTP/1.1 200 OK\nContent-Length: 9999\nContent-Type: text/html\n\nshort"),

    "⑥正文 opaque（chunked 结构坏）": raw(
        "GET /e HTTP/1.1\nHost: h.example\n\n"
        "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nContent-Type: text/html\n\nZZZ\r\nnonsense"),

    "⑦空正文（CL 0）": raw(
        "GET /f HTTP/1.1\nHost: h.example\n\n"
        "HTTP/1.1 200 OK\nContent-Length: 0\nContent-Type: text/html\n\n"),

    "⑧无 Host（scheme 推不出）": raw(
        "GET /g HTTP/1.1\n\n"
        "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 2\n\nhi"),

    "⑨Set-Cookie 畸形属性": raw(
        "GET /h HTTP/1.1\nHost: h.example\n\n"
        "HTTP/1.1 200 OK\nSet-Cookie: sid=abc; =HttpOnly Secure\nContent-Length: 2\n\nhi"),

    "⑩gzip 正文（可解压）": raw(
        "GET /i HTTP/1.1\nHost: h.example\nAccept-Encoding: gzip\n\n"
        "HTTP/1.1 200 OK\nContent-Encoding: gzip\nContent-Length: 5\n\n\x1f\x8b\x08\x00\x00"),
}

STATES = ("hit", "clean", "skipped", "not-applicable", "not-triggered")


def coverage_of(data: bytes):
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "probe.raw"
        p.write_bytes(data)
        try:
            ex = loader.load_exchange(p)
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"
        rep = analyzer.analyze(ex.exchange, https_hint=None)
        cov = getattr(rep, "coverage", None)
        if cov is None and hasattr(rep, "to_dict"):
            cov = rep.to_dict().get("coverage")
        return cov, None


def main():
    rows = {}
    for name, data in FIXTURES.items():
        cov, err = coverage_of(data)
        rows[name] = {"error": err, "coverage": cov}
        got = "加载/分析失败：" + err if err else f"{len(cov)} 条规则"
        print(f"  {name:26} → {got}")

    # 逐规则矩阵
    all_rules = sorted({r for v in rows.values() if v["coverage"] for r in v["coverage"]})
    print(f"\n  规则数 = {len(all_rules)}")
    out = pathlib.Path(os.environ["LOCALAPPDATA"]) / "Temp" / "e2_matrix.json"
    out.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  原始矩阵 → {out}")

    # 汇总：每种夹具下的五态分布
    print("\n  每种夹具的五态分布（总和应为 34）")
    for name, v in rows.items():
        if not v["coverage"]:
            print(f"    {name:26} 失败")
            continue
        cnt = {s: 0 for s in STATES}
        for st in v["coverage"].values():
            cnt[st] = cnt.get(st, 0) + 1
        print(f"    {name:26} " + " ".join(f"{s}={cnt[s]}" for s in STATES)
              + f" ｜ 合计={sum(cnt.values())}")


if __name__ == "__main__":
    main()
