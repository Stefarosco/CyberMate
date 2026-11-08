"""N6：把「观测缺失」的形态从 E2 的两类扩到更多，逐条看规则落到哪一态。

## E2 已经证明的（批 D）

    无响应 → cookie/header 面 30 条给出 clean/hit 的 = 0
    无请求 → request 面 4 条 = 0
    台账自己写着：**只覆盖这两类形态，不等于全部输入空间**

## 本探针加的形态（都不是同一件事）

    A 只有状态行（有响应对象，但没有头也没有正文）
    B 头齐全、正文声明为 0 字节
    C chunked 正文被截断（声明要续，实际没了）
    D 两笔事务，第二笔完全没有响应
    E HAR entry 里没有 response 键
    F HAR 的 response.headers 是空数组（观测缺失 or 真的没有？分不清）
    G curl 抓包没有 URL 行（传输方式未知）

## 判据

对「观测通道确实缺失」的规则，状态必须是 skipped / not-triggered / not-applicable 之一，
**不能是 clean 或 hit**。clean 意味着"看过了，没问题"——通道都没有，凭什么说看过了。

E / F 两种天然有歧义（观测缺失与"真的没有"在数据里长得一样），
本探针**不把它们判成通过**，而是单独标 `ambiguous`，交给报告说清楚。

用法：python tools/probes/probe_n6_gaps.py [--json]
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src import analyzer, loader  # noqa: E402

STATE_OK_WITHOUT_CHANNEL = {"skipped", "not-triggered", "not-applicable"}
CRLF = b"\r\n"


def raw(text: str) -> bytes:
    return text.replace("\n", "\r\n").encode("latin-1")


# 每个夹具：bytes + 哪些通道缺失 + 该形态是否存在判定歧义
FIXTURES = {
    # A0 对照组：`200 OK` 之后的空行让头块**完整结束**（零个头的真响应）。
    #    此时判 hit 是**对的**——服务器确实一个头都没发。
    "A0_零头但头块完整": {
        "data": raw(
            "GET /a0 HTTP/1.1\nHost: h.example\n\n"
            "HTTP/1.1 200 OK\n\n"),
        "missing": {"response_body", "set_cookie"},
        "ambiguous": False,
    },
    # A 缺陷形态：头块**没有终止空行**就在 EOF 断了。抓包被截断，
    #    此时判 hit 等于断言"服务器没发"，而证据只支持"没抓到"。
    "A_头块未终止": {
        "data": raw(
            "GET /a HTTP/1.1\nHost: h.example\n\n"
            "HTTP/1.1 200 OK\n"),
        "missing": {"response_headers", "response_body", "set_cookie"},
        "ambiguous": False,
    },
    "B_正文0字节": {
        "data": raw(
            "GET /b HTTP/1.1\nHost: h.example\n\n"
            "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 0\n\n"),
        "missing": {"response_body", "set_cookie"},
        "ambiguous": False,
    },
    "C_chunked截断": {
        "data": raw(
            "GET /c HTTP/1.1\nHost: h.example\n\n"
            "HTTP/1.1 200 OK\nContent-Type: text/html\nTransfer-Encoding: chunked\n\n"
            "5\r\nhello\r\n"),          # 声明还有块，实际没了
        "missing": {"response_body_complete", "set_cookie"},
        "ambiguous": False,
    },
    "D_第二笔无响应": {
        "data": raw(
            "GET /d1 HTTP/1.1\nHost: h.example\n\n"
            "HTTP/1.1 200 OK\nSet-Cookie: sid=1; Path=/\nContent-Length: 2\n\nhi"
            "GET /d2 HTTP/1.1\nHost: h.example\n\n"),
        "missing": set(),
        "ambiguous": True,             # 第一笔有响应，聚合后难以按事务归因
    },
    "G_无URL行": {
        "data": raw(
            "GET /g HTTP/1.1\nUser-Agent: probe\n\n"
            "HTTP/1.1 200 OK\nContent-Length: 2\n\nhi"),
        "missing": {"scheme"},
        "ambiguous": False,
    },
}

# HAR 形态单独构造（JSON）
HAR_NO_RESPONSE = {
    "log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": "https://h.example/e1", "headers": []},
         "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}],
                      "content": {"size": 2, "text": "hi"}}},
        {"request": {"method": "GET", "url": "https://h.example/e2", "headers": []}},
    ]},
}

HAR_EMPTY_HEADERS = {
    "log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": "https://h.example/e3", "headers": []},
         "response": {"status": 200, "headers": [],
                      "content": {"size": 2, "text": "hi"}}},
    ]},
}


def coverage_of(data: bytes, suffix: str = ".raw"):
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / f"probe{suffix}"
        p.write_bytes(data)
        try:
            loaded = loader.load_exchange(p)
        except Exception as exc:                      # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"
        exchange = getattr(loaded, "exchange", None)
        if exchange is None:
            return None, "没解析出交换对象"
        hint = {None: None, "https": True, "http": False}.get(getattr(loaded, "scheme", None))
        report = analyzer.analyze(exchange, https_hint=hint)
        return report.coverage, None


def channel_of(rule_id: str) -> str:
    """规则靠哪条通道下结论。按前缀分，够用且好核对。"""
    if rule_id.startswith("cookie."):
        return "set_cookie"
    if rule_id.startswith("request."):
        return "request"
    if rule_id.startswith("header."):
        return "response_headers"
    return "other"


def run_case(name: str, data: bytes, missing: set, ambiguous: bool, suffix: str = ".raw") -> dict:
    coverage, error = coverage_of(data, suffix)
    if coverage is None:
        return {"name": name, "error": error, "ambiguous": ambiguous}
    offending = []
    for rule_id, state in sorted(coverage.items()):
        if channel_of(rule_id) in missing and state not in STATE_OK_WITHOUT_CHANNEL:
            offending.append({"rule": rule_id, "state": state})
    counts = {}
    for state in coverage.values():
        counts[state] = counts.get(state, 0) + 1
    return {
        "name": name,
        "rules": len(coverage),
        "counts": counts,
        "offending": offending,
        "ambiguous": ambiguous,
        "verdict": "ambiguous" if ambiguous else ("VIOLATION" if offending else "ok"),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="probe_n6_gaps", description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    results = []
    for name, spec in FIXTURES.items():
        results.append(run_case(name, spec["data"], spec["missing"], spec["ambiguous"]))
    results.append(run_case("E_HAR缺response", json.dumps(HAR_NO_RESPONSE).encode("utf-8"),
                            {"response_headers", "set_cookie"}, True, ".har"))
    results.append(run_case("F_HAR头为空数组", json.dumps(HAR_EMPTY_HEADERS).encode("utf-8"),
                            {"response_headers", "set_cookie"}, True, ".har"))

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=1))
    else:
        print(f"  {'形态':22} {'规则数':>5}  五态分布")
        for r in results:
            if "error" in r:
                print(f"  {r['name']:22} {'—':>5}  解析失败：{r['error']}")
                continue
            dist = " ".join(f"{k}={v}" for k, v in sorted(r["counts"].items()))
            print(f"  {r['name']:22} {r['rules']:>5}  {dist}")
            if r["verdict"] == "VIOLATION":
                for bad in r["offending"]:
                    print(f"      ✗ {bad['rule']} = {bad['state']}（通道缺失却给了确定性结论）")
            elif r["verdict"] == "ambiguous":
                print("      ? 天然歧义：观测缺失与「真的没有」在数据里长得一样，不判通过")
        clean = [r for r in results if r.get("verdict") == "ok"]
        violations = [r for r in results if r.get("verdict") == "VIOLATION"]
        ambiguous = [r for r in results if r.get("verdict") == "ambiguous"]
        failed = [r for r in results if "error" in r]
        print()
        print(f"  小结：ok {len(clean)} ｜ VIOLATION {len(violations)} ｜ 歧义 {len(ambiguous)} ｜ 失败 {len(failed)}")

    return 1 if any(r.get("verdict") == "VIOLATION" for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
