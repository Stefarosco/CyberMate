"""ZAP 线抓包：让 ZAP 自己发请求，再从 ZAP 的消息库导原始字节。

为什么不走隧道：本机 Burp/ZAP 的 MITM 隧道在 TLS 握手阶段会被掐断（两套代理同时如此），
而 ZAP 自己发请求完全正常（`accessUrl` 实测拿到真实响应体）。所以这一线用
`core/accessUrl` + `core/message` —— 记录的是 **ZAP 实际发出与收到的字节**，
证据是 ZAP 消息编号，可回溯。

只处理 GET：`accessUrl` 只能发 GET。POST 目标会在 manifest 里标 skipped-post，
不假装抓到了。

落盘格式与仓库其他语料一致：
    `# curl_url: <URL>` + 请求头 + 请求体 + 响应头 + 响应体
（注记行只落盘、不上线；线上请求是 ZAP 实际发出的那份）
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

SEP = chr(13) + chr(10)
API = "http://127.0.0.1:8090/JSON"


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def api(path: str, **params):
    url = API + path + "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def parse_targets(path: Path):
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split("|")]
        if len(parts) < 3:
            continue
        out.append({"name": parts[0], "url": parts[1], "method": parts[2].upper()})
    return out


def fetch_message(url: str, want_line: str, attempts: int = 3):
    """让 ZAP 取这个 URL。`accessUrl` 的返回里已含 requestHeader/responseHeader/body/id，
    直接拿来落盘即可 —— 不需要再去消息库做二次查找（那一步的 baseurl 过滤不可靠）。"""
    for _ in range(attempts):
        res = api("/core/action/accessUrl/", url=url, followRedirects="true")
        for item in (res.get("accessUrl") or []):
            if item.get("requestHeader"):
                return item.get("id"), item
        time.sleep(1.0)
    return None, None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--delay", type=float, default=1.2)
    ap.add_argument("--only", default="")
    ap.add_argument("--body-cap", type=int, default=262144,
                    help="单份响应字节上限（与直连/Burp 线一致，0=不截断）")
    args = ap.parse_args(argv)

    ver = api("/core/view/version/").get("version", "unknown")
    targets = parse_targets(Path(args.targets))
    if args.only:
        targets = [t for t in targets if args.only in t["name"]]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    ok = fail = skipped = 0
    with (out / "manifest.jsonl").open("w", encoding="utf-8", newline="\n") as mf:
        for i, t in enumerate(targets, 1):
            row = {"name": t["name"], "url": t["url"], "method": t["method"],
                   "capture_route": "zap-api", "zap_version": ver}
            if t["method"] != "GET":
                skipped += 1
                row.update({"skipped": "accessUrl 只能发 GET；本线不处理 POST",
                            "finished_at_utc": now()})
                print(f"  [{i}/{len(targets)}] SKIP {t['name']:24} (POST 不在本线范围)")
                mf.write(json.dumps(row, ensure_ascii=False) + "\n")
                continue
            parsed = urllib.parse.urlsplit(t["url"])
            want = f"GET {parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "") + " HTTP/1.1"
            try:
                mid, msg = fetch_message(t["url"], want)
                if mid is None:
                    raise LookupError("ZAP 消息库里找不到对应请求（可能被拒或超时）")
                req = (msg.get("requestHeader", "") + msg.get("requestBody", "")).encode("utf-8", "surrogateescape")
                resp = (msg.get("responseHeader", "") + msg.get("responseBody", "")).encode("utf-8", "surrogateescape")
                truncated = bool(args.body_cap) and len(resp) > args.body_cap
                if truncated:
                    resp = resp[: args.body_cap]
                if not resp:
                    raise LookupError("响应为空")
                annotation = ("# curl_url: " + t["url"] + SEP).encode("ascii")
                blob = annotation + req + resp
                fp = out / (t["name"] + ".raw")
                fp.write_bytes(blob)
                row.update({
                    "file": fp.name,
                    "zap_message_id": str(mid),
                    "http_status": msg.get("responseHeader", "").split(SEP)[0],
                    "response_bytes": len(resp),
                    "total_bytes": len(blob),
                    "annotated": True,
                    "truncated": truncated,
                    "truncate_cap": args.body_cap,
                    "wire_request_sha256": hashlib.sha256(req).hexdigest(),
                    "sha256_of_whole_file": hashlib.sha256(blob).hexdigest(),
                    "finished_at_utc": now(),
                })
                ok += 1
                print(f"  [{i}/{len(targets)}] OK   {t['name']:24} msg={mid} "
                      f"{row['http_status'][:24]:26} {len(resp):>8}B")
            except Exception as exc:
                row.update({"error": f"{type(exc).__name__}: {exc}"[:200], "finished_at_utc": now()})
                fail += 1
                print(f"  [{i}/{len(targets)}] FAIL {t['name']:24} {type(exc).__name__}: {str(exc)[:60]}")
            mf.write(json.dumps(row, ensure_ascii=False) + "\n")
            mf.flush()
            time.sleep(args.delay)

    print(f"\n  完成：成功 {ok} ｜ 失败 {fail} ｜ 跳过(POST) {skipped} ｜ ZAP {ver} ｜ 目录 {out}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
