"""Burp 线抓包：用 openssl s_client 经 Burp 代理取，逐字节保存。

## 为什么不用 python 的 ssl

实测（本机 python 3.14 + OpenSSL 3.5.9）：

    python ssl  → Burp 隧道 TLS     ConnectionAbortedError (WinError 10053)
    openssl s_client → 同一隧道      TLSv1.3 握手成功，PortSwigger CA 签发，响应完整
    python ssl  → 直连站点           正常

即：python 的 ClientHello 被 Burp 的 Java TLS 栈拒绝，而 openssl 的不会。换曲线
（X25519 / prime256v1 / TLS1.2 / OP_LEGACY_SERVER_CONNECT）都不解决。所以这一线
用 openssl 子进程当传输层 —— **抓到的仍是 Burp 实际转发的字节**，
且证书由 PortSwigger CA 签发，可作为"确实过 Burp"的机器可判证据。

## 落盘

`# curl_url: <URL>` + 请求块（实际发送的）+ 响应块（实际收到的，按 256KB 截断并标注）

铁律：抓不到记 error、不产文件、不补字节。
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import subprocess
import time
from pathlib import Path

SEP = chr(13) + chr(10)
BODY_CAP = 256 * 1024
UA = "CyberMate-2BOT-capture/2.0 (security-header self-check)"
OPENSSL = "openssl"


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_targets(path: Path):
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split("|")]
        if len(parts) < 3:
            continue
        out.append({
            "name": parts[0], "url": parts[1], "method": parts[2].upper(),
            "body": parts[3].encode("utf-8") if len(parts) > 3 and parts[3] else b"",
            "ctype": parts[4] if len(parts) > 4 else "",
        })
    return out


def split_url(url: str):
    if not url.startswith("https://"):
        raise ValueError("只抓 https：" + url)
    rest = url[len("https://"):]
    hostport, _, path = rest.partition("/")
    host, _, port = hostport.partition(":")
    return host, int(port or 443), (("/" + path) if path else "/")


def build_request(t) -> bytes:
    host, _port, path = split_url(t["url"])
    lines = [
        f"{t['method']} {path} HTTP/1.1",
        f"Host: {host}",
        "Accept-Encoding: identity",
        f"User-Agent: {UA}",
        "Accept: */*",
    ]
    if t["body"]:
        if t["ctype"]:
            lines.append(f"Content-Type: {t['ctype']}")
        lines.append(f"Content-Length: {len(t['body'])}")
    lines.append("Connection: close")
    return (SEP.join(lines) + SEP + SEP).encode("ascii") + t["body"]


def capture(proxy_host, proxy_port, t, timeout):
    host, port, _ = split_url(t["url"])
    request = build_request(t)
    cmd = [
        OPENSSL, "s_client",
        "-proxy", f"{proxy_host}:{proxy_port}",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-quiet", "-ign_eof",
    ]
    proc = subprocess.run(cmd, input=request, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)
    resp = proc.stdout or b""
    if not resp:
        raise ConnectionError("openssl 未返回响应：" + (proc.stderr or b"")[:120].decode("latin-1", "replace"))
    truncated = len(resp) > BODY_CAP
    if truncated:
        resp = resp[:BODY_CAP]
    return request, resp, {"truncated": truncated,
                           "started_at_utc": now(),
                           "tls_client": "openssl s_client (python ssl 与 Burp Java TLS 不互操作)"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--proxy", default="127.0.0.1:8080")
    ap.add_argument("--delay", type=float, default=1.5)
    ap.add_argument("--timeout", type=float, default=45.0)
    ap.add_argument("--only", default="")
    args = ap.parse_args(argv)

    ph, pp = args.proxy.split(":")
    targets = parse_targets(Path(args.targets))
    if args.only:
        targets = [t for t in targets if args.only in t["name"]]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    ok = fail = 0
    with (out / "manifest.jsonl").open("w", encoding="utf-8", newline="\n") as mf:
        for i, t in enumerate(targets, 1):
            row = {"name": t["name"], "url": t["url"], "method": t["method"],
                   "request_body_bytes": len(t["body"]), "proxy": args.proxy,
                   "capture_route": "burp-proxy-openssl"}
            try:
                req, resp, meta = capture(ph, int(pp), t, args.timeout)
                annotation = ("# curl_url: " + t["url"] + SEP).encode("ascii")
                blob = annotation + req + resp
                fp = out / (t["name"] + ".raw")
                fp.write_bytes(blob)
                row.update(meta)
                row.update({
                    "file": fp.name,
                    "http_status": resp.split((SEP).encode())[0].decode("latin-1"),
                    "response_bytes": len(resp),
                    "total_bytes": len(blob),
                    "annotated": True,
                    "wire_request_sha256": hashlib.sha256(req).hexdigest(),
                    "sha256_of_whole_file": hashlib.sha256(blob).hexdigest(),
                    "finished_at_utc": now(),
                })
                ok += 1
                print(f"  [{i}/{len(targets)}] OK   {t['name']:24} "
                      f"{row['http_status'][:26]:28} {len(resp):>8}B")
            except Exception as exc:
                row.update({"error": f"{type(exc).__name__}: {exc}"[:200],
                            "finished_at_utc": now()})
                fail += 1
                print(f"  [{i}/{len(targets)}] FAIL {t['name']:24} "
                      f"{type(exc).__name__}: {str(exc)[:60]}")
            mf.write(json.dumps(row, ensure_ascii=False) + "\n")
            mf.flush()
            time.sleep(args.delay)

    print(f"\n  完成：成功 {ok} ｜ 失败 {fail} ｜ 目录 {out}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
