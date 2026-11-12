"""第二轮真实抓包（直连或经 Burp Proxy，逐字节保存）。

设计要点（都来自前一轮的教训）：
    · 端点类型要多样：查询串 / 非 HTML / POST 带正文 / 首页对照
    · 文件首行 `# curl_url: <完整URL>` 是 scheme 凭据（loader.detect_scheme 认它），
      但这行**只落盘、不上线** —— 发到线上会被当成非法请求行，Burp 直接掐连接（踩过）
    · Host 保持标准写法，不写默认端口（避免 vhost 行为变化与跨线对账错位）
    · manifest 记证书 SHA256 与是否 PortSwigger 签发；直连时记真实站点证书

用法：
    python cap2.py --direct --targets … --out …
    python cap2.py --proxy 127.0.0.1:8080 --targets … --out …

铁律：抓不到就记 error，不产文件、不补字节、不修饰。
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import socket
import ssl
import time
from pathlib import Path

CR = chr(13)
LF = chr(10)
SEP = CR + LF
CRLF = SEP.encode()
HEAD_END = (CR + LF + CR + LF).encode()
BODY_CAP = 256 * 1024
UA = "CyberMate-2BOT-capture/2.0 (security-header self-check)"


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_targets(path: Path):
    out = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split("|")]
        if len(parts) < 3:
            print(f"    跳过第 {lineno} 行（字段不足）：{s[:60]}")
            continue
        out.append({
            "name": parts[0],
            "url": parts[1],
            "method": parts[2].upper(),
            "body": parts[3].encode("utf-8") if len(parts) > 3 and parts[3] else b"",
            "ctype": parts[4] if len(parts) > 4 else "",
            # 第 6 字段：自定义请求头，格式 `Name: value;;Name: value`
            # 为什么要它：Origin / Cookie 这类头决定规则能不能被"考"到——
            # 不发 Origin，cors-* 三条规则永远是空真（clean 是空真，不是"看过没中"）。
            "headers": parts[5] if len(parts) > 5 else "",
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
    for pair in (t.get("headers") or "").split(";;"):
        pair = pair.strip()
        if pair and ":" in pair:
            lines.append(pair)
    if t["body"]:
        if t["ctype"]:
            lines.append(f"Content-Type: {t['ctype']}")
        lines.append(f"Content-Length: {len(t['body'])}")
    lines.append("Connection: close")
    return (SEP.join(lines) + CR + LF + CR + LF).encode("ascii") + t["body"]


def _read_all(tls):
    buf = b""
    while True:
        chunk = tls.recv(65536)
        if not chunk:
            break
        buf += chunk
        if len(buf) > BODY_CAP:
            buf = buf[:BODY_CAP]
            break
    return buf


def capture(proxy, t, timeout):
    host, port, _path = split_url(t["url"])
    request = build_request(t)
    started = now()
    s = socket.create_connection(proxy if proxy else (host, port), timeout=timeout)
    try:
        if proxy:
            s.sendall((f"CONNECT {host}:{port} HTTP/1.1" + SEP +
                       f"Host: {host}:{port}" + SEP +
                       f"User-Agent: {UA}" + SEP + SEP).encode("ascii"))
            head = b""
            while HEAD_END not in head:
                c = s.recv(4096)
                if not c:
                    raise ConnectionError("CONNECT 无响应：" + repr(head[:60]))
                head += c
            if b" 200 " not in head.split(CRLF)[0]:
                raise ConnectionError("CONNECT 被拒：" + repr(head.split(CRLF)[0][:60]))

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        tls = ctx.wrap_socket(s, server_hostname=host)
        der = tls.getpeercert(binary_form=True) or b""
        tls.sendall(request)
        resp = _read_all(tls)
        try:
            tls.close()
        except Exception:
            pass
        if not resp:
            raise ConnectionError("响应 0 字节")
        return request, resp, {
            "started_at_utc": started,
            "cert_sha256": hashlib.sha256(der).hexdigest() if der else "",
            "cert_signed_by_burp": b"PortSwigger" in der,
        }
    finally:
        try:
            s.close()
        except Exception:
            pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--proxy", default="127.0.0.1:8080")
    ap.add_argument("--direct", action="store_true")
    ap.add_argument("--delay", type=float, default=1.5)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--only", default="")
    ap.add_argument("--attempts", type=int, default=2, help="单个目标最多尝试次数（含首次）")
    args = ap.parse_args(argv)

    proxy = None
    if not args.direct:
        # 接受两种写法：`host:port` 与 `http://host:port`。
        # 原先只 split(":") 一次，带 scheme 就 ValueError: too many values to unpack
        # ——用户/脚本按 URL 习惯传代理地址时直接崩（本机实测）。
        raw = args.proxy.strip()
        if "://" in raw:
            raw = raw.split("://", 1)[1]
        raw = raw.rstrip("/")
        if ":" not in raw:
            raise SystemExit(f"--proxy 需要 host:port（收到 {args.proxy!r}）")
        ph, pp = raw.rsplit(":", 1)
        proxy = (ph, int(pp))

    targets = parse_targets(Path(args.targets))
    if args.only:
        targets = [t for t in targets if args.only in t["name"]]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    route = "burp-proxy" if proxy else "direct-tun"
    ok = fail = 0
    with (out / "manifest.jsonl").open("w", encoding="utf-8", newline=LF) as mf:
        for i, t in enumerate(targets, 1):
            row = {"name": t["name"], "url": t["url"], "method": t["method"],
                   "request_body_bytes": len(t["body"]),
                   "proxy": f"{proxy[0]}:{proxy[1]}" if proxy else None,
                   "capture_route": route}
            req = resp = meta = None
            last = None
            for attempt in range(1, max(1, args.attempts) + 1):
                try:
                    req, resp, meta = capture(proxy, t, args.timeout)
                    break
                except Exception as exc:
                    last = exc
                    if attempt < args.attempts:
                        # SSL EOF / 超时多为对端限速或代理抖动：退避后重试一次
                        time.sleep(3.0)
            try:
                if req is None:
                    raise last if last else RuntimeError("未抓到")
                annotation = ("# curl_url: " + t["url"] + SEP).encode("ascii")
                blob = annotation + req + resp
                fp = out / (t["name"] + ".raw")
                fp.write_bytes(blob)
                row.update(meta)
                row.update({
                    "file": fp.name,
                    "http_status": resp.split(CRLF)[0].decode("latin-1"),
                    "response_bytes": len(resp),
                    "total_bytes": len(blob),
                    "truncated": len(resp) >= BODY_CAP,
                    "annotated": True,
                    "wire_request_sha256": hashlib.sha256(req).hexdigest(),
                    "sha256_of_whole_file": hashlib.sha256(blob).hexdigest(),
                    "finished_at_utc": now(),
                })
                ok += 1
                print(f"  [{i}/{len(targets)}] OK   {t['name']:24} "
                      f"{row['http_status'][:26]:28} {len(resp):>8}B "
                      f"burp_cert={meta['cert_signed_by_burp']}")
            except Exception as exc:
                row.update({"error": f"{type(exc).__name__}: {exc}"[:200],
                            "finished_at_utc": now()})
                fail += 1
                print(f"  [{i}/{len(targets)}] FAIL {t['name']:24} "
                      f"{type(exc).__name__}: {str(exc)[:60]}")
            mf.write(json.dumps(row, ensure_ascii=False) + LF)
            mf.flush()
            time.sleep(args.delay)

    print(f"\n  完成：成功 {ok} ｜ 失败 {fail} ｜ 目录 {out} ｜ 路线 {route}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
