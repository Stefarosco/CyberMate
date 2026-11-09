#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""直连逐字节抓取真实响应（A 线：对照组）。

设计红线（批次要求，逐条对应）：
1. **绝不伪造**：抓不到（超时 / 连接失败 / 一个响应字节都没收到）→ **不落文件**，
   只在 manifest 记 `error`。绝不写空文件、绝不补字节、绝不重排/美化/重编码。
2. **逐字节**：文件内容 = 请求块原字节 + `\\r\\n\\r\\n` + 响应原字节（含状态行/头/正文，
   原样来自 socket，不解码、不再编码）。
3. **可对账**：每份写一行 JSON 到 `manifest.jsonl`，字段见 `MANIFEST_FIELDS`。
4. **只标准库**：socket / ssl / json / hashlib / argparse / datetime / time。

用法
----
    python -B tools/capture_real.py \
        --targets data/capture-targets-20261108.txt \
        --out data/real-20261108-direct

    # 只抓前 5 条（调试用）
    python -B tools/capture_real.py … --limit 5

    # 干跑：只打印将要抓什么，不联网、不落盘
    python -B tools/capture_real.py … --dry-run

产物
----
    <out>/<name>.raw          一份报文（请求块 + 响应原文）
    <out>/manifest.jsonl      每份一行，UTF-8，LF 结尾（manifest 不是语料，不受 CRLF 约束）

`manifest.jsonl` 里的 ``truncated=true`` 表示**响应体**超过上限被截断（截断点写在
``body_bytes``），文件本身仍是从首字节开始的真实前缀，未被改写。
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import socket
import ssl
import sys
import time
from dataclasses import dataclass
from pathlib import Path

# 响应体上限（字节）。超过则截断并标 truncated=true。
BODY_CAP = 128 * 1024
# 请求间隔（秒），要求 ≥1.5s
MIN_INTERVAL = 1.5
# 连接/读取超时（秒）
DEFAULT_TIMEOUT = 20.0
# 用户代理：标明这一份是"1 BOT 直连"抓的，方便三线对账时区分来源，不影响字节保真
USER_AGENT = "CyberMate-1BOT-direct/1.0"
CRLF = b"\r\n"
HEAD_END = b"\r\n\r\n"

MANIFEST_FIELDS = (
    "name", "url", "method", "ip", "sni",
    "started_at_utc", "finished_at_utc",
    "http_status", "request_bytes", "response_bytes", "body_bytes",
    "content_type", "server", "sha256_of_whole_file", "truncated", "error",
    # 非必需但有用：TLS 证书是否验过（抓包不带校验，如实记下来，不假称"安全"）
    "tls_verified",
    # 正文是否收全：True / False / None=判不出（无 Content-Length 且非 chunked）
    "body_complete",
    # 读过程有异常但内容仍完整时的说明（不掩盖）
    "read_note",
)


@dataclass(frozen=True)
class Target:
    name: str
    url: str
    method: str
    host: str
    port: int
    path: str
    tls: bool
    body: bytes = b""
    content_type: str = ""

    @property
    def key(self) -> str:
        """去重键：同一主机（含端口）只抓一次。"""
        return f"{'https' if self.tls else 'http'}://{self.host}:{self.port}"


def parse_targets(text: str) -> list[Target]:
    """解析靶场清单：`name|url|method`，# 开头为注释，空行忽略。

    同一主机（scheme+host+port）只保留**第一条**——批次要求"每个主机只请求一次"。
    """
    seen: set[str] = set()
    out: list[Target] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) != 3:
            raise ValueError(f"清单第 {lineno} 行不是 name|url|method：{raw!r}")
        name, url, method = parts
        method = method.upper()
        scheme, host, port, path, tls = _split_url(url, lineno)
        target = Target(name=name, url=url, method=method, host=host,
                        port=port, path=path, tls=tls)
        if target.key in seen:
            continue
        seen.add(target.key)
        out.append(target)
    return out


def _split_url(url: str, lineno: int) -> tuple[str, str, int, str, bool]:
    """把 URL 拆成 (scheme, host, port, path, tls)——只支持 http/https。"""
    lowered = url.lower()
    if lowered.startswith("https://"):
        tls, rest, default_port = True, url[8:], 443
    elif lowered.startswith("http://"):
        tls, rest, default_port = False, url[7:], 80
    else:
        raise ValueError(f"清单第 {lineno} 行不是 http(s) URL：{url!r}")
    hostport, _, path = rest.partition("/")
    path = "/" + path if path or rest.endswith("/") else "/"
    host, _, port_text = hostport.partition(":")
    port = int(port_text) if port_text else default_port
    if not host:
        raise ValueError(f"清单第 {lineno} 行缺主机：{url!r}")
    return "https" if tls else "http", host, port, path, tls


def build_request_bytes(target: Target) -> bytes:
    """装配请求块：注记行 + 请求行 + 头 + 可选正文。

    注记行 `# curl_url: <完整 URL>` 是 scheme 的显式凭据（`loader.detect_scheme` 认它），
    不改变线上实际发出的请求；Host 保持标准写法，不写默认端口。

    2026-11-09 起支持 POST：带 body 时补 `Content-Type` 与 `Content-Length`，
    正文紧跟在头部结束空行之后。**正文由调用方给出，本函数不生成任何内容。**
    """
    lines = [
        f"# curl_url: {target.url}",
        f"{target.method} {target.path} HTTP/1.1",
        f"Host: {target.host}",
        "Accept-Encoding: identity",
        f"User-Agent: {USER_AGENT}",
        "Accept: */*",
    ]
    body = target.body or b""
    if body:
        if target.content_type:
            lines.append(f"Content-Type: {target.content_type}")
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    sep = chr(13) + chr(10)
    head = (sep.join(lines) + sep + sep).encode("ascii")
    return head + body

def split_head(response: bytes) -> tuple[bytes, bytes]:
    """把响应拆成 (头部含 CRLFCRLF, 正文)。没有 CRLFCRLF 时头部为全部、正文为空。"""
    idx = response.find(HEAD_END)
    if idx == -1:
        return response, b""
    return response[: idx + len(HEAD_END)], response[idx + len(HEAD_END):]


def assemble_exchange(request: bytes, response: bytes,
                      *, body_cap: int = BODY_CAP) -> tuple[bytes, int, bool]:
    """装配一份语料：(文件字节, 正文字节数, 是否截断)。

    截断**只作用于响应体**，头部与正文前缀保持原样；不做任何换行归一。
    """
    head, body = split_head(response)
    truncated = len(body) > body_cap
    if truncated:
        body = body[:body_cap]
    payload = request + response[: len(head)] + body
    return payload, len(body), truncated


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _header_value(head_bytes: bytes, name: str) -> str:
    """从响应头部按行取一个头值（大小写不敏感，只取第一处；取不到返回空串）。"""
    wanted = name.lower().encode("ascii")
    for line in head_bytes.split(CRLF):
        if not line or b":" not in line:
            continue
        key, _, value = line.partition(b":")
        if key.strip().lower() == wanted:
            return value.strip().decode("latin-1")
    return ""


def _status_code(response: bytes) -> int | None:
    first = response.split(CRLF, 1)[0]
    parts = first.split(b" ")
    if len(parts) >= 2 and parts[0].upper() in (b"HTTP/1.1", b"HTTP/1.0") and parts[1].isdigit():
        return int(parts[1])
    return None


def read_response(sock, *, body_cap: int = BODY_CAP, timeout: float = DEFAULT_TIMEOUT):
    """从 socket 读到 EOF（或读满 头部 + body_cap 多一点）。

    返回 ``(bytes, error)``：``error`` 非 None 表示**读过程本身出错**（超时 / 连接被重置）。
    这种"只拿到头、正文没了"的情形必须报错，**不能当成"服务端就是空正文"** ——
    否则会把数据丢失伪装成一次成功的抓取（真实语料里已复现：Content-Length 49364、实收 0）。
    """
    sock.settimeout(timeout)
    buf = bytearray()
    error = None
    while True:
        try:
            chunk = sock.recv(65536)
        except (socket.timeout, TimeoutError) as exc:
            error = f"读取超时（已收 {len(buf)}B）：{exc}"
            break
        except OSError as exc:
            error = f"{type(exc).__name__}（已收 {len(buf)}B）：{exc}"
            break
        if not chunk:
            break
        buf.extend(chunk)
        idx = bytes(buf).find(HEAD_END)
        # 已经拿到头部且正文字节数超过上限：够判截断了，再多读只是浪费流量
        if idx != -1 and len(buf) - (idx + len(HEAD_END)) > body_cap:
            break
    return bytes(buf), error


def body_completeness(head_bytes: bytes, body_bytes: bytes, *, truncated: bool) -> bool | None:
    """正文是否收全：能判就返回 True/False，判不出返回 ``None``。"""
    if truncated:
        return False
    if b"chunked" in _header_value(head_bytes, "Transfer-Encoding").lower().encode("latin-1"):
        # 分块编码自带终止块 `0\\r\\n\\r\\n`
        return body_bytes.endswith(b"0\r\n\r\n") or body_bytes.endswith(b"0\r\n")
    raw_length = _header_value(head_bytes, "Content-Length")
    if not raw_length.isdigit():
        return None
    return int(raw_length) == len(body_bytes)


def wire_bytes(request: bytes) -> bytes:
    """去掉开头连续的 `# ` 注记行：**注记只属于文件，不属于线上请求**。

    2026-11-09（1 BOT 验收 `ff90fad` 时发现的 P1）：`build_request_bytes()` 把
    `# curl_url:` 注记拼在第一位，而 `capture_one()` 直接 `sendall(request)`
    ⇒ 线上首行变成 `# curl_url: https://…`，这是**非法请求行**，服务端会 400 或直接断连。
    结果是"抓包全失败但看起来像站点问题"，最危险的那种失真。

    现在：`sendall(wire_bytes(request))`，文件仍写 `request`（含注记，供 `detect_scheme` 用）。
    """
    sep = (chr(13) + chr(10)).encode()
    lines = request.split(sep)
    index = 0
    while index < len(lines) and lines[index].startswith(b"#"):
        index += 1
    return sep.join(lines[index:])


def capture_one(target: Target, *, timeout: float = DEFAULT_TIMEOUT,
                body_cap: int = BODY_CAP, connector=None) -> tuple[dict, bytes | None]:
    """抓一条。返回 (manifest 记录, 文件字节 | None)。

    ``connector`` 可注入（测试用）：签名 ``connector(target, timeout) -> (sock, ip)``。
    失败时**不产生文件字节**，记录里 `error` 非空。
    """
    request = build_request_bytes(target)
    wire = wire_bytes(request)
    record = {field: None for field in MANIFEST_FIELDS}
    record.update({
        "name": target.name,
        "url": target.url,
        "method": target.method,
        "sni": target.host if target.tls else None,
        "request_bytes": len(wire),          # 线上真正发出去的字节数（不含注记行）
        "response_bytes": 0,
        "body_bytes": 0,
        "truncated": False,
        "error": None,
    })
    record["started_at_utc"] = _now()
    connect = connector or _default_connector
    sock = None
    try:
        connected = connect(target, timeout)
        if len(connected) == 3:
            sock, ip, verified = connected
        else:                                  # 测试可注入只返回 (sock, ip)
            sock, ip = connected
            verified = None
        record["ip"] = ip
        record["tls_verified"] = verified
        sock.sendall(wire)
        response, read_error = read_response(sock, body_cap=body_cap, timeout=timeout)
    except Exception as exc:                      # noqa: BLE001 —— 任何失败都不许伪造
        record["error"] = f"{type(exc).__name__}: {exc}"
        record["finished_at_utc"] = _now()
        return record, None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:                     # noqa: BLE001
                pass

    record["finished_at_utc"] = _now()
    if not response:
        record["error"] = "EmptyResponse: 收到了 0 个响应字节（不写文件、不补字节）"
        return record, None

    payload, body_bytes, truncated = assemble_exchange(request, response, body_cap=body_cap)
    head, body = split_head(response)
    complete = body_completeness(head, body, truncated=truncated)
    record["body_complete"] = complete
    if not truncated and complete is False:
        # 服务端声明了长度/分块终止但正文没到齐 —— 宁可少一份，也不发半份冒充完整
        record["error"] = ("IncompleteBody: 正文未收全（Content-Length/分块终止与实收不符）"
                           + (f"；读过程异常：{read_error}" if read_error else ""))
        return record, None
    if read_error and complete is None and not truncated:
        record["error"] = f"ReadError: {read_error}"
        return record, None
    if read_error:
        record["read_note"] = f"读过程有异常但内容完整或已按上限截断：{read_error}"
    record["http_status"] = _status_code(response)
    record["response_bytes"] = len(response)
    record["body_bytes"] = body_bytes
    record["truncated"] = truncated
    record["content_type"] = _header_value(head, "Content-Type")
    record["server"] = _header_value(head, "Server")
    record["sha256_of_whole_file"] = hashlib.sha256(payload).hexdigest()
    return record, payload


def _default_connector(target: Target, timeout: float):
    """真实连接：TCP → (TLS)。返回 (sock, 对端 IP, 证书是否验过)。"""
    raw = socket.create_connection((target.host, target.port), timeout=timeout)
    ip = raw.getpeername()[0]
    if not target.tls:
        return raw, ip, None
    # 抓包工具（Burp/ZAP）同样不以"证书能验过"为抓取前提；这里关校验只为拿到真实响应，
    # 校验结果如实记在 manifest 的 `tls_verified` 上（宁可知情，不假称安全）。
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        tls = ctx.wrap_socket(raw, server_hostname=target.host)
    except Exception:
        raw.close()
        raise
    return tls, ip, False


def run(targets: list[Target], out_dir: Path, *, timeout: float = DEFAULT_TIMEOUT,
        body_cap: int = BODY_CAP, interval: float = MIN_INTERVAL,
        connector=None, sleep=time.sleep, log=print,
        resume: bool = False) -> list[dict]:
    """逐条抓取并落盘。返回 manifest 记录列表（失败条目也在，error 非空）。

    ``resume=True``：已存在且非空的 `<name>.raw` 直接跳过（manifest 追加写），
    便于"分段跑 / 补抓失败条目"而不重抓成功项、不覆盖既有记录。
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "manifest.jsonl"
    records: list[dict] = []
    skipped = 0
    mode = "a" if resume else "w"
    with manifest_path.open(mode, encoding="utf-8", newline="\n") as fh:
        first = True
        for index, target in enumerate(targets, 1):
            existing = out_dir / f"{target.name}.raw"
            if resume and existing.is_file() and existing.stat().st_size > 0:
                skipped += 1
                log(f"[{index}/{len(targets)}] {target.name:<24} 跳过（已有 {existing.stat().st_size}B）")
                continue
            if not first and interval > 0:
                sleep(max(interval, MIN_INTERVAL))
            first = False
            record, payload = capture_one(target, timeout=timeout, body_cap=body_cap,
                                          connector=connector)
            if payload is not None:
                existing.write_bytes(payload)
            records.append(record)
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=False) + "\n")
            fh.flush()
            status = record["http_status"] if record["http_status"] is not None else "-"
            log(f"[{index}/{len(targets)}] {target.name:<24} {status:>4} "
                f"{record['body_bytes']:>7}B trunc={record['truncated']} "
                f"{record['error'] or ''}".rstrip())
    if skipped:
        log(f"（resume：跳过已成功的 {skipped} 条）")
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="直连逐字节抓取真实响应（A 线）")
    parser.add_argument("--targets", default="data/capture-targets-20261108.txt")
    parser.add_argument("--out", default="data/real-20261108-direct")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--body-cap", type=int, default=BODY_CAP)
    parser.add_argument("--interval", type=float, default=MIN_INTERVAL)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--skip", type=int, default=0, help="跳过前 N 条（分段跑用）")
    parser.add_argument("--resume", action="store_true",
                        help="已有非空 .raw 的条目跳过，manifest 追加写")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    text = Path(args.targets).read_text(encoding="utf-8")
    targets = parse_targets(text)
    if args.skip:
        targets = targets[args.skip:]
    if args.limit:
        targets = targets[: args.limit]
    print(f"目标 {len(targets)} 条（去重后）｜间隔 {max(args.interval, MIN_INTERVAL)}s "
          f"｜超时 {args.timeout}s ｜正文上限 {args.body_cap}B ｜resume={args.resume}")
    if args.dry_run:
        for target in targets:
            print(f"  {target.name:<24} {target.method:<5} {target.url}")
        return 0
    records = run(targets, Path(args.out), timeout=args.timeout, body_cap=args.body_cap,
                  interval=args.interval, resume=args.resume)
    ok = [r for r in records if not r["error"]]
    print(f"完成：成功 {len(ok)} ｜ 失败 {len(records) - len(ok)}")
    for record in records:
        if record["error"]:
            print(f"  失败 {record['name']}: {record['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
