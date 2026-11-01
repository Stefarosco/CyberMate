"""把 `data/wire/*.raw` 的响应头转成 **HTTP/2 版 HAR**，用于格式无关性回归。

为什么要这个（而不是装 Docker 抓真 h2 帧）：

* 本工具**不解析帧层/HPACK**，只读版本串与头；真抓 h2 帧对我们没有增量信息；
* 客户给的最常见输入是浏览器导出的 HAR，而 Chrome 在 h2 站点上写 `"httpVersion": "h2"`；
* 所以真正要覆盖的是**"同一批真实头 + h2 版本串 + HAR 容器"**能不能被同等判定。

判据（见 `tests/test_h2_har_parity.py`）：同一份头，raw 与 h2-HAR 两种入口
产出的 `(rule_id, where)` 集合必须完全一致。

用法：

    python tools/gen_h2_har.py            # 生成到 data/formats/h2/
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import loader as ld            # noqa: E402

WIRE = PROJECT_ROOT / "data" / "wire"
OUT = PROJECT_ROOT / "data" / "formats" / "h2"
SOURCES = ("wire_csp-two-headers.raw", "wire_xfo-allow-from.raw",
           "wire_cookie-samesite-empty.raw")


def raw_to_har(path: Path, *, version="h2", url="https://h2.example") -> dict:
    """把一份 raw（请求+响应）转成最小 HAR。"""
    # 走公开入口 load_exchange：它负责 raw 的 LF/CRLF、标记与正文定界，
    # 直接调 http_parser 会因为这些细节拿不到 status（第一版就这么错了）。
    parsed = ld.load_exchange(path).exchange
    method = parsed.get("method") or "GET"
    target = parsed.get("path") or "/"
    status = parsed.get("status_code")
    if not status:
        raise SystemExit(f"{path.name}: 没有状态码，无法转 HAR")

    def as_har(headers):
        # HeaderMap.items() 会保留同名多值（CSP 两条必须都进 HAR，否则判据会少一条）
        if headers is None:
            return []
        return [{"name": name, "value": value.strip()} for name, value in headers.items()]

    return {"log": {"version": "1.2",
                    "creator": {"name": "cybermate-gen-h2", "version": "1"},
                    "entries": [{
                        "startedDateTime": "2026-11-01T00:00:00.000Z",
                        "time": 1,
                        "request": {"method": method,
                                    "url": url.rstrip("/") + target,
                                    "httpVersion": version,
                                    "headers": as_har(parsed.get("request_headers")),
                                    "queryString": [], "headersSize": -1, "bodySize": 0},
                        "response": {"status": int(status), "statusText": "",
                                     "httpVersion": version,
                                     "headers": as_har(parsed.get("response_headers")),
                                     "content": {"size": 0, "mimeType": "text/plain", "text": ""},
                                     "headersSize": -1, "bodySize": 0},
                    }]}}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    made = 0
    for name in SOURCES:
        src = WIRE / name
        if not src.exists():
            print(f"跳过（不存在）：{name}", file=sys.stderr)
            continue
        har = raw_to_har(src)
        dst = OUT / (src.stem + ".h2.har")
        dst.write_text(json.dumps(har, ensure_ascii=False, indent=1), encoding="utf-8")
        entries = len(har["log"]["entries"])
        headers = len(har["log"]["entries"][0]["response"]["headers"])
        print(f"已生成 {dst.relative_to(PROJECT_ROOT)}（{entries} 事务 / {headers} 个响应头）")
        made += 1
    print(f"共 {made} 份")
    return 0 if made else 2


if __name__ == "__main__":                      # pragma: no cover
    raise SystemExit(main())
