"""用本机真实 Chrome 录 HAR（走真实 h2），补齐 `header.h2-connection-specific` 的空真。

## 为什么需要它

`data/real*` 里的抓包全是自建 socket / 代理路线，**构造上就是 HTTP/1.1**，
所以这条规则在真实语料上永远是空真（clean=0，一次都没被考）。
浏览器访问同样的站点会真的走 h2，录出来的 HAR 里 `httpVersion` 就是 `h2`。

## 真实性

* 真 Chrome（channel="chrome"，用本机安装版，不用 Playwright 自带 Chromium）
* 真网络、真响应，没有一处手写报文
* 只做两件额外的事：加 `Cookie` / `Origin` 请求头（喂 cors-* 与 cookie 规则），
  以及把 HAR 落到 `data/real-*-h2/`
* 每个站点单独一个 HAR 文件，便于逐份核验

## 用法

    py tools/capture_h2_har.py --out data/real-20261109c-h2 --chrome "C:/Program Files/Google/Chrome/Application/chrome.exe"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TARGETS = [
    # name, url, extra headers
    ("h2-httpbingo-cors", "https://httpbingo.org/cors",
     {"Origin": "https://evil.test", "Cookie": "a=1; session=abc"}),
    ("h2-httpbin-get", "https://httpbin.org/get?access_token=tok123&api_key=k456",
     {"Cookie": "sid=xyz"}),
    ("h2-cloudflare", "https://www.cloudflare.com/",
     {"Cookie": "cf_probe=1"}),
    ("h2-github-api", "https://api.github.com/repos/python/cpython",
     {"Origin": "https://evil.test"}),
    ("h2-mozilla", "https://www.mozilla.org/en-US/",
     {"Cookie": "mz=1"}),
]


def record(out_dir: Path, chrome: str | None, timeout_ms: int, content: str = "omit") -> int:
    from playwright.sync_api import sync_playwright

    out_dir.mkdir(parents=True, exist_ok=True)
    ok = 0
    with sync_playwright() as p:
        # 本机开着系统代理（127.0.0.1:7890）时，Chrome 经代理只走 HTTP/1.1，
        # HAR 里会全是 httpVersion=HTTP/1.1 —— 那不是"站点不支持 h2"，是代理降级。
        # 所以显式绕过代理直连，让浏览器用自己的 ALPN 协商 h2。
        launch = {"headless": True, "args": ["--no-proxy-server"]}
        if chrome:
            launch["executable_path"] = chrome
        browser = p.chromium.launch(**launch)
        try:
            for name, url, headers in TARGETS:
                har_path = out_dir / f"{name}.har"
                context = browser.new_context(
                    extra_http_headers=headers,
                    record_har_path=str(har_path),
                    record_har_mode="full",
                    record_har_content=content,
                    ignore_https_errors=False,
                )
                page = context.new_page()
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    page.wait_for_timeout(600)
                    status = "OK"
                    ok += 1
                except Exception as exc:                      # noqa: BLE001
                    status = f"失败 {type(exc).__name__}: {str(exc)[:70]}"
                finally:
                    context.close()                            # 关闭时才落盘 HAR
                print(f"  [{name}] {status}  → {har_path.name}")
        finally:
            browser.close()
    return ok


def is_h2(version) -> bool:
    """HAR 里的 `httpVersion` 是否属于 HTTP/2。

    Chrome 写 `HTTP/2.0`，DevTools 导出写 `h2`，QUIC 写 `h3`。
    第一版只比 `== "h2"`，把自己录到的 64 条 `HTTP/2.0` 全漏掉了（实测撞的）。
    `h3` **不算** h2——两者规则面不同，混算会把 h2 规则的覆盖吹大。
    """
    v = (version or "").lower()
    return v in ("h2", "http/2", "http/2.0") or v.startswith("http/2")


def summarize(out_dir: Path) -> None:
    """逐份核验：HAR 里到底有没有 h2（不许拿 HTTP/1.1 冒充 h2）。"""
    total = h2 = 0
    for har in sorted(out_dir.glob("*.har")):
        try:
            data = json.loads(har.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:                          # noqa: BLE001
            print(f"    {har.name}: 读不了（{type(exc).__name__}）")
            continue
        entries = data.get("log", {}).get("entries", [])
        versions = [e.get("response", {}).get("httpVersion") for e in entries]
        n_h2 = sum(1 for v in versions if is_h2(v))
        total += len(entries)
        h2 += n_h2
        print(f"    {har.name:28} 条目 {len(entries):>3} ｜ h2 {n_h2:>3}")
    print(f"  合计条目 {total} ｜ 其中 h2 {h2}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="用本机 Chrome 录 HAR（真实 h2）")
    ap.add_argument("--out", required=True)
    ap.add_argument("--chrome", default="", help="本机 Chrome 可执行文件（留空用 Playwright 自带）")
    ap.add_argument("--timeout", type=int, default=30000)
    ap.add_argument("--content", default="omit", choices=["omit", "embed"],
                    help="HAR 里是否内嵌响应正文；本批只判响应头，默认 omit（避免把第三方 JS/图片提交进库）")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args(argv)
    out = Path(args.out)
    if not args.summary_only:
        ok = record(out, args.chrome or None, args.timeout, args.content)
        print(f"  录制完成：{ok}/{len(TARGETS)}")
    summarize(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
