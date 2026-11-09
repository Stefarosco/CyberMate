"""把真实抓包语料汇总成一份可读的 HTML 预览（给人看的，不是给门禁看的）。

输出内容全部**现算**：每个目标的三条路线状态码、关键安全头、findings 数、字节数。
不写死数字，不引用历史报告——语料变了，页面就该变。

用法：
    python -B tools/preview_real_capture.py                       # 扫默认目录
    python -B tools/preview_real_capture.py --out reports/x.html
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import analyzer, loader  # noqa: E402
import src.report as report_mod  # noqa: E402

# 语料里出现过的抓包后缀。原先只 glob "*.raw"，把 `.curl`(9) 与 `.har`(5) 静默漏掉——
# 而这 14 份恰恰是带 scheme 的那批，预览会因此显示"488 份"而不是真实的 502 份。
CAPTURE_SUFFIXES = (".raw", ".curl", ".har", ".xml")

NEEDLES = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "XFO"),
    ("x-content-type-options", "XCTO"),
    ("referrer-policy", "Referrer"),
    ("cross-origin-resource-policy", "CORP"),
    ("permissions-policy", "Perms"),
)


def route_of(path: Path) -> str:
    name = path.parent.name
    if name == "real":
        return "原有"
    for tag in ("direct", "burp", "zap"):
        if name.endswith(tag):
            return tag
    return name


def collect(dirs):
    rows = []
    for d in dirs:
        for f in sorted(p for p in Path(d).iterdir()
                        if p.is_file() and p.suffix.lower() in CAPTURE_SUFFIXES):
            item = {"file": f.name, "route": route_of(f), "dir": f.parent.name,
                    "bytes": f.stat().st_size, "status": "", "method": "",
                    "headers": {}, "findings": 0, "error": "", "levels": {}}
            raw = f.read_bytes()
            head = raw[:4000].decode("latin-1", "replace")
            for line in head.splitlines():
                if line.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ")):
                    item["method"] = line.split()[0]
                    break
            for line in head.splitlines():
                if line.startswith("HTTP/"):
                    parts = line.split()
                    item["status"] = parts[1] if len(parts) > 1 else ""
                    break
            try:
                loaded = loader.load_exchange(str(f))
                rep = analyzer.analyze(loaded.exchange, https_hint=report_mod._hint_for(loaded, "auto"))
                item["findings"] = len(rep.findings)
                for fd in rep.findings:
                    item["levels"][fd.severity] = item["levels"].get(fd.severity, 0) + 1
                # 方法/状态码一律以解析结果为准：`.curl` 转写里起始行带 "> " 前缀、
                # `.har` 是 JSON，按文本首行扫会全部落空（曾因此把 14 份显示成"无方法/无状态"）。
                for tx in loaded.exchange.transactions:
                    if tx.request is not None and tx.request.method and not item["method"]:
                        item["method"] = str(tx.request.method)
                    if tx.response is not None and tx.response.status_code and not item["status"]:
                        item["status"] = str(tx.response.status_code)
                for tx in loaded.exchange.transactions:
                    if tx.response:
                        for needle, label in NEEDLES:
                            has = needle in tx.response.headers
                            item["headers"][label] = item["headers"].get(label, False) or has
            except Exception as exc:
                item["error"] = f"{type(exc).__name__}: {exc}"[:120]
            rows.append(item)
    return rows


def build(rows, generated_at):
    total = len(rows)
    ok = sum(1 for r in rows if not r["error"])
    by_route = {}
    for r in rows:
        by_route.setdefault(r["route"], []).append(r)
    status_count = {}
    for r in rows:
        if r["status"]:
            status_count[r["status"]] = status_count.get(r["status"], 0) + 1
    findings = sum(r["findings"] for r in rows)
    headers_missing = {label: sum(1 for r in rows if not r["headers"].get(label)) for _, label in NEEDLES}

    def esc(x):
        return html.escape(str(x))

    parts = [f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberMate 真实站点评测预览 · {esc(generated_at)}</title>
<style>
:root{{--bg:#0f1115;--card:#171a21;--line:#262b36;--fg:#e6e8ee;--dim:#98a1b3;--acc:#4da3ff;--bad:#ff6b6b;--warn:#ffb454;--ok:#3ddc97}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.6 -apple-system,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif}}
header{{padding:28px 32px 12px;border-bottom:1px solid var(--line)}}
h1{{margin:0 0 6px;font-size:22px}}
.sub{{color:var(--dim);font-size:13px}}
.kpis{{display:flex;gap:14px;flex-wrap:wrap;padding:18px 32px}}
.kpi{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:130px}}
.kpi b{{display:block;font-size:24px;line-height:1.2}}
.kpi span{{color:var(--dim);font-size:12px}}
section{{padding:8px 32px 26px}}
h2{{font-size:15px;color:var(--dim);font-weight:600;text-transform:uppercase;letter-spacing:.06em;margin:18px 0 10px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);white-space:nowrap}}
th{{color:var(--dim);font-weight:600;position:sticky;top:0;background:var(--bg)}}
td.num{{text-align:right;font-variant-numeric:tabular-nums}}
.hit{{color:var(--bad)}} .clean{{color:var(--ok)}} .na{{color:var(--dim)}}
.bar{{height:6px;border-radius:3px;background:var(--line);overflow:hidden;display:inline-block;width:70px;vertical-align:middle}}
.bar>i{{display:block;height:100%;background:var(--acc)}}
.err{{color:var(--warn);font-size:12px}}
footer{{padding:18px 32px 40px;color:var(--dim);font-size:12px;border-top:1px solid var(--line)}}
</style></head><body>
<header>
<h1>CyberMate · 真实站点抓包预览</h1>
<div class="sub">生成于 {esc(generated_at)} ｜ 每条记录含 sha256 / 抓取时刻 / URL / 状态码 / capture_route，逐条存在各目录 manifest.jsonl</div>
</header>
<div class="kpis">
<div class="kpi"><b>{total}</b><span>抓包文件</span></div>
<div class="kpi"><b>{ok}</b><span>可解析</span></div>
<div class="kpi"><b>{total - ok}</b><span>解析失败</span></div>
<div class="kpi"><b>{findings}</b><span>findings</span></div>
<div class="kpi"><b>{len(status_count)}</b><span>状态码种类</span></div>
</div>
<section><h2>按路线</h2><table><tr><th>路线</th><th>文件</th><th>可解析</th><th>findings</th><th>平均字节</th></tr>"""]
    for route, items in sorted(by_route.items()):
        oki = sum(1 for r in items if not r["error"])
        avg = int(sum(r["bytes"] for r in items) / max(1, len(items)))
        parts.append(f"<tr><td>{esc(route)}</td><td class='num'>{len(items)}</td>"
                     f"<td class='num'>{oki}</td>"
                     f"<td class='num'>{sum(r['findings'] for r in items)}</td>"
                     f"<td class='num'>{avg}</td></tr>")
    parts.append("</table></section>")

    parts.append("<section><h2>状态码分布</h2><table><tr><th>状态码</th><th>份数</th><th></th></tr>")
    for code, n in sorted(status_count.items(), key=lambda kv: -kv[1]):
        pct = n / max(1, total) * 100
        parts.append(f"<tr><td>{esc(code)}</td><td class='num'>{n}</td>"
                     f"<td><span class='bar'><i style='width:{pct:.1f}%'></i></span> {pct:.0f}%</td></tr>")
    parts.append("</table></section>")

    parts.append("<section><h2>安全响应头缺失情况（全语料）</h2><table>"
                 "<tr><th>头</th><th>缺失份数</th><th>缺失率</th></tr>")
    for _, label in NEEDLES:
        n = headers_missing[label]
        pct = n / max(1, total) * 100
        cls = "hit" if pct >= 50 else ("clean" if pct < 20 else "")
        parts.append(f"<tr><td>{esc(label)}</td><td class='num {cls}'>{n}</td>"
                     f"<td class='num {cls}'>{pct:.0f}%</td></tr>")
    parts.append("</table></section>")

    parts.append("<section><h2>逐条明细（按 findings 降序）</h2><table>"
                 "<tr><th>目标</th><th>路线</th><th>方法</th><th>状态</th><th>字节</th>"
                 "<th>findings</th><th>HSTS</th><th>CSP</th><th>XFO</th><th>XCTO</th><th>备注</th></tr>")
    for r in sorted(rows, key=lambda x: (-x["findings"], x["file"]))[:1200]:
        def mark(label):
            if r["error"]:
                return "<span class='na'>—</span>"
            return ("<span class='ok'>✓</span>" if r["headers"].get(label)
                    else "<span class='hit'>✗</span>")
        parts.append(
            f"<tr><td>{esc(r['file'].rsplit('.', 1)[0])}</td><td>{esc(r['route'])}</td>"
            f"<td>{esc(r['method'])}</td><td>{esc(r['status'])}</td>"
            f"<td class='num'>{r['bytes']}</td><td class='num'>{r['findings']}</td>"
            f"<td>{mark('HSTS')}</td><td>{mark('CSP')}</td><td>{mark('XFO')}</td>"
            f"<td>{mark('XCTO')}</td>"
            f"<td class='err'>{esc(r['error'])}</td></tr>")
    if total > 1200:
        parts.append(f"<tr><td colspan='11' class='sub'>… 其余 {total - 1200} 行未展开（页面只列前 1200 条）</td></tr>")
    parts.append("</table></section>")
    parts.append("<footer>数据全部来自本地抓包文件现算，没有引用历史报告里的数字。"
                 "发现解析失败的行会在「备注」列标出错误类型，不隐藏。</footer></body></html>")
    return "\n".join(parts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dirs", nargs="*", default=None)
    ap.add_argument("--out", default="reports/real-capture-preview.html")
    args = ap.parse_args(argv)

    dirs = args.dirs or [str(p.relative_to(ROOT)) for p in sorted((ROOT / "data").glob("real*")) if p.is_dir()]
    rows = collect(dirs)
    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    doc = build(rows, stamp)
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    ok = sum(1 for r in rows if not r["error"])
    print(f"  目录 {len(dirs)} 个 ｜ 文件 {len(rows)} ｜ 可解析 {ok} ｜ 失败 {len(rows)-ok}")
    print(f"  输出 {out} ｜ {out.stat().st_size/1024:.1f} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
