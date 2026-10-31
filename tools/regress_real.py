#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CyberMate 真实样本回归（3BOT / 阶段 2.5）。

遍历 ``data/real/``，对每份真实交换跑一遍统一入口 ``loader.load_exchange`` +
``analyzer.analyze``，把「格式识别结果 / 事务数 / finding 数 / severity 分布 /
适配 notes / 异常」打成一张表。跑不通的如实标红（TTY 用 ANSI，非 TTY 用 ``FAIL``）。

用法::

    python tools/regress_real.py                  # 全量，人读表格
    python tools/regress_real.py --json           # 机器可读
    python tools/regress_real.py --md out.md      # 存 markdown
    python tools/regress_real.py --only py_       # 只跑文件名含 py_ 的

退出码：全部加载并分析成功 = 0；任意一份失败 = 1；环境问题（找不到 src/loader.py）= 2。

设计约束（阶段 2.5 规格 §0）：
* 只用标准库，不发任何网络请求；
* 不改 ``src/`` 任何文件，只 import；
* 证据基准是 ``LoadedExchange.canonical_text``，脚本顺带校验每条 finding 的
  ``evidence`` 是否为该文本子串（规格 §1「证据基准」），不通过也计入异常。
"""

from __future__ import annotations

import argparse
import json
import re
import os
import sys
import traceback
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

REAL_DIR = os.path.join(ROOT, "data", "real")
SEVERITY_ORDER = ("high", "medium", "low", "info")


# --------------------------------------------------------------------------
# 依赖导入（loader 缺失时给出人话，而不是 ImportError 栈）
# --------------------------------------------------------------------------
def _import_stack():
    try:
        from src import analyzer, loader, http_parser     # noqa: F401
    except Exception as exc:                              # noqa: BLE001
        print(f"[环境错误] 无法导入 src/{'loader' if 'loader' in str(exc) else ''}: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        print("提示：本脚本要求 src/loader.py（阶段 2.5，1 BOT 交付）已存在。", file=sys.stderr)
        raise SystemExit(2)
    return analyzer, loader, http_parser


# --------------------------------------------------------------------------
# 单文件回归
# --------------------------------------------------------------------------
def run_one(path, analyzer, loader, https_mode="auto"):
    """跑一份样本，返回结构化结果（永不抛异常）。"""
    name = os.path.basename(path)
    result = {
        "file": name,
        "ok": False,
        "source_format": None,
        "transactions": None,
        "findings": None,
        "severity": {key: 0 for key in SEVERITY_ORDER},
        "skipped_rules": None,
        "notes": [],
        "error": None,
        "error_kind": None,
        "evidence_violations": [],
        "rules_hit": [],
        "body_paths": [],
        "untraced_degradations": [],
        "scheme": None,
        "https_hint": None,
        "message_warnings": [],
        "message_warnings_has_key": None,
        "curl_meta_in_body": [],
        "curl_cl_leftover": [],
    }
    try:
        loaded = loader.load_exchange(path)
    except Exception as exc:                              # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["error_class"] = type(exc).__name__
        result["error_kind"] = ("识别失败(UnknownFormatError)"
                                if type(exc).__name__ == "UnknownFormatError"
                                else "适配失败")
        # AdapterError 只会在「格式已认出来、规范化文本解析不了」时抛，
        # 所以格式列仍然可以标出「已识别」
        if type(exc).__name__ == "AdapterError":
            result["source_format"] = "已识别→失败"
        return result

    result["source_format"] = getattr(loaded, "source_format", None)
    # 2.5.2-D9：适配器把 scheme 传出来了，回归也必须透传，否则 missing-hsts 永远测不到
    scheme = getattr(loaded, "scheme", None)
    result["scheme"] = scheme
    if https_mode == "yes":
        hint = True
    elif https_mode == "no":
        hint = False
    else:
        hint = True if scheme == "https" else False if scheme == "http" else None
    result["https_hint"] = hint
    result["notes"] = list(getattr(loaded, "notes", []) or [])
    exchange = getattr(loaded, "exchange", None)
    canonical = getattr(loaded, "canonical_text", "") or ""
    result["transactions"] = len(getattr(exchange, "transactions", []) or [])

    try:
        report = analyzer.analyze(exchange, https_hint=hint)
    except Exception as exc:                              # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["error_kind"] = "analyze"
        result["traceback"] = traceback.format_exc(limit=3)
        return result

    # 2.5.1 关注点：每份样本走了哪条正文降级路径（truncated / opaque / 正常）
    for index, txn in enumerate(getattr(exchange, "transactions", []) or []):
        for where in ("request", "response"):
            message = getattr(txn, where, None)
            if message is None:
                continue
            kind = getattr(message, "body_kind", None)
            warnings = list(getattr(message, "warnings", []) or [])
            result["body_paths"].append({
                "transaction": index, "where": where, "body_kind": kind,
                "warnings": warnings,
            })
            if kind in ("truncated", "opaque") and not warnings and not result["notes"]:
                result["untraced_degradations"].append(
                    f"t{index}.{where} body_kind={kind} 但没有 warning 也没有 notes")

    payload = report.to_dict()
    result["message_warnings_has_key"] = "message_warnings" in payload
    result["message_warnings"] = payload.get("message_warnings") or []
    result["curl_meta_in_body"], result["curl_cl_leftover"] = curl_pollution_check(name, exchange)
    missing, extra = message_warning_correspondence(exchange, payload)
    result["message_warnings_missing"] = [f"{w} t{t}: {x[:60]}" for w, t, x in missing]
    result["message_warnings_extra"] = [f"{w} t{t}: {x[:60]}" for w, t, x in extra]
    findings = list(report.findings)
    result["findings"] = len(findings)
    counts = Counter(f.severity for f in findings)
    result["severity"] = {key: counts.get(key, 0) for key in SEVERITY_ORDER}
    result["skipped_rules"] = len(getattr(report, "skipped", []) or [])
    result["rules_hit"] = sorted({f.rule_id for f in findings})
    # 规格 §1：evidence 必须是 canonical_text 的子串
    result["evidence_violations"] = [
        {"rule_id": f.rule_id, "evidence": f.evidence[:80]} for f in findings
        if f.evidence not in canonical
    ]
    result["ok"] = True
    return result


# --------------------------------------------------------------------------
# 输出
# --------------------------------------------------------------------------
def _cell(value):
    if value is None:
        return "—"
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_table(results, color=True):
    head = ("文件", "格式", "scheme", "事务", "finding", "high", "med", "low", "info",
            "notes", "正文降级", "异常")
    widths = [max(len(head[0]), *(len(r["file"]) for r in results)) if results else len(head[0])]
    rows = []
    for r in results:
        sev = r["severity"]
        anomaly = ""
        if r["error"]:
            anomaly = f"{r['error_kind']}：{r['error']}"
        elif r["evidence_violations"]:
            anomaly = f"{len(r['evidence_violations'])} 条 evidence 不在 canonical_text 里"
        elif r.get("untraced_degradations"):
            anomaly = "降级未留痕：" + "；".join(r["untraced_degradations"])
        elif r.get("curl_meta_in_body"):
            anomaly = "正文混入 curl 元信息：" + "；".join(r["curl_meta_in_body"][:2])
        elif r.get("curl_cl_leftover"):
            anomaly = "curl 样本出现 cl-leftover：" + r["curl_cl_leftover"][0]
        elif r.get("message_warnings_missing"):
            anomaly = f"message_warnings 漏传播 {len(r['message_warnings_missing'])} 条"
        elif r.get("message_warnings_extra"):
            anomaly = f"message_warnings 多出 {len(r['message_warnings_extra'])} 条非真警告"
        rows.append([
            r["file"], _cell(r["source_format"]), _cell(r.get("scheme")),
            _cell(r["transactions"]),
            _cell(r["findings"]), str(sev.get("high", 0)), str(sev.get("medium", 0)),
            str(sev.get("low", 0)), str(sev.get("info", 0)),
            str(len(r["notes"])), summarize_body_paths(r), anomaly or "ok",
        ])

    flat = [head] + rows
    widths = [max(len(row[i]) for row in flat) for i in range(len(head))]
    # 中文按 2 列宽对齐
    def w(text):
        return sum(2 if ord(ch) > 0x2E80 else 1 for ch in text)

    def pad(text, width):
        return text + " " * max(0, width - w(text))

    out = []
    line = "  ".join(pad(head[i], widths[i]) for i in range(len(head)))
    out.append(line.rstrip())
    out.append("  ".join("-" * widths[i] for i in range(len(head))))
    for row, res in zip(rows, results):
        cells = [pad(row[i], widths[i]) for i in range(len(head))]
        text = "  ".join(cells).rstrip()
        polluted = bool(res.get("curl_meta_in_body") or res.get("curl_cl_leftover"))
        if color and (not res["ok"] or polluted):
            text = f"\033[31m{text}\033[0m"          # 跑不通的整行标红
        elif color and res["evidence_violations"]:
            text = f"\033[33m{text}\033[0m"          # 证据子串不满足：黄
        out.append(text)
    return "\n".join(out)


def render_markdown(results):
    lines = [
        "| 文件 | 格式 | scheme | 事务 | finding | high | medium | low | info | notes | 正文降级 | 异常 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for r in results:
        sev = r["severity"]
        if r["error"]:
            anomaly = f"**FAIL** {r['error_kind']}：{r['error']}"
        elif r["evidence_violations"]:
            anomaly = f"{len(r['evidence_violations'])} 条 evidence 不在 canonical_text"
        else:
            anomaly = "ok"
        lines.append(
            f"| `{r['file']}` | {_cell(r['source_format'])} | {_cell(r.get('scheme'))} "
            f"| {_cell(r['transactions'])} "
            f"| {_cell(r['findings'])} | {sev.get('high', 0)} | {sev.get('medium', 0)} "
            f"| {sev.get('low', 0)} | {sev.get('info', 0)} | {len(r['notes'])} "
            f"| {summarize_body_paths(r)} | {anomaly} |"
        )
    return "\n".join(lines)


CURL_META_TOKENS = ("bytes data", "data not shown", "Dload", "Xferd", "% Total")
# 字符进度条（非 TTY 形态）：一连串 # 后跟百分比，例如 "###...  49.4%"
CURL_BAR_RE = re.compile(r"#{3,}[^%\r\n]{0,40}\d+(?:\.\d+)?%")
# 被 CR 粘住的 curl 日志行（不在行首，所以 ^ 锚定的过滤抓不到）
CURL_GLUED_STAR_RE = re.compile(r"[^\r\n]\* (?:Connection|Connected|Closing)")


def curl_pollution_check(name, exchange):
    """2.5.10-K4：curl 样本里出现 cl-leftover 或正文含 curl 元信息 → 标红。

    覆盖两套进度表形态：TTY 下两行表（`% Total` / `Dload Upload`）与非 TTY
    下的字符条（`#=#=#`）；以及 `{ [N bytes data]`、`} [data not shown]`。
    """
    meta, leftover = [], []
    if not name.endswith(".curl"):
        return meta, leftover
    for index, txn in enumerate(getattr(exchange, "transactions", []) or []):
        for where, message in (("request", txn.request), ("response", txn.response)):
            if message is None:
                continue
            body = getattr(message, "body", "") or ""
            for token in CURL_META_TOKENS:
                if token in body:
                    meta.append(f"t{index}.{where} 正文含 {token!r}")
            if CURL_BAR_RE.search(body):
                meta.append(f"t{index}.{where} 正文含字符进度条（#…N%）")
            if CURL_GLUED_STAR_RE.search(body):
                meta.append(f"t{index}.{where} 正文含被 \r 粘住的 '* ' 行")
            for warning in (getattr(message, "warnings", None) or []):
                if warning.startswith("cl-leftover"):
                    leftover.append(f"t{index}.{where} {warning[:60]}")
    return meta, leftover


def message_warning_correspondence(exchange, payload):
    """2.5.8-J2：message_warnings 必须与报文层 warnings **一一对应**。

    返回 (missing, extra)：
      missing = 报文层有、报告里没有（漏传播）
      extra   = 报告里有、报文层没有（把 note 当 warning，会让"非空"判据假绿）
    """
    actual = []
    for index, txn in enumerate(getattr(exchange, "transactions", []) or []):
        for where, message in (("request", txn.request), ("response", txn.response)):
            if message is None:
                continue
            for warning in (getattr(message, "warnings", None) or []):
                actual.append((where, index, warning))
    reported = []
    for item in (payload.get("message_warnings") or []):
        if isinstance(item, dict):
            reported.append((item.get("where"), item.get("transaction"),
                             item.get("warning")))
        else:
            reported.append(tuple(item))
    missing = [entry for entry in actual if entry not in reported]
    extra = [entry for entry in reported if entry not in actual]
    return missing, extra


def summarize_body_paths(result):
    """把一份样本的正文本定界压成短标签：resp=truncated、req=content-length 等。"""
    parts = []
    for path in result.get("body_paths") or []:
        kind = path.get("body_kind")
        if not kind or kind == "none":
            continue
        short = {"content-length": "cl", "chunked": "chunked",
                 "close-delimited": "close"}.get(kind, kind)
        label = "req" if path["where"] == "request" else "resp"
        parts.append(f"{label}={short}")
    return "、".join(parts) if parts else "—"


def _body_kind_counts(results):
    counts = {}
    for result in results:
        for path in result.get("body_paths") or []:
            kind = path.get("body_kind")
            if kind and kind != "none":
                counts[kind] = counts.get(kind, 0) + 1
    return counts


def summarize(results):
    total = len(results)
    failed = [r for r in results if not r["ok"]]
    by_fmt = Counter(r["source_format"] or "(未识别)" for r in results)
    findings = sum(r["findings"] or 0 for r in results)
    sev_total = {k: sum(r["severity"].get(k, 0) for r in results) for k in SEVERITY_ORDER}
    violations = sum(len(r["evidence_violations"]) for r in results)
    return {
        "files": total,
        "loaded_ok": total - len(failed),
        "failed": [r["file"] for r in failed],
        "by_format": dict(by_fmt),
        "findings_total": findings,
        "severity_total": sev_total,
        "evidence_violations": violations,
        "notes_total": sum(len(r["notes"]) for r in results),
        "body_kind_counts": _body_kind_counts(results),
        "untraced_degradations": sum(len(r.get("untraced_degradations") or []) for r in results),
        "message_warnings_total": sum(len(r.get("message_warnings") or []) for r in results),
        "message_warnings_key_ok": all(r.get("message_warnings_has_key") in (True, None)
                                       for r in results),
        "message_warnings_missing": sum(len(r.get("message_warnings_missing") or [])
                                        for r in results),
        "message_warnings_extra": sum(len(r.get("message_warnings_extra") or [])
                                      for r in results),
        "curl_polluted": sum(1 for r in results
                             if r.get("curl_meta_in_body") or r.get("curl_cl_leftover")),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="CyberMate 真实样本回归（data/real/）")
    parser.add_argument("--dir", default=REAL_DIR, help="样本目录，默认 data/real")
    parser.add_argument("--only", default=None, help="只跑文件名包含该子串的样本")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--md", default=None, help="把 markdown 表写入该文件")
    parser.add_argument("--https-hint", choices=("auto", "yes", "no"), default="auto",
                        help="透传给 analyze()：auto 用 LoadedExchange.scheme（默认）")
    parser.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    parser.add_argument("--verbose", action="store_true", help="每份样本打印 notes 与命中规则")
    args = parser.parse_args(argv)

    analyzer, loader, _hp = _import_stack()

    if not os.path.isdir(args.dir):
        print(f"[环境错误] 样本目录不存在：{args.dir}", file=sys.stderr)
        return 2
    files = sorted(
        os.path.join(args.dir, n) for n in os.listdir(args.dir)
        if os.path.isfile(os.path.join(args.dir, n)) and not n.startswith(".")
    )
    if args.only:
        files = [p for p in files if args.only in os.path.basename(p)]
    if not files:
        print("[环境错误] 目录里没有样本文件", file=sys.stderr)
        return 2

    results = [run_one(p, analyzer, loader, args.https_hint) for p in files]
    summary = summarize(results)

    if args.json:
        print(json.dumps({"summary": summary, "results": results},
                         ensure_ascii=False, indent=2))
    else:
        color = not args.no_color and sys.stdout.isatty()
        try:
            shown_dir = os.path.relpath(args.dir, ROOT)
        except ValueError:          # --dir 在另一个盘符上（跨盘 relpath 会抛）
            shown_dir = os.path.abspath(args.dir)
        print(f"CyberMate 真实样本回归  |  目录 {shown_dir}"
              f"  |  样本 {summary['files']} 份\n")
        print(render_table(results, color=color))
        print()
        fmt_desc = "、".join(f"{k} {v}" for k, v in sorted(summary["by_format"].items()))
        print(f"格式分布：{fmt_desc}")
        print(f"成功加载并分析：{summary['loaded_ok']}/{summary['files']}"
              f"    失败：{len(summary['failed'])}")
        print(f"finding 合计：{summary['findings_total']}"
              f"（high {summary['severity_total']['high']} /"
              f" medium {summary['severity_total']['medium']} /"
              f" low {summary['severity_total']['low']} /"
              f" info {summary['severity_total']['info']}）")
        bk = summary["body_kind_counts"]
        if bk:
            print("正文定界分布：" + "、".join(f"{k} {v}" for k, v in sorted(bk.items())))
        print(f"降级未留痕：{summary['untraced_degradations']} 处"
              f"    message_warnings 合计 {summary['message_warnings_total']} 条"
              f"（键存在：{summary['message_warnings_key_ok']}）")
        print(f"curl 样本污染（元信息进正文 / cl-leftover）：{summary['curl_polluted']} 份"
              f"（2.5.10-K4）")
        print(f"message_warnings 传播对应：漏 {summary['message_warnings_missing']} 条"
              f" / 多 {summary['message_warnings_extra']} 条（2.5.8-J2）")
        print(f"适配 notes 合计：{summary['notes_total']} 条"
              f"    evidence 子串违规：{summary['evidence_violations']} 条")
        if summary["failed"]:
            print("失败样本：" + "、".join(summary["failed"]))

    if args.verbose and not args.json:
        for r in results:
            print(f"\n--- {r['file']} [{r['source_format']}] ---")
            for note in r["notes"]:
                print(f"  note: {note}")
            for path in r["body_paths"]:
                if path["body_kind"] not in (None, "none"):
                    warn = f" warnings={path['warnings']}" if path["warnings"] else ""
                    print(f"  body t{path['transaction']}.{path['where']}: "
                          f"{path['body_kind']}{warn}")
            if r["rules_hit"]:
                print("  hit: " + ", ".join(r["rules_hit"]))
            if r["error"]:
                print(f"  ERROR: {r['error']}")

    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(results) + "\n")
        if not args.json:
            print(f"\nmarkdown 表已写入 {args.md}")

    return 0 if not summary["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
