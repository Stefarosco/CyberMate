#!/usr/bin/env python
"""语料价值探针：这批抓包到底值不值得信。

立场
----
本脚本是**证伪器**，不是配合验收。对外宣称「真实抓包做回归」时，它要回答四件事，
每件都给数字；任何一条指向"扩量无效"，就直说，不做修饰。

用法
----
    python -B tools/probe_corpus_value.py --corpus data/real
    python -B tools/probe_corpus_value.py --corpus data/real --corpus data/real-20261108-direct
    python -B tools/probe_corpus_value.py --corpus data/real --json-out %TMPDIR%/cv.json

判定口径（写死在代码里，不依赖现场发挥）
----------------------------------------
- **重复组占比 > 30% ⇒ 直接判「扩量无效」**，并列出重复簇。
- **只有 HTML、没有 JSON/CSS/图片 ⇒ 多样性单一**。
- **状态码里 403 挑战页占比 > 50% ⇒ 假多样性**（都是 Cloudflare 挡下来的同一类页面）。
- 规则覆盖只认两种事实：`hit`（真的命中）与 `clean`/`not-applicable`/`not-triggered`/`skipped`
  都不能算"覆盖到了"；`0 hit` 的规则必须给出**结构性原因**或明确写 `unknown`。

只读：不写仓库、不改 data/、不写 __pycache__（请配 `python -B`）。
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import subprocess
import sys
import zlib
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# ---------------------------------------------------------------- 常量口径

DUP_ALARM = 0.30              # 重复组占比红线
CHALLENGE_ALARM = 0.50        # 403 挑战页占比红线
SERVER_VENDORS = (
    ("cloudflare", "Cloudflare"),
    ("nginx", "nginx"),
    ("openresty", "OpenResty"),
    ("apache", "Apache"),
    ("iis", "IIS"),
    ("microsoft-httpapi", "IIS"),
    ("gws", "Google"),
    ("envoy", "Envoy"),
    ("github.com", "GitHub"),
    ("awselb", "AWS ELB"),
    ("cloudfront", "CloudFront"),
    ("tencent", "腾讯"),
    ("tengine", "Tengine"),
)
CAPTURE_SUFFIXES = (".raw", ".curl", ".har", ".txt")


# ---------------------------------------------------------------- 基础工具

def sha16(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def dechunk_and_inflate(body: bytes, headers: dict) -> tuple[bytes, str]:
    """解压 + 去 chunked 外壳。返回 (正文, 说明)。

    只做**格式层面**的还原，不做解码猜测：解不开就原样返回并说明原因。
    """
    note = ""
    enc = (headers.get("content-encoding") or "").lower()
    if body[:2] == b"\x1f\x8b" or "gzip" in enc:
        try:
            body = gzip.decompress(body)
            note = "gzip 已解压"
        except Exception as exc:                       # noqa: BLE001
            note = f"gzip 解压失败（{type(exc).__name__}）"
    elif enc == "deflate" or body[:1] == b"\x78":
        try:
            body = zlib.decompress(body)
            note = "deflate 已解压"
        except Exception:                              # noqa: BLE001
            note = "deflate 解压失败"
    return body, note


def norm_body(body: bytes) -> bytes:
    """归一化正文：去行尾空白、压掉所有连续空白。用于重复检测。"""
    return re.sub(rb"[ \t\r\n]+", b" ", body).strip()


def header_headers(headers) -> dict:
    """HeaderMap/列表 → 小写名 → 最后一个值。"""
    out = {}
    try:
        pairs = list(headers.items())
    except Exception:                                  # noqa: BLE001
        pairs = list(headers or [])
    for name, value in pairs:
        out[str(name).strip().lower()] = str(value).strip()
    return out


def header_name_set_hash(headers: dict) -> str:
    return sha16("|".join(sorted(headers)).encode())


def vendor_of(headers: dict) -> str:
    """按 server 头与 CDN 特征判厂商；判不出写「缺失」，绝不猜。

    两条 LLM 常用的隐式特征也认——但只要**证据不足就写缺失**：
    - `cf-ray` / `cf-cache-status` 出现 ⇒ Cloudflare（不必 server 头）
    - `x-amz-cf-id` 出现 ⇒ CloudFront
    """
    if "cf-ray" in headers or "cf-cache-status" in headers:
        return "Cloudflare"
    if "x-amz-cf-id" in headers:
        return "CloudFront"
    blob = " ".join(
        str(headers.get(k, "")) for k in ("server", "via", "x-powered-by", "x-cache", "cf-ray")
    ).lower()
    for token, name in SERVER_VENDORS:
        if token in blob:
            return name
    if headers.get("server"):
        return "其它:" + headers["server"][:24]
    return "缺失"


# ---------------------------------------------------------------- 读取语料

def corpus_files(corpus: Path) -> list[Path]:
    if not corpus.exists():
        return []
    return sorted(p for p in corpus.iterdir() if p.is_file() and p.suffix.lower() in CAPTURE_SUFFIXES)


def load_transactions(path: Path) -> tuple[list[dict], str]:
    """返回 (事务列表, 错误说明)。事务 = {status, headers, body_bytes}。"""
    try:
        from src import loader
    except Exception as exc:                            # noqa: BLE001
        return [], f"导入 loader 失败：{exc}"
    try:
        loaded = loader.load_exchange(path)
    except Exception as exc:                            # noqa: BLE001
        return [], f"{type(exc).__name__}: {exc}"
    out = []
    # 2026-11-09 修：原先读 `getattr(loaded, "https_hint", None)` —— `LoadedExchange` 上
    # 根本没有 https_hint 属性（只有 scheme），getattr 静默返回 None，于是「有 scheme」这一栏
    # 恒为 0/26。这是「读不存在的字段 → 一屋子 None → 把 None 当成语料没有」的典型假绿。
    # 现在读真字段，并且**接口一变就报错**，不许再静默降级。
    if not hasattr(loaded, "scheme"):
        return [], "loader 接口变了：LoadedExchange 没有 scheme 字段（探针会静默全 None）"
    scheme = loaded.scheme
    for tr in loaded.exchange.transactions:
        req = tr.request
        resp = tr.response
        rh = header_headers(req.headers) if req is not None and req.headers else {}
        target = getattr(req, "target", None) if req is not None else None
        target = str(getattr(target, "raw", target) or "")
        rec = {
            "method": getattr(req, "method", None),
            "request_headers": rh,
            "target_query": "?" in target,
            "request_body": bool(getattr(req, "body_bytes", b"") or b"") if req is not None else False,
            "scheme": scheme,
            "version": getattr(resp, "start_line", "") if resp is not None else "",
        }
        if resp is None:
            out.append({**rec, "status": None, "headers": {}, "body": b"", "raw_body": b""})
            continue
        raw = bytes(resp.body_bytes or b"")
        hdrs = header_headers(resp.headers)
        body, _ = dechunk_and_inflate(raw, hdrs)
        out.append({
            **rec,
            "status": getattr(resp, "status_code", None),
            "headers": hdrs,
            "raw_body": raw,
            "body": body,
        })
    return out, ""


# ---------------------------------------------------------------- Q1 重复率

def q1_duplicates(corpus: Path, records: list[dict]) -> dict:
    body_groups = defaultdict(list)
    hdr_groups = defaultdict(list)
    backend_groups = defaultdict(list)
    empty_bodies = 0
    total_tx = 0
    files_with_body = set()
    for rec in records:
        for tx in rec["transactions"]:
            total_tx += 1
            nb = norm_body(tx["body"])
            if not nb:
                # 空正文（HEAD / 302 / 无实体）**不算重复**：它不是"内容一样"，
                # 而是"没有内容可比"。混进重复组会把占比虚高（第一版就栽在这：
                # 14 个空正文事务被当成同一个重复簇）。
                empty_bodies += 1
            else:
                body_groups[sha16(nb)].append(rec["name"])
                files_with_body.add(rec["name"])
            hdrs = tx["headers"]
            if hdrs:
                hdr_groups[header_name_set_hash(hdrs)].append(rec["name"])
                backend_groups[(vendor_of(hdrs), header_name_set_hash(hdrs))].append(rec["name"])

    def _summary(groups: dict) -> dict:
        dup = {k: sorted(set(v)) for k, v in groups.items() if len(set(v)) > 1}
        files_in_dup = sorted({f for v in dup.values() for f in v})
        return {
            "组数": len(groups),
            "重复组数": len(dup),
            "涉及文件数": len(files_in_dup),
            "重复簇": [{"指纹": k, "文件": v} for k, v in sorted(dup.items(), key=lambda kv: -len(kv[1]))[:8]],
        }

    n_files = len(records)
    n_with_body = len(files_with_body)
    body_sum = _summary(body_groups)
    hdr_sum = _summary(hdr_groups)
    body_ratio = body_sum["涉及文件数"] / n_with_body if n_with_body else 0.0
    hdr_ratio = hdr_sum["涉及文件数"] / n_files if n_files else 0.0

    biggest_backend = max(backend_groups.items(), key=lambda kv: len(set(kv[1])), default=(None, []))
    return {
        "文件数": n_files,
        "事务数": total_tx,
        "空正文事务": empty_bodies,
        "有正文的文件数": n_with_body,
        "正文重复": body_sum,
        "正文重复占比": round(body_ratio, 3),
        "头集合重复": hdr_sum,
        "头集合重复占比": round(hdr_ratio, 3),
        "同一后端最大簇": {
            "厂商": biggest_backend[0][0] if biggest_backend[0] else None,
            "文件数": len(set(biggest_backend[1])),
            "文件": sorted(set(biggest_backend[1])),
        },
        "IP 维度": "unknown——语料里没有记录对端 IP，本项不可从现有数据得出（不猜）",
        "判定": "扩量无效（重复组占比 > 30%）" if max(body_ratio, hdr_ratio) > DUP_ALARM else "未触发重复红线",
    }


# ---------------------------------------------------------------- Q2 多样性

def q2_diversity(records: list[dict]) -> dict:
    status = Counter()
    vendors = Counter()
    ctypes = Counter()
    html_files = set()
    json_files = set()
    asset_files = set()
    for rec in records:
        for tx in rec["transactions"]:
            status[str(tx["status"])] += 1
            hdrs = tx["headers"]
            if not hdrs:
                continue
            vendors[vendor_of(hdrs)] += 1
            ct = (hdrs.get("content-type") or "缺失").split(";")[0].strip().lower()
            ctypes[ct or "缺失"] += 1
            if "html" in ct:
                html_files.add(rec["name"])
            elif "json" in ct:
                json_files.add(rec["name"])
            elif any(k in ct for k in ("css", "javascript", "image/", "font/")):
                asset_files.add(rec["name"])
    challenges = sum(n for s, n in status.items() if s == "403")
    total = sum(status.values()) or 1
    return {
        "状态码分布": dict(status.most_common()),
        "厂商分布": dict(vendors.most_common()),
        "content-type 分布": dict(ctypes.most_common()),
        "只有 HTML？": not (json_files or asset_files),
        "含 JSON 的文件": sorted(json_files),
        "含静态资源的文件": sorted(asset_files),
        "403 占比": round(challenges / total, 3),
        "判定": (
            "假多样性（403 挑战页 > 50%）" if challenges / total > CHALLENGE_ALARM
            else ("单一（只有 HTML）" if not (json_files or asset_files) else "未触发多样性红线")
        ),
    }


# ---------------------------------------------------------------- Q3 输入可得性
#
# "零命中"有两种完全不同的成因，报告里必须分开：
#   ① 看过、没中（clean / not-triggered）—— 判据**真的跑了**；
#   ② 语料里根本没有可判输入（query 串 0 条、请求 Cookie 0 条、HTTP/2 0 条……）——
#      这时 clean 是**空真**（vacuously true），看起来"判过了"，其实这条判据一次都没被考。
# 下面这张映射是**假设**（按规则名与已知判据依赖写），用于把②挑出来；结论里必须写明这是假设，
# 要坐实得去读对应规则的实现。
RULE_INPUT_NEEDS = {
    "request.sensitive-param-in-url": "query",
    "request.duplicate-param": "query",
    "request.get-with-body": "body",
    "request.cookie-over-http": "reqcookie",
    "header.cors-reflect-origin": "origin",
    "header.cors-null-origin": "origin",
    "header.h2-connection-specific": "http2",
    "header.hsts-short-max-age": "scheme",
    "header.missing-hsts": "scheme",
    "header.missing-corp": "scheme",
}


def input_availability(records: list[dict]) -> dict:
    """语料里到底有多少「可判输入」。这是 Q3 判空真的前提。"""
    avail = Counter()
    for rec in records:
        for tx in rec["transactions"]:
            hdrs = tx["headers"]
            req = tx.get("request_headers") or {}
            avail["transactions"] += 1
            if tx.get("target_query"):
                avail["query"] += 1
            if "cookie" in req:
                avail["reqcookie"] += 1
            if "origin" in req:
                avail["origin"] += 1
            if tx.get("method") == "POST":
                avail["post"] += 1
            if tx.get("request_body"):
                avail["body"] += 1
            if tx.get("scheme") is not None:
                avail["scheme"] += 1
            if str(tx.get("version") or "").startswith("HTTP/2"):
                avail["http2"] += 1
            if "set-cookie" in hdrs:
                avail["setcookie"] += 1
    return dict(avail)



def q3_rule_coverage(corpus: Path) -> dict:
    cmd = [sys.executable, "-B", "-m", "src.report", str(corpus), "--format", "json", "--no-timestamp"]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode not in (0, 1):
        return {"可用": False, "原因": f"report 退出码 {proc.returncode}", "stderr": proc.stderr[-400:]}
    data = json.loads(proc.stdout)
    states = defaultdict(Counter)
    for inp in data.get("inputs", []):
        for rule, state in (inp.get("coverage") or {}).items():
            states[rule][state] += 1
    skip_by_rule = defaultdict(Counter)
    for item in data.get("skip_reasons") or []:
        skip_by_rule[item.get("rule_id")][item.get("reason")] += 1
    catalog = data.get("rule_catalog") or {}
    rows = []
    for rule in sorted(states):
        c = states[rule]
        rows.append({
            "规则": rule,
            "hit": c.get("hit", 0),
            "clean": c.get("clean", 0),
            "not-applicable": c.get("not-applicable", 0),
            "not-triggered": c.get("not-triggered", 0),
            "skipped": c.get("skipped", 0),
            "主要跳过原因": (skip_by_rule[rule].most_common(1) or [(None, 0)])[0][0],
        })
    zero = [r for r in rows if r["hit"] == 0]
    return {
        "可用": True,
        "语料": str(corpus),
        "规则总数": len(catalog) if catalog else len(rows),
        "逐规则": rows,
        "零命中规则": zero,
        "findings": len(data.get("findings") or []),
        "skipped_files": data.get("skipped_files"),
        "failed_inputs": sum(1 for i in data.get("inputs", []) if not i.get("ok", True)),
    }


# ---------------------------------------------------------------- Q4 守卫盲区

def q4_guard_blindspots(corpus_names: list[str]) -> dict:
    """门禁与写死数字的扫描范围：它们认不认新语料目录。"""
    gate_hits = []
    for rel in ("tools/check_all.py", "tools/check_totals.py", "tools/check_sections.py"):
        p = ROOT / rel
        if not p.exists():
            continue
        for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"data/[A-Za-z0-9_.-]+", line):
                gate_hits.append({"文件": rel, "行": lineno, "原文": line.strip()[:110]})
    # 精确取出被门禁引用的语料目录（data/xxx），不做子串匹配——
    # 第一版用 `"real" in 原文` 判，把 `data/real` 误当成"新语料目录已纳入"，假阴性。
    gate_dirs = sorted({m for h in gate_hits for m in re.findall(r"data/[A-Za-z0-9_.-]+", h["原文"])})
    # 语料目录不是"我这次跑了哪些"，而是 **data/ 下所有 real*/wire* 目录**——
    # 只拿 --corpus 参数去比，会把"我没跑但仓库里存在"的目录漏掉（假阴性）。
    data_root = ROOT / "data"
    known = []
    if data_root.exists():
        known = sorted(d.name for d in data_root.iterdir()
                       if d.is_dir() and d.name.startswith(("real", "wire")))
    new_dirs = sorted(n for n in known if f"data/{n}" not in gate_dirs)
    covered = sorted(n for n in known if f"data/{n}" in gate_dirs)

    hard = []
    tests = ROOT / "tests"
    num_pat = re.compile(r"\b(190|416|25|56)\b")
    assert_pat = re.compile(r"assert\w*\s*\([^)]*\b(190|416|25|56)\b", re.S)
    if tests.exists():
        for p in sorted(tests.glob("test_*.py")):
            text = p.read_text(encoding="utf-8", errors="replace")
            nums = sorted(set(num_pat.findall(text)))
            if not nums:
                continue
            asserted = sorted(set(assert_pat.findall(text)))
            refs_real = "data/real" in text
            # 三分法，别把"防写死的守卫"错判成"安慰剂"：
            if not asserted:
                verdict = "提及但未断言该数字（可能是防写死的守卫，需人工看一眼）"
            elif refs_real:
                verdict = "仍有效（断言的数字跑在 data/real 上）"
            else:
                verdict = "疑似安慰剂（断言写死数字，但不绑定任何语料）"
            hard.append({
                "文件": p.name,
                "出现数字": nums,
                "被断言": asserted,
                "引用 data/real": refs_real,
                "判断": verdict,
            })
    return {
        "门禁里出现 data/ 的位置": gate_hits,
        "门禁扫描的语料目录": gate_dirs,
        "已纳入门禁的新语料目录": covered or "无",
        "未被门禁纳入的语料目录": new_dirs or "无",
        "结论": ("门禁对新语料是盲的" if new_dirs else "新语料已被门禁覆盖"),
        "写死数字的用例": hard,
    }


# ---------------------------------------------------------------- 输出

def run(corpora: list[Path]) -> dict:
    report = {"语料": [], "Q1 重复率": {}, "Q2 多样性": {}, "Q3 规则覆盖": [], "Q4 守卫盲区": {}}
    per_corpus_records = {}
    for corpus in corpora:
        files = corpus_files(corpus)
        records = []
        errors = []
        for path in files:
            txs, err = load_transactions(path)
            if err:
                errors.append({"文件": path.name, "错误": err})
                continue
            records.append({"name": path.name, "transactions": txs})
        per_corpus_records[str(corpus)] = records
        report["语料"].append({
            "目录": str(corpus),
            "文件数": len(files),
            "读取成功": len(records),
            "读取失败": errors,
        })
        report["Q1 重复率"][str(corpus)] = q1_duplicates(corpus, records)
        report["Q2 多样性"][str(corpus)] = q2_diversity(records)
        avail = input_availability(records)
        q3 = q3_rule_coverage(corpus)
        q3["输入可得性"] = avail
        if q3.get("可用"):
            empty_truth = []
            for row in q3["零命中规则"]:
                need = RULE_INPUT_NEEDS.get(row["规则"])
                if need and avail.get(need, 0) == 0:
                    empty_truth.append({"规则": row["规则"], "缺少的输入": need,
                                        "语料里该类输入数": 0, "表面状态": f"clean={row['clean']}"})
            q3["空真规则（假设式推断）"] = empty_truth
        report["Q3 规则覆盖"].append(q3)
    report["Q4 守卫盲区"] = q4_guard_blindspots([p.name for p in corpora])
    return report


def print_report(report: dict) -> None:
    for item in report["语料"]:
        print(f"\n=== 语料 {item['目录']}：文件 {item['文件数']} ｜ 读取成功 {item['读取成功']}"
              + (f" ｜ **读取失败 {len(item['读取失败'])}**" if item["读取失败"] else ""))
        for err in item["读取失败"][:5]:
            print(f"    ! {err['文件']}: {err['错误']}")

    for corpus, q1 in report["Q1 重复率"].items():
        print(f"\n[Q1 重复率] {corpus}")
        print(f"  文件 {q1['文件数']} ｜ 事务 {q1['事务数']} ｜ 空正文事务 {q1['空正文事务']}")
        print(f"  正文重复：组 {q1['正文重复']['组数']} ｜ 重复组 {q1['正文重复']['重复组数']} "
              f"｜ 涉及文件 {q1['正文重复']['涉及文件数']} ｜ 占比 {q1['正文重复占比']:.1%}")
        print(f"  头集合重复：组 {q1['头集合重复']['组数']} ｜ 重复组 {q1['头集合重复']['重复组数']} "
              f"｜ 涉及文件 {q1['头集合重复']['涉及文件数']} ｜ 占比 {q1['头集合重复占比']:.1%}")
        top = q1["同一后端最大簇"]
        print(f"  同一后端最大簇：{top['厂商']} ｜ {top['文件数']} 个文件 {top['文件'][:6]}")
        print(f"  判定：**{q1['判定']}**")
        for cluster in q1["正文重复"]["重复簇"][:5]:
            if cluster["指纹"] != "<empty>":
                print(f"    重复簇 {cluster['指纹']}: {cluster['文件']}")

    for corpus, q2 in report["Q2 多样性"].items():
        print(f"\n[Q2 多样性] {corpus}")
        print(f"  状态码：{q2['状态码分布']}")
        print(f"  厂商：{q2['厂商分布']}")
        print(f"  content-type：{q2['content-type 分布']}")
        print(f"  只有 HTML？{q2['只有 HTML？']}（JSON {len(q2['含 JSON 的文件'])} 份，"
              f"静态资源 {len(q2['含静态资源的文件'])} 份）｜ 403 占比 {q2['403 占比']:.1%}")
        print(f"  判定：**{q2['判定']}**")

    for q3 in report["Q3 规则覆盖"]:
        print(f"\n[Q3 规则覆盖] {q3.get('语料')}")
        if not q3.get("可用"):
            print(f"  ! 不可用：{q3.get('原因')}")
            continue
        print(f"  规则 {q3['规则总数']} 条 ｜ findings {q3['findings']} ｜ "
              f"failed_inputs {q3['failed_inputs']} ｜ skipped_files {q3['skipped_files']}")
        zero = q3["零命中规则"]
        print(f"  零命中规则 {len(zero)} 条：")
        for row in zero:
            print(f"    - {row['规则']:<44s} clean={row['clean']:<3d} n/a={row['not-applicable']:<3d} "
                  f"not-triggered={row['not-triggered']:<3d} skipped={row['skipped']:<3d}"
                  + (f" ｜ 主因：{row['主要跳过原因']}" if row["主要跳过原因"] else ""))
        avail = q3.get("输入可得性") or {}
        if avail:
            print(f"  可判输入：事务 {avail.get('transactions',0)} ｜ 带查询串 {avail.get('query',0)} "
                  f"｜ 请求 Cookie {avail.get('reqcookie',0)} ｜ Origin {avail.get('origin',0)} "
                  f"｜ POST {avail.get('post',0)} ｜ 请求正文 {avail.get('body',0)} "
                  f"｜ 有 scheme {avail.get('scheme',0)} ｜ HTTP/2 {avail.get('http2',0)} "
                  f"｜ 响应 Set-Cookie {avail.get('setcookie',0)}")
        et = q3.get("空真规则（假设式推断）") or []
        if et:
            print(f"  **空真规则 {len(et)} 条**（语料里没有可判输入，clean 是空真，一次都没被考）：")
            for row in et:
                print(f"    ! {row['规则']:<44s} 缺 {row['缺少的输入']}（0 条）｜ {row['表面状态']}")

    q4 = report["Q4 守卫盲区"]
    print("\n[Q4 守卫盲区]")
    print(f"  门禁扫描的语料目录：{q4['门禁扫描的语料目录']}")
    print(f"  已纳入门禁：{q4['已纳入门禁的新语料目录']} ｜ 未被纳入：{q4['未被门禁纳入的语料目录']}")
    print(f"  结论：**{q4['结论']}**")
    for h in q4["门禁里出现 data/ 的位置"]:
        print(f"    {h['文件']}:{h['行']}  {h['原文']}")
    print(f"  写死数字的用例 {len(q4['写死数字的用例'])} 个：")
    for row in q4["写死数字的用例"][:14]:
        print(f"    {row['文件']:<42s} 出现{row['出现数字']} 断言{row['被断言']} ｜ {row['判断']}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="语料价值探针（证伪器）")
    parser.add_argument("--corpus", action="append", default=None,
                        help="语料目录，可重复；默认 data/real")
    parser.add_argument("--json-out", default=None, help="把完整结果写成 JSON")
    args = parser.parse_args(argv)
    corpora = [Path(c) for c in (args.corpus or [str(ROOT / "data" / "real")])]
    report = run(corpora)
    print_report(report)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n完整结果：{args.json_out}")
    print("\nrc=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
