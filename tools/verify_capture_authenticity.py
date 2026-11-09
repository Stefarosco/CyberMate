#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""采集真实性核验器（C 线，2 BOT）。

职责：**不信任任何人的自述**。对目录里的原始抓包逐份判定，回答三件事：
  ① 这份字节是不是"真的从网络上收到的"（结构/长度/时间/哈希自洽）
  ② 有没有伪造痕迹（跨主机字节全同、测试标记、路线痕迹与声称不符）
  ③ 判不出来时明确说"证据不足"，而不是"没报错就算过"

用法
----
    python tools/verify_capture_authenticity.py data/real
    python tools/verify_capture_authenticity.py data/real-20261108-direct --json out.json --md out.md
    python tools/verify_capture_authenticity.py dirA dirB dirC --limit 20

五态（文件级）
--------------
    clean          所有可判定的检查项都 pass，且真正触发的项 >= 3
    hit            任一项报 hit（附 kind：forgery / inconsistency / structure / route）
    skipped        无 hit，但有检查项因证据不足判不了（如无 Date、无 manifest）
    not-triggered  无 hit、无 skipped，但触发项太少（< 3）——"没有足够的检查被执行"
    not-applicable 文件不是 .raw（.curl 转录 / .har 重编码 / .gitattributes 等）

检查项状态（项级）只有四种：pass / hit / skipped / not-triggered。

判定口径（重要，写在代码里以便复核）
------------------------------------
1. **"整文件纯 CRLF"不成立**：真实抓包里 HTTP 头区确实是 CRLF，但**正文**（HTML/JSON/gzip）
   天然含裸 LF。实测 `py_httpbin_query.raw` 正文 0 CRLF + 16 裸 LF、`py_google_home.raw`
   正文 12 CRLF + 162 裸 LF。若按"整文件纯 CRLF"判定，**每一份真实抓包都会被判 hit** ——
   那是判据错，不是数据假。故本工具只对**结构区**（请求行+请求头、状态行+响应头）要求纯 CRLF，
   正文行尾只记录、不判 hit。
2. **"格式不同" ≠ "证据不足" ≠ "伪造"**：`data/real/` 是 2.5 的历史语料（curl 转录 / HAR 重编码 /
   python 抓取三种格式并存，且**没有 manifest**）。没有 manifest 只意味着"哈希与时间无从对账"，
   记 skipped；不能据此说它假。反之 `.curl`/`.har` 不是原始字节捕获，记 not-applicable。
3. **HEAD 豁免长度判据**：HEAD 响应可以有 Content-Length 而没有正文（RFC 9110 §9.3.2）。
4. **如实标注的截断 ≠ 欺骗**：响应体短于 Content-Length 时，
   若 manifest 明确写 `truncated: true` → skipped（采集端已声明，属"证据不完整"）；
   若 manifest 写 false 或缺失该字段 → hit(inconsistency)（自述与事实不符）。
5. **测试标记按"目标主机"判别**：body 里出现 httpbin/example.com/localhost 等标记，
   若该标记**就是这份文件的目标主机**（`Host: httpbin.org`）→ 记 note，不判 hit；
   若出现在**别的主机**的响应里 → hit(forgery)。否则会冤枉全部 httpbin 样本。
6. **"同 URL 跨线头集合全同"按派工令报 hit**，但 detail 里注明：透明代理确实可能不改头，
   本项是"需要人工复核的强提示"，不是终审结论。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

VERSION = "1.0"

STATUS_LINE_RE = re.compile(rb"^HTTP/(\d\.\d) (\d{3})(?: ([^\r\n]*))?\r\n")
METHOD_RE = re.compile(r"^[A-Z][A-Z0-9!\#$%&'*+.^_`|~-]*$")
VERSION_RE = re.compile(r"^HTTP/1\.[01]$")
HDR_RE = re.compile(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)$")

# 反伪造：测试环境标记（正则, 说明）
# (正则, 标签, 该标记天然属于的主机 token —— None 表示它本不该出现在任何真实站点)
TEST_MARKERS = [
    (re.compile(rb"example\.(?:com|org|net)", re.I), "example.com/org/net", "example"),
    (re.compile(rb"httpbin\.org", re.I), "httpbin.org", "httpbin"),
    (re.compile(rb"\blocalhost\b", re.I), "localhost", None),
    (re.compile(rb"127\.0\.0\.1"), "127.0.0.1", None),
    (re.compile(rb"cybermate", re.I), "CyberMate 自造字样", None),
    (re.compile(rb"\bNOT_A_REAL_TOKEN\b"), "NOT_A_REAL_TOKEN 占位串", None),
    (re.compile(rb"lorem ipsum", re.I), "lorem ipsum", None),
]

# 路线痕迹
ZAP_MARKERS = [
    (re.compile(rb"(?im)^(?:via|x-zap[\w-]*|x-scanner):.*\bzap", re.I), "Via/X-ZAP 含 ZAP"),
    (re.compile(rb"(?im)^user-agent:.*\bzap", re.I), "UA 含 ZAP"),
]
BURP_MARKERS = [
    (re.compile(rb"(?im)^(?:via|x-burp[\w-]*):.*\bburp", re.I), "Via/X-Burp 含 Burp"),
    (re.compile(rb"(?im)^user-agent:.*\bburp", re.I), "UA 含 Burp"),
]
FAKE_IP_RE = re.compile(r"^198\.1[89]\.")  # 本机 fake-IP 代理网段

VOLATILE_HEADERS = {"date", "expires", "set-cookie", "age", "x-cache", "content-length",
                    "transfer-encoding", "connection", "keep-alive", "cf-ray", "etag",
                    "last-modified", "server-timing"}


# --------------------------------------------------------------------------- 基础工具
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def eol_stats(b: bytes):
    crlf = b.count(b"\r\n")
    lf = b.count(b"\n") - crlf
    cr = b.count(b"\r") - crlf
    return {"crlf": crlf, "bare_lf": lf, "bare_cr": cr}


def parse_header_lines(lines):
    out = []
    for raw in lines:
        if not raw:
            continue
        line = raw.decode("latin-1")
        m = HDR_RE.match(line)
        if m:
            out.append((m.group(1), m.group(2)))
        else:
            out.append(("", line))
    return out


def hget(headers, name):
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def hget_all(headers, name):
    name = name.lower()
    return [v for k, v in headers if k.lower() == name]


def consume_chunked(data: bytes):
    """解析 chunked 框架。返回 (ok, consumed_bytes, detail)。"""
    pos = 0
    n = len(data)
    total = 0
    while True:
        eol = data.find(b"\r\n", pos)
        if eol < 0:
            return False, 0, "块大小行没有 CRLF 终止符"
        size_line = data[pos:eol]
        size_txt = size_line.split(b";")[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]+", size_txt or b""):
            return False, 0, "非法块大小 %r" % size_line[:24]
        size = int(size_txt, 16)
        pos = eol + 2
        if size == 0:
            # trailer 区直到空行
            while True:
                e2 = data.find(b"\r\n", pos)
                if e2 < 0:
                    return False, 0, "末块之后缺少 trailer 终止空行"
                if e2 == pos:
                    pos = e2 + 2
                    return True, pos, "末块 0 且 trailer 正常，共 %d 字节" % total
                pos = e2 + 2
        if pos + size + 2 > n:
            return False, 0, "块内字节不足：声明 %d，剩余 %d" % (size, n - pos)
        if data[pos + size:pos + size + 2] != b"\r\n":
            return False, 0, "块数据后不是 CRLF"
        total += size
        pos += size + 2


def parse_raw(data: bytes) -> dict:
    """把一份 .raw 切成 请求头/请求体/响应头/响应体，并记录结构异常。"""
    p = {"errors": [], "warnings": []}
    idx = data.find(b"\r\n\r\n")
    if idx < 0:
        p["errors"].append("请求头区没有 \\r\\n\\r\\n 终止符（无法切出请求块）")
        p["request_head_raw"] = data
        p["request_headers"] = []
        p["request_line"] = ""
        p["request_body"] = b""
        p["after_request"] = b""
        p["resp_status"] = None
        p["response_headers"] = []
        p["response_body"] = b""
        p["req_body_kind"] = "unknown"
        return p

    req_head_raw = data[:idx]
    rest = data[idx + 4:]
    p["request_head_raw"] = req_head_raw
    lines = req_head_raw.split(b"\r\n")
    p["request_line"] = lines[0].decode("latin-1")
    p["request_headers"] = parse_header_lines(lines[1:])

    # 请求体长度
    te = (hget(p["request_headers"], "transfer-encoding") or "").lower()
    cl = hget(p["request_headers"], "content-length")
    consumed = 0
    if "chunked" in te:
        ok, consumed, detail = consume_chunked(rest)
        p["req_body_kind"] = "chunked" if ok else "chunked-broken"
        p["warnings"].append("请求 chunked：" + detail)
    elif cl and cl.strip().isdigit():
        consumed = int(cl.strip())
        p["req_body_kind"] = "content-length"
    else:
        p["req_body_kind"] = "none"
    p["request_body"] = rest[:consumed]
    after = rest[consumed:]
    p["after_request"] = after

    # 响应状态行：必须在行首
    m = STATUS_LINE_RE.match(after)
    if m:
        p["resp_status"] = "HTTP/%s %s" % (m.group(1).decode(), m.group(2).decode())
        p["resp_status_reason"] = (m.group(3) or b"").decode("latin-1")
        p["status_at_line_start"] = True
        resp_bytes = after[m.end():]
        status_stripped = True
    else:
        p["status_at_line_start"] = False
        glue = after.find(b"HTTP/")
        if glue >= 0:
            p["resp_status"] = after[glue:glue + 12].decode("latin-1", "replace")
            p["warnings"].append("响应状态行不在行首（偏移 %d），已被请求正文顶到同一行" % glue)
            resp_bytes = after[glue:]
            status_stripped = False
        else:
            p["resp_status"] = None
            p["warnings"].append("找不到响应状态行")
            resp_bytes = after
            status_stripped = False

    j = resp_bytes.find(b"\r\n\r\n")
    if j < 0:
        p["errors"].append("响应头区没有 \\r\\n\\r\\n 终止符")
        p["response_headers"] = []
        p["response_body"] = b""
        return p

    resp_head_raw = resp_bytes[:j]
    body = resp_bytes[j + 4:]
    p["response_head_raw"] = resp_head_raw
    rlines = resp_head_raw.split(b"\r\n")
    if status_stripped:
        hdr_lines = rlines          # 状态行在 resp_bytes 之前已被剥离
    else:
        hdr_lines = rlines[1:]      # 状态行还在这块里，跳过它
    if hdr_lines and STATUS_LINE_RE.match(hdr_lines[0] + b"\r\n"):
        hdr_lines = hdr_lines[1:]
    p["response_headers"] = parse_header_lines(hdr_lines)
    p["response_body_raw"] = body

    te_r = (hget(p["response_headers"], "transfer-encoding") or "").lower()
    if "chunked" in te_r:
        ok, n, detail = consume_chunked(body)
        p["body_kind"] = "chunked" if ok else "chunked-broken"
        p["chunked_detail"] = detail
        p["response_body"] = body
        p["body_payload_len"] = n
    else:
        p["body_kind"] = "content-length" if hget(p["response_headers"], "content-length") else "close-delimited"
        p["response_body"] = body
        p["body_payload_len"] = len(body)
    p["trailing_after_body"] = b""
    return p


# --------------------------------------------------------------------------- 检查项
def check_eol(p):
    """结构区必须纯 CRLF；正文行尾只记录。"""
    req = eol_stats(p.get("request_head_raw", b""))
    resp = eol_stats(p.get("response_head_raw", b""))
    body = eol_stats(p.get("response_body", b""))
    bad = []
    if req["bare_lf"] or req["bare_cr"]:
        bad.append("请求头区 裸LF=%d 裸CR=%d" % (req["bare_lf"], req["bare_cr"]))
    if resp["bare_lf"] or resp["bare_cr"]:
        bad.append("响应头区 裸LF=%d 裸CR=%d" % (resp["bare_lf"], resp["bare_cr"]))
    note = "正文行尾（只记录不判）：CRLF=%d 裸LF=%d 裸CR=%d" % (body["crlf"], body["bare_lf"], body["bare_cr"])
    if bad:
        return dict(id="eol.header_only", state="hit", kind="structure",
                    detail="；".join(bad) + "（真实抓包的头区应为 CRLF）", note=note)
    return dict(id="eol.header_only", state="pass", detail="请求头区/响应头区均纯 CRLF", note=note)


def check_structure(p):
    res = []
    if p.get("errors"):
        res.append(dict(id="structure.blocks", state="hit", kind="structure",
                        detail="；".join(p["errors"])))
    else:
        res.append(dict(id="structure.blocks", state="pass",
                        detail="请求块以 \\r\\n\\r\\n 结束，响应块已切出"))
    if p.get("resp_status") is None:
        res.append(dict(id="structure.status_line", state="hit", kind="structure",
                        detail="没有响应状态行，这份字节不能证明「收到过响应」"))
    elif not p.get("status_at_line_start"):
        res.append(dict(id="structure.status_line", state="hit", kind="structure",
                        detail="响应状态行不在行首（%s）——先按「采集缺陷」处理，非伪造" % p["resp_status"]))
    else:
        res.append(dict(id="structure.status_line", state="pass", detail=p["resp_status"]))
    return res


def check_request_line(p):
    line = p.get("request_line") or ""
    parts = line.split(" ")
    if len(parts) != 3:
        return dict(id="request.line", state="hit", kind="structure",
                    detail="请求行不是三段式：%r" % line[:80])
    method, target, ver = parts
    if not METHOD_RE.match(method):
        return dict(id="request.line", state="hit", kind="structure",
                    detail="method 不合法：%r" % method)
    if not VERSION_RE.match(ver):
        return dict(id="request.line", state="hit", kind="structure",
                    detail="版本不合法：%r" % ver)
    if not (target.startswith("/") or target == "*" or target.startswith("http://")
            or target.startswith("https://")):
        return dict(id="request.line", state="hit", kind="structure",
                    detail="target 形态不合法：%r" % target[:80])
    return dict(id="request.line", state="pass", detail="%s %s %s" % (method, target[:48], ver))


def _parse_date(txt):
    """同时吃 RFC 1123（响应 Date 头）与 ISO 8601（manifest 的 started_at_utc）。

    2026-11-08 实测教训：manifest 写的是 `2026-11-08T14:54:06Z`，只按 RFC 1123 解析会
    全部失败 → 时间判据 119/119 变成 skipped，看起来"都没问题"其实"一项都没判"。
    """
    if not txt:
        return None
    txt = txt.strip()
    for fmt in ("%a, %d %b %Y %H:%M:%S GMT", "%a, %d %b %Y %H:%M:%S %Z"):
        try:
            return datetime.strptime(txt, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    iso = txt.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def check_date(p, man):
    """时间自洽：响应 Date 与 manifest.started_at_utc，**并按 Age 头扣除缓存年龄**。

    2026-11-08 实测教训：`data-wikipedia.raw` 的 `Date: 01:54:49Z` 与
    `manifest.started_at_utc: 15:00:18Z` 差 13 小时，看着像伪造；但这份响应带
    `Age: 47131`，且 `Date + Age = 15:00:20Z`，与 manifest 只差 2 秒 ——
    **这是 CDN 缓存命中，不是时间造假**。若不做这一步，会把真实抓包判成 hit。

    判定顺序：
      ① 无 Date → skipped（不是「没问题」，是「判不了」）
      ② 无 manifest → skipped（历史语料无从对账）
      ③ |Date - started| <= 600s → pass
      ④ 有 Age 且 |Date + Age - started| <= 600s → pass（附缓存命中说明）
      ⑤ 其余 → hit(inconsistency)，detail 里同时给出两个差值，便于人工判
    """
    date_txt = hget(p.get("response_headers", []), "date")
    if not date_txt:
        return dict(id="time.date_present", state="skipped",
                    detail="响应没有 Date 头 —— 不是「没问题」，是「判不了」")
    if man is None:
        return dict(id="time.date_vs_manifest", state="skipped",
                    detail="目录没有 manifest，无从对账 Date=%s" % date_txt.strip()[:29])
    started = man.get("started_at_utc")
    d1 = _parse_date(date_txt)
    d2 = _parse_date(started)
    if not d1 or not d2:
        return dict(id="time.date_vs_manifest", state="skipped",
                    detail="Date 或 started_at_utc 无法解析（Date=%r started=%r）" % (date_txt, started))
    skew = abs((d1 - d2).total_seconds())
    if skew <= 600:
        return dict(id="time.date_vs_manifest", state="pass",
                    detail="Date=%s 与 manifest.started_at_utc=%s 差 %.0fs ≤ 600s"
                           % (d1.strftime("%Y-%m-%dT%H:%M:%SZ"), d2.strftime("%Y-%m-%dT%H:%M:%SZ"), skew))
    age_txt = hget(p.get("response_headers", []), "age")
    age = int(age_txt.strip()) if (age_txt or "").strip().isdigit() else None
    if age is not None:
        skew_age = abs((d1.timestamp() + age) - d2.timestamp())
        if skew_age <= 600:
            return dict(id="time.date_vs_manifest", state="pass",
                        detail="CDN 缓存命中：Date=%s + Age=%ds ≈ started_at_utc=%s（差 %.0fs ≤ 600s）；"
                               "只看 Date 会差 %.0fs，若不扣 Age 会误判成时间造假"
                               % (d1.strftime("%Y-%m-%dT%H:%M:%SZ"), age,
                                  d2.strftime("%Y-%m-%dT%H:%M:%SZ"), skew_age, skew))
        return dict(id="time.date_vs_manifest", state="hit", kind="inconsistency",
                    detail="时间三个数互相矛盾：Date=%s（与 started 差 %.0fs）、Age=%ds、"
                           "started_at_utc=%s（连 Date+Age 也差 %.0fs）⇒ 需人工复核"
                           % (d1.strftime("%Y-%m-%dT%H:%M:%SZ"), skew, age,
                              d2.strftime("%Y-%m-%dT%H:%M:%SZ"), skew_age))
    return dict(id="time.date_vs_manifest", state="hit", kind="inconsistency",
                detail="Date 与 manifest.started_at_utc 差 %.0fs > 600s，且响应无 Age 头可解释"
                       "（Date=%s, started=%s）"
                       % (skew, d1.strftime("%Y-%m-%dT%H:%M:%SZ"), d2.strftime("%Y-%m-%dT%H:%M:%SZ")))


def check_length(p, man):
    method = (p.get("request_line") or "").split(" ")[0].upper()
    man_method = (man or {}).get("method", "").upper()
    if method == "HEAD" or man_method == "HEAD":
        return dict(id="length.vs_content_length", state="not-triggered",
                    detail="HEAD 响应允许有 Content-Length 而无正文（RFC 9110 §9.3.2），本项豁免")
    body = p.get("response_body", b"")
    headers = p.get("response_headers", [])
    te = (hget(headers, "transfer-encoding") or "").lower()
    if "chunked" in te:
        if p.get("body_kind") == "chunked":
            return dict(id="length.chunked_framing", state="pass",
                        detail="chunked 框架合法：%s" % p.get("chunked_detail", ""))
        detail = p.get("chunked_detail", "")
        truncated_flag = (man or {}).get("truncated")
        if truncated_flag is True:
            return dict(id="length.chunked_framing", state="skipped",
                        detail="声明 chunked 但框架不完整（%s）；manifest.truncated=true —— "
                               "采集端已如实标注为截断，属「证据不完整」而非伪造" % detail)
        return dict(id="length.chunked_framing", state="hit", kind="structure",
                    detail="声明 chunked 但框架不合法：%s（manifest 未声明 truncated）" % detail)
    cl_txt = hget(headers, "content-length")
    if not cl_txt or not cl_txt.strip().isdigit():
        return dict(id="length.vs_content_length", state="skipped",
                    detail="既无 Content-Length 也无 chunked，正文长度无从对账")
    cl = int(cl_txt.strip())
    actual = len(body)
    if actual == cl:
        return dict(id="length.vs_content_length", state="pass",
                    detail="正文 %d 字节 == Content-Length %d" % (actual, cl))
    diff = actual - cl
    truncated_flag = (man or {}).get("truncated")
    if diff < 0 and truncated_flag is True:
        return dict(id="length.vs_content_length", state="skipped",
                    detail="正文 %d < CL %d（少 %d），但 manifest.truncated=true —— 采集端已如实标注，"
                           "属「证据不完整」而非自欺" % (actual, cl, -diff))
    # 允许尾部仅有 adapter 补的 CRLF
    if 0 < diff <= 4 and body[cl:].strip(b"\r\n") == b"":
        return dict(id="length.vs_content_length", state="pass",
                    detail="正文 %d 字节 = CL %d + 尾部 %d 字节 CRLF（适配器补的终止符）" % (actual, cl, diff))
    kind = "inconsistency" if (diff < 0 and truncated_flag is False) else "structure"
    return dict(id="length.vs_content_length", state="hit", kind=kind,
                detail="正文 %d 字节 != Content-Length %d（差 %+d）%s"
                       % (actual, cl, diff,
                          "；且 manifest.truncated=false —— 自述与事实不符" if (diff < 0 and truncated_flag is False) else ""))


def check_manifest_bytes(p, man, path):
    if man is None:
        return dict(id="manifest.not_present", state="skipped",
                    detail="目录没有 manifest.jsonl —— 历史语料，哈希/字节数无从对账（不是「假」）")
    problems = []
    if "sha256_of_whole_file" in man:
        actual = sha256_bytes(open(path, "rb").read())
        if actual != man["sha256_of_whole_file"]:
            problems.append("sha256 不符（manifest %s… vs 实算 %s…）"
                            % (str(man["sha256_of_whole_file"])[:12], actual[:12]))
    if "body_bytes" in man:
        bad = -1 if p.get("body_kind") == "chunked" else len(p.get("response_body", b""))
        if bad >= 0 and man["body_bytes"] != bad:
            problems.append("body_bytes 不符（manifest %s vs 实际 %d）" % (man["body_bytes"], bad))
    if problems:
        return dict(id="manifest.cross_check", state="hit", kind="inconsistency",
                    detail="；".join(problems))
    return dict(id="manifest.cross_check", state="pass",
                detail="sha256 与 manifest 一致" + (
                    "，body_bytes 一致" if "body_bytes" in man else ""))


def check_test_markers(p):
    """反伪造：测试标记（**线索，不是判决**）。

    实测教训（2026-11-08，`real-20261108-direct`）：4 份真实站点响应里出现 `localhost` /
    `127.0.0.1`，逐条看上下文全是**站点自己的 JS**：
        `api.indexOf('http://127.0.0.1')`（淘宝）、`// Secure rejected on http origins (localhost dev)`
        （Cloudflare）、`window.location.hostname.indexOf('localhost')`（AOL）、
        `n===localhost || n===127.0.0.1`（DuckDuckGo）
    若只按"出现了就报 hit"，这 4 份真实抓包会被判成伪造 —— 那是判据错。

    所以只有"**像伪造样本那样被标记包围**"才判 hit：
      ① 标记出现在正文**前 1024 字节**（合成样本通常开头就写目标），或
      ② 正文 < 8KB 且出现 >= 2 次（小体积 + 高密度）。
    其余情况记 pass + note（标记位置/次数），并把明细交给人工看上下文。
    另外两条豁免（回显我方请求、本份目标主机自身）保留。
    """
    body = p.get("response_body", b"")
    req_blob = (p.get("request_head_raw") or b"") + (p.get("request_body") or b"")
    host = (hget(p.get("request_headers", []), "host") or "").lower().split(":")[0]
    hits, notes = [], []
    for rx, label, host_tok in TEST_MARKERS:
        found = [m.start() for m in rx.finditer(body)]
        if not found:
            continue
        if rx.search(req_blob):
            notes.append("%s×%d（回显我方请求，正常）" % (label, len(found)))
            continue
        if host_tok and host_tok in host:
            notes.append("%s×%d（就是本份目标主机）" % (label, len(found)))
            continue
        early = min(found) < 1024
        dense = len(body) < 8192 and len(found) >= 2
        if early or dense:
            hits.append("%s×%d（首个位置 %d，正文 %d 字节）" % (label, len(found), min(found), len(body)))
        else:
            notes.append("%s×%d（首个位置 %d，疑为站点 JS 自带，需人工看上下文）"
                         % (label, len(found), min(found)))
    note_txt = ("；" + "；".join(notes)) if notes else ""
    if hits:
        return dict(id="forgery.test_markers", state="hit", kind="forgery",
                    detail="正文里测试标记呈「合成样本」形态：" + "；".join(hits) + note_txt)
    return dict(id="forgery.test_markers", state="pass",
                detail="无合成样本形态的测试标记" + note_txt)


def check_route(p, man, dir_claim):
    """路线痕迹：按文件的**头**判；fake-IP 属目录级事实，放到 verify_dir 里汇总。"""
    req_raw = p.get("request_head_raw", b"")
    resp_raw = p.get("response_head_raw", b"")
    blob = (req_raw or b"") + (resp_raw or b"")
    zap = [lab for rx, lab in ZAP_MARKERS if rx.search(blob)]
    burp = [lab for rx, lab in BURP_MARKERS if rx.search(blob)]
    tags = []
    if zap:
        tags.append("ZAP(" + ",".join(zap) + ")")
    if burp:
        tags.append("Burp(" + ",".join(burp) + ")")
    if dir_claim == "direct":
        if tags:
            return dict(id="route.claim_vs_trace", state="hit", kind="route",
                        detail="目录声称直连，但请求/响应头带 " + "、".join(tags))
        return dict(id="route.claim_vs_trace", state="pass", detail="无 ZAP/Burp 痕迹")
    if dir_claim in ("zap", "burp"):
        want = "ZAP" if dir_claim == "zap" else "Burp"
        present = bool(zap) if dir_claim == "zap" else bool(burp)
        if present:
            return dict(id="route.claim_vs_trace", state="pass",
                        detail="目录声称 %s，头里确有 %s 痕迹" % (want, want))
        return dict(id="route.claim_vs_trace", state="skipped",
                    detail="目录声称 %s，但头里没有 %s 痕迹 —— 透明代理本可以不留痕，"
                           "这条不能证明「没经代理」，只能记证据不足" % (want, want))
    return dict(id="route.claim_vs_trace", state="skipped",
                detail="目录名看不出路线，痕迹：%s" % ("、".join(tags) if tags else "无"))


# --------------------------------------------------------------------------- 目录级
def load_manifest(dirpath):
    """返回 (rows_by_name, manifest_present)。"""
    for fn in ("manifest.jsonl", "manifest.json", "MANIFEST.jsonl"):
        p = os.path.join(dirpath, fn)
        if not os.path.exists(p):
            continue
        rows = {}
        raw = open(p, encoding="utf-8", errors="replace").read()
        if fn.endswith(".jsonl"):
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                key = obj.get("name") or os.path.splitext(os.path.basename(str(obj.get("file", ""))))[0]
                if key:
                    rows[str(key)] = obj
        else:
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                obj = []
            seq = obj if isinstance(obj, list) else obj.get("items", [])
            for it in seq:
                key = it.get("name") or os.path.splitext(os.path.basename(str(it.get("file", ""))))[0]
                if key:
                    rows[str(key)] = it
        return rows, True
    return {}, False


def dir_claim_of(dirpath):
    name = os.path.basename(os.path.normpath(dirpath)).lower()
    if "zap" in name:
        return "zap"
    if "burp" in name:
        return "burp"
    if "direct" in name:
        return "direct"
    return "unknown"


def header_signature(p):
    """用于"不同主机头集合全同"判定：剔除易变头，保留 名:值 全集。"""
    pairs = []
    for k, v in p.get("response_headers", []):
        if not k or k.lower() in VOLATILE_HEADERS:
            continue
        pairs.append("%s: %s" % (k.lower(), v.strip().lower()[:80]))
    return tuple(sorted(pairs))


def verify_dir(dirpath, limit=20):
    dirpath = os.path.abspath(dirpath)
    files = sorted(f for f in os.listdir(dirpath) if os.path.isfile(os.path.join(dirpath, f)))
    manifest, has_manifest = load_manifest(dirpath)
    claim = dir_claim_of(dirpath)
    rows = []
    for fn in files:
        path = os.path.join(dirpath, fn)
        base = os.path.splitext(fn)[0]
        ext = os.path.splitext(fn)[1].lower()
        if ext != ".raw":
            rows.append(dict(file=fn, state="not-applicable", checks=[],
                             reason="不是 .raw（%s），不是原始字节捕获，本工具不判" % (ext or "无后缀")))
            continue
        data = open(path, "rb").read()
        p = parse_raw(data)
        man = manifest.get(base)
        checks = []
        checks.append(check_eol(p))
        checks.extend(check_structure(p))
        checks.append(check_request_line(p))
        checks.append(check_date(p, man))
        checks.append(check_length(p, man))
        if has_manifest and man is None:
            checks.append(dict(id="manifest.row_present", state="hit", kind="inconsistency",
                              detail="目录有 manifest，但没有 %r 这一行 —— 这份字节没有出处声明" % base))
        else:
            checks.append(check_manifest_bytes(p, man, path))
        checks.append(check_test_markers(p))
        checks.append(check_route(p, man, claim))
        hits = [c for c in checks if c["state"] == "hit"]
        skips = [c for c in checks if c["state"] == "skipped"]
        passes = [c for c in checks if c["state"] == "pass"]
        if hits:
            state = "hit"
        elif len(passes) < 3:
            state = "not-triggered"
        elif skips:
            state = "skipped"
        else:
            state = "clean"
        rows.append(dict(file=fn, state=state, checks=checks,
                         sha256=sha256_bytes(data),
                         url=(man or {}).get("url"),
                         host=(hget(p.get("request_headers", []), "host") or "").split(":")[0].lower(),
                         body_sig=header_signature(p),
                         body_sha=sha256_bytes(p.get("response_body", b"")),
                         body_len=len(p.get("response_body", b"")),
                         method=(p.get("request_line") or "").split(" ")[0].upper(),
                         parsed_warnings=p.get("warnings", [])))

    # 跨文件：不同主机 body 逐字节相同 / 头集合全同
    raw_rows = [r for r in rows if r["state"] != "not-applicable"]
    body_map, sig_map = {}, {}
    for r in raw_rows:
        if r["body_sha"]:
            body_map.setdefault(r["body_sha"], []).append(r)
        if r["body_sig"]:
            sig_map.setdefault(r["body_sig"], []).append(r)
    for sha, group in body_map.items():
        hosts = {(g["host"] or "?") for g in group}
        body_len = int(group[0].get("body_len") or 0)
        methods = {(g.get("method") or "").upper() for g in group}
        if body_len < 64 or methods <= {"HEAD"}:
            continue  # 空正文 / HEAD 响应天然相同，不构成反伪造信号
        if len(group) >= 2 and len(hosts) >= 2:
            for g in group:
                g["checks"].append(dict(id="forgery.dup_body_across_hosts", state="hit", kind="forgery",
                                        detail="响应体与其它主机的文件逐字节相同（sha256 %s…，涉及主机 %s）"
                                               % (sha[:12], "/".join(sorted(hosts)))))
                if g["state"] != "hit":
                    g["state"] = "hit"
    for sig, group in sig_map.items():
        hosts = {(g["host"] or "?") for g in group}
        if len(group) >= 2 and len(hosts) >= 2 and len(sig) >= 3:
            for g in group:
                g["checks"].append(dict(id="forgery.dup_header_set", state="hit", kind="forgery",
                                        detail="响应头集合与其它主机完全相同（%d 个头，主机 %s）"
                                               % (len(sig), "/".join(sorted(hosts)))))
                if g["state"] != "hit":
                    g["state"] = "hit"

    # 目录级发现（同一事实不按文件重复计数）
    dir_findings = []
    man_rows = list(manifest.values())
    if claim == "direct" and man_rows:
        ips = [(m.get("ip") or "") for m in man_rows if m.get("ip")]
        fake = [ip for ip in ips if FAKE_IP_RE.match(ip)]
        if fake:
            dir_findings.append(dict(
                kind="route", id="route.dir_direct_but_fakeip",
                detail="目录声称「直连」，但 manifest 里 %d/%d 份的 ip 落在 198.18.0.0/15（本机 fake-IP "
                       "代理段，例：%s）⇒ 这批字节是**经本机代理**抓的，「直连」这个标签不成立。"
                       "（字节本身是否真实另由结构/长度/时间项判定）"
                       % (len(fake), len(ips), "/".join(sorted(set(fake))[:3]))))
    if man_rows:
        tr = [m for m in man_rows if m.get("truncated") is True]
        if tr:
            b131 = [m for m in tr if m.get("body_bytes") == 131072]
            dir_findings.append(dict(
                kind="capture_defect", id="capture.truncated_ratio",
                detail="manifest 里 %d/%d 份标注 truncated=true（其中 %d 份正文恰好 131072 字节 = 128KB 上限）"
                       "⇒ 这批语料对「正文级规则」的可验证性受限，只能验头部规则"
                       % (len(tr), len(man_rows), len(b131))))
        errs = [m for m in man_rows if m.get("error")]
        if errs:
            dir_findings.append(dict(
                kind="capture_defect", id="capture.failed_targets",
                detail="manifest 里 %d 份 error 非空（抓取失败，无对应文件）：%s"
                       % (len(errs), ", ".join((m.get("name") or "?") for m in errs[:6]))))

    counts = {s: 0 for s in ("clean", "hit", "skipped", "not-applicable", "not-triggered")}
    for r in rows:
        counts[r["state"]] += 1
    hits = []
    for r in rows:
        for c in r["checks"]:
            if c["state"] == "hit":
                hits.append({"file": r["file"], "check": c["id"], "kind": c.get("kind"), "detail": c["detail"]})
    return dict(dir=dirpath, claim=claim, has_manifest=has_manifest,
                counts=counts, rows=rows, hits=hits[:limit], hit_total=len(hits),
                dir_findings=dir_findings)


def cross_dir_check(results, limit=20):
    """同一 URL 在多个路线目录里响应头集合完全相同 → 按派工令报 hit。"""
    by_url = {}
    for res in results:
        for r in res["rows"]:
            if r["state"] == "not-applicable" or not r.get("url"):
                continue
            by_url.setdefault(r["url"], []).append((res["claim"], res))
    findings = []
    for url, items in by_url.items():
        claims = {c for c, _ in items}
        if len(items) < 2 or len(claims) < 2:
            continue
        sigs = {}
        for claim, res in items:
            r = next(x for x in res["rows"] if x.get("url") == url)
            sigs.setdefault(tuple(r.get("body_sig") or ()), set()).add(claim)
        for sig, cl in sigs.items():
            if len(cl) >= 2:
                findings.append(dict(kind="route", url=url, claims=sorted(cl), headers=len(sig),
                                     detail="同一 URL 在 %s 两条线以上响应头集合完全相同（%d 个头）⇒"
                                            "「经代理」这条说法不成立，需人工复核" % ("/".join(sorted(cl)), len(sig))))
    return findings[:limit]


# --------------------------------------------------------------------------- 输出
def render_md(results, baseline=None):
    L = []
    L.append("# 采集真实性核验（C 线 · 2 BOT）\n")
    L.append("- 工具：`tools/verify_capture_authenticity.py` v%s（五态：clean / hit / skipped / "
             "not-applicable / not-triggered）" % VERSION)
    L.append("- 口径：**没有 manifest 只记 skipped，不判假**；**正文行尾含裸 LF 正常，不判 hit**；"
             "**HEAD 豁免长度判据**；**如实标注的截断记 skipped，谎报 truncated=false 才记 hit**\n")
    for res in results:
        L.append("## %s（声称路线：%s｜manifest：%s）\n"
                 % (os.path.basename(res["dir"]), res["claim"],
                    "有" if res["has_manifest"] else "无"))
        c = res["counts"]
        L.append("| 状态 | 计数 |")
        L.append("|---|---:|")
        for k in ("clean", "hit", "skipped", "not-applicable", "not-triggered"):
            L.append("| %s | %d |" % (k, c[k]))
        L.append("")
        L.append("| 文件 | 状态 | 关键判据 |")
        L.append("|---|---|---|")
        for r in res["rows"]:
            if r["state"] == "not-applicable":
                L.append("| `%s` | not-applicable | %s |" % (r["file"], r.get("reason", "")))
                continue
            bad = [x for x in r["checks"] if x["state"] == "hit"]
            skp = [x for x in r["checks"] if x["state"] == "skipped"]
            if bad:
                txt = "；".join("[%s/%s] %s" % (x["id"], x.get("kind"), x["detail"]) for x in bad)
            elif skp:
                txt = "skip：" + "；".join("%s（%s）" % (x["id"], x["detail"]) for x in skp[:2])
            else:
                txt = "pass×%d" % len([x for x in r["checks"] if x["state"] == "pass"])
            L.append("| `%s` | %s | %s |" % (r["file"], r["state"], txt.replace("|", "\\|")[:220]))
        L.append("")
        if res.get("dir_findings"):
            L.append("### 目录级发现（同一事实不按文件重复计数）\n")
            L.append("| id | kind | 说明 |")
            L.append("|---|---|---|")
            for f in res["dir_findings"]:
                L.append("| %s | %s | %s |" % (f["id"], f["kind"], f["detail"].replace("|", "\\|")))
            L.append("")
        if res["hits"]:
            L.append("### 命中的检查项（前 %d 条，共 %d）\n" % (len(res["hits"]), res["hit_total"]))
            L.append("| 文件 | 检查项 | kind | 说明 |")
            L.append("|---|---|---|---|")
            for h in res["hits"]:
                L.append("| `%s` | %s | %s | %s |" % (h["file"], h["check"], h["kind"],
                                                      h["detail"].replace("|", "\\|")[:260]))
            L.append("")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description="采集真实性核验（五态）")
    ap.add_argument("dirs", nargs="+", help="要核验的目录（可多个，用于跨路线比对）")
    ap.add_argument("--json", help="把结果写进这个 JSON")
    ap.add_argument("--md", help="把结果写进这个 markdown")
    ap.add_argument("--limit", type=int, default=20, help="每个目录列出的命中条数上限")
    args = ap.parse_args(argv)

    results = []
    for d in args.dirs:
        if not os.path.isdir(d):
            print("[skip] 目录不存在：%s" % d, file=sys.stderr)
            continue
        results.append(verify_dir(d, limit=args.limit))
    if not results:
        print("没有可核验的目录", file=sys.stderr)
        return 2

    cross = cross_dir_check(results, limit=args.limit)
    md = render_md(results)
    if cross:
        md += "\n## 跨路线比对（同一 URL）\n\n| URL | 路线 | 头数 | 说明 |\n|---|---|---:|---|\n"
        for f in cross:
            md += "| %s | %s | %d | %s |\n" % (f["url"], "/".join(f["claims"]), f["headers"], f["detail"])

    if args.md:
        open(args.md, "w", encoding="utf-8").write(md)
        print("markdown -> %s" % args.md)
    if args.json:
        payload = dict(tool="verify_capture_authenticity", version=VERSION, dirs=[r["dir"] for r in results],
                       results=[{k: v for k, v in r.items()} for r in results], cross_dir=cross)
        open(args.json, "w", encoding="utf-8").write(json.dumps(payload, ensure_ascii=False, indent=2))
        print("json -> %s" % args.json)

    for r in results:
        c = r["counts"]
        print("%-46s claim=%-7s manifest=%-3s clean=%d hit=%d skipped=%d n/a=%d n/t=%d"
              % (os.path.basename(r["dir"]), r["claim"], "yes" if r["has_manifest"] else "no",
                 c["clean"], c["hit"], c["skipped"], c["not-applicable"], c["not-triggered"]))
    if cross:
        print("跨路线可疑：%d 条（详见 --md 输出）" % len(cross))
    return 0


if __name__ == "__main__":
    sys.exit(main())
