
"""CyberMate 输入适配层（阶段 2.5）：把真实格式规范化为 2.2 的标记文本。

设计（规格 §1，不许自己改）：
* 适配器**不构造** ``HttpMessage``，只把任意格式渲染成 2.2 的
  ``========== REQUEST/RESPONSE ==========`` 标记文本，再交给冻结的
  ``http_parser.parse_http_bytes()``。解析层一行不动，四种格式共享同一套解析与规则。
* ``LoadedExchange.canonical_text`` 是**证据基准**：``analyze()`` 产出的每条
  ``evidence`` 都必须是它的子串。HAR 原文是 JSON，头行原文只在规范化文本里存在，
  所以取证与复核都以 ``canonical_text`` 为准（规格 §1 的关键裁决）。

边界声明：
* 只读本地文件，**不做任何网络 I/O**；只用标准库（``json`` / ``xml.etree`` / ``base64`` / ``re``）。
* 不猜格式：五种格式（har / legacy / burp / curl / raw）都匹配不上就抛
  :class:`UnknownFormatError`，消息里列出五种格式的特征。
* ``legacy`` 适配器**不改一个字节**（原文本直接作为 canonical_text），行为与 2.3 完全一致，
  并且保留 2.3 的严格标记要求（``strict_markers=True``）；其它格式允许缺一侧（宽松解析）。
* 正文按字节保真：base64 解出的字节一律按 latin-1 转文本（1 字节 1 字符，可无损回写）。
  规范化整体优先用 latin-1 编码回字节；只有文本含 > 0xFF 的字符时退到 utf-8 并记 notes。

模块入口：
    load_exchange(path, *, fmt=None) -> LoadedExchange
    python -m src.loader <file> [--format FMT] [--info]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

try:                                    # 作为包导入：python -m src.loader
    from . import http_parser as hp
except ImportError:                     # 作为顶层模块导入：tests 里 sys.path 注入 src/
    import http_parser as hp


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="

# 规范化文本的行终止符（HTTP 报文惯例；2.2 的解析层对 CRLF/LF 都认）
LINE_TERMINATOR = "\r\n"

# 支持的格式，顺序即自动识别顺序（规格 §2.1，先匹配先赢）
FORMATS = ("har", "legacy", "burp", "curl", "raw")
KNOWN_FORMATS = FORMATS

# 各格式的特征描述（UnknownFormatError 与 --format 报错共用）
FORMAT_HINTS = {
    "har": "JSON 且含 log.entries / entries（浏览器 DevTools 或抓包器导出）",
    "legacy": f"含 {REQUEST_MARKER} 与 {RESPONSE_MARKER} 两个标记行（2.2/2.3 自定格式）",
    "burp": "XML 根为 <items>（Burp Suite 导出）",
    "curl": "含以 '> ' 开头的请求行且以 HTTP/ 结尾，或 '* ' 行 + '< HTTP/'（curl -v 输出）",
    "raw": "首行为 'METHOD target HTTP/x.y' 或以 HTTP/ 开头（裸报文）",
}

# 方法名（raw 首行判据）
_METHODS = "GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT"
_RAW_REQUEST_LINE_RE = re.compile(rf"^({_METHODS})[ \t]+\S+[ \t]+HTTP/\d")
_HTTP_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?(?:[ \t]|$)")
_HTTP_VERSION_IN_CURL_RE = re.compile(r"HTTP/\d(?:\.\d)?[ \t]*$")


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class LoaderError(Exception):
    """适配层错误基类（不属于解析层异常，别和 ``HttpParseError`` 混）。"""


class UnknownFormatError(LoaderError):
    """五种格式都匹配不上。消息里必须列出五种格式及特征（规格 §2.1）。"""


class AdapterError(LoaderError):
    """指定/识别出的格式解析失败（JSON 坏了、XML 坏了、缺 entries、起点行不合法等）。

    消息里带文件名，能拿到行号时也带上行号（规格 §2.1/§2.4）。
    """


# ---------------------------------------------------------------------------
# 数据结构（字段名与规格 §1 完全一致，其它 BOT 靠这个接口）
# ---------------------------------------------------------------------------
@dataclass
class LoadedExchange:
    """一次加载的结果：解析对象 + 规范化文本 + 来源格式 + 编码 + 降级说明。"""

    exchange: hp.HttpExchange
    canonical_text: str
    source_format: str
    encoding: str
    notes: list[str] = field(default_factory=list)


# 适配器内部用的轻量结构
@dataclass
class _Message:
    start_line: str
    headers: list = field(default_factory=list)   # [(name, value), ...] 保序保重复
    body: str = ""                                # 已是 latin-1 文本（或原样 str）


@dataclass
class _Transaction:
    request: _Message | None = None
    response: _Message | None = None


# ---------------------------------------------------------------------------
# 公共小工具
# ---------------------------------------------------------------------------
def describe_formats() -> str:
    """把五种格式及特征拼成一行，供错误消息使用。"""
    return "；".join(f"{name}（{FORMAT_HINTS[name]}）" for name in FORMATS)


def _decode_source(data: bytes, notes: list) -> str:
    """把源文件解码成文本：优先严格 UTF-8，失败退 latin-1（并记 notes）。"""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        notes.append("源文件不是合法 UTF-8，按 latin-1 解码（保留字节）")
        return data.decode("latin-1")


def _bytes_to_text(raw: bytes) -> str:
    """字节 → 文本：一律 latin-1（1 字节 1 字符，可无损回写）。"""
    return raw.decode("latin-1")


def _split_head_body(text: str):
    """把一段报文文本拆成 ``(头部文本, 正文文本)``，按第一个空行分界。

    正文**原样**返回（不做行拼接），保证字节保真。
    """
    for separator in ("\r\n\r\n", "\n\n", "\r\r"):
        index = text.find(separator)
        if index != -1:
            head = text[:index]
            body = text[index + len(separator):]
            # 头块结束后只多出一个行终止符：这是文本格式的排版尾巴，不是正文
            # （否则「响应有正文」会被误判，R3 的缓存规则会跟着误报）
            if body in ("\r\n", "\n", "\r"):
                body = ""
            return head, body
    return text, ""


def _split_lines(text: str) -> list:
    """按 CRLF / LF / CR 拆行（与 2.2 的记录层同一套行概念）。"""
    return re.split(r"\r\n|\n|\r", text)


def _parse_start_line_and_headers(head_text: str, *, label: str, notes: list):
    """把「起始行 + 头行」解析成 ``(起始行, [(名, 值), ...])``。"""
    lines = _split_lines(head_text)
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise AdapterError(f"{label}：缺少起始行")
    start_line = lines[0].strip()
    headers = []
    for line in lines[1:]:
        if not line.strip():
            continue
        name, separator, value = line.partition(":")
        if not separator or not name.strip():
            notes.append(f"{label}：无法解析的头行已忽略 {line!r}")
            continue
        headers.append((name.strip(), value.strip()))
    return start_line, headers


def reject_marker_lines(body: str, label: str = "正文") -> str:
    """正文里出现 2.2 标记行时拒绝适配（2.5.1 裁决 D4）。

    2.2 的解析层按「整行等于标记」切分事务：正文里带有同一行标记，整份文档会被切成
    多段，解析出的报文与源数据不再一一对应。**这里不许转义、不许丢弃**——给正文插
    一个空格就是在改证据，取证工具宁可不做这笔生意。要求调用方显式处理（剥离正文或
    改用能承载该正文的格式）。
    """
    if not body:
        return body
    for marker in (REQUEST_MARKER, RESPONSE_MARKER):
        if marker in body:
            raise AdapterError(
                f"{label}含标记行 {marker!r}：拒绝转义以免篡改证据"
                f"（2.2 按整行标记切分事务；请先剥离正文，或改用能承载该正文的格式）"
            )
    return body


def _render_message(message: _Message, notes: list | None = None,
                    label: str = "正文") -> str:
    """把一条报文渲染成「起始行 + 头行 + 空行 + 正文」的文本片段。"""
    lines = [message.start_line]
    lines.extend(f"{name}: {value}" for name, value in message.headers)
    text = LINE_TERMINATOR.join(lines) + LINE_TERMINATOR + LINE_TERMINATOR
    return text + reject_marker_lines(message.body, label)


def normalize_request_version(version: str, notes: list, label: str) -> str:
    """把 ``HTTP/2`` / ``HTTP/3`` 这类“只有主版本”的版本串补成 ``HTTP/2.0`` / ``HTTP/3.0``。

    2.2 的请求行校验要求 ``HTTP/<DIGIT>.<DIGIT>``，而 curl -v 与 HAR 在 HTTP/2、
    HTTP/3 场景下写的正是 ``HTTP/2`` / ``HTTP/3``。裁决 D6 要求补齐并留痕：只补次版本
    号（同一版本的两种写法），**不**据此宣称支持 HTTP/2 的长连接或帧层语义。
    """
    text = str(version or "").strip()
    if re.fullmatch(r"HTTP/\d", text):
        notes.append(
            f"{label}: 版本串 {text!r} 补为 {text}.0"
            f"（2.2 只认 HTTP/<主版本>.<次版本>；HTTP/2、HTTP/3 的连接语义本工具不实现）"
        )
        return text + ".0"
    return text


def _build_canonical(transactions, notes: list) -> str:
    """把事务列表渲染成 2.2 的标记文本。

    非最后一块若不以换行结束，补一个行终止符：否则下一行的标记会与正文/头行粘连，
    标记匹配不上（这是 2.2 合成样本时踩过的坑）。代价是给带 Content-Length 的
    中间报文引入 1-2 字节“剩余字节”，解析层会记 ``cl-leftover`` 警告 ——
    宁可留痕，也不让两条报文挤成一行。
    """
    transactions = [tx for tx in transactions if tx.request or tx.response]
    if not transactions:
        raise AdapterError("规范化后没有任何事务（既无请求也无响应）")

    chunks = []

    def flush_line_break():
        """确保当前块以换行结束：否则下一行标记会与正文粘成一行。"""
        current = chunks[-1] if chunks else ""
        if current and not current.endswith(("\r\n", "\n", "\r")):
            notes.append("正文未以换行结束，已补一个行终止符（避免与标记粘连）")
            chunks.append(LINE_TERMINATOR)

    last_index = len(transactions) - 1
    for index, transaction in enumerate(transactions):
        if transaction.request is not None:
            chunks.append(REQUEST_MARKER + LINE_TERMINATOR)
            chunks.append(_render_message(transaction.request, notes, "请求正文"))
        if transaction.response is not None:
            flush_line_break()      # 请求正文之后紧跟 RESPONSE 标记
            chunks.append(RESPONSE_MARKER + LINE_TERMINATOR)
            chunks.append(_render_message(transaction.response, notes, "响应正文"))
        if index != last_index:
            flush_line_break()      # 下一事务的 REQUEST 标记
    return "".join(chunks)


def _encode_canonical(text: str, notes: list):
    """规范化文本 → 字节：优先 latin-1，必要时退 utf-8。返回 ``(bytes, 编码名)``。"""
    try:
        return text.encode("latin-1"), "latin-1"
    except UnicodeEncodeError:
        notes.append("规范化文本含 latin-1 之外的字符，改用 utf-8 编码")
        return text.encode("utf-8"), "utf-8"


# ---------------------------------------------------------------------------
# 格式识别（规格 §2.1，严格顺序）
# ---------------------------------------------------------------------------
def _looks_like_har(data: bytes) -> bool:
    stripped = data.lstrip()[:1]
    if stripped not in (b"{", b"["):
        return False
    try:
        payload = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        return False
    if not isinstance(payload, (dict, list)):
        return False
    if isinstance(payload, list):
        return True                     # 顶层就是 entries 数组，也算 HAR 形状
    if isinstance(payload.get("entries"), list):
        return True
    log = payload.get("log")
    return isinstance(log, dict) and isinstance(log.get("entries"), list)


def _looks_like_burp(text: str) -> bool:
    return "<items" in text or re.search(r"<item[\s>]", text) is not None


def _looks_like_curl(text: str) -> bool:
    lines = _split_lines(text)
    for line in lines:
        if line.startswith("> ") and _HTTP_VERSION_IN_CURL_RE.search(line):
            return True
    has_star = any(line.startswith("* ") for line in lines)
    has_response = any(line.startswith("< HTTP/") for line in lines)
    return has_star and has_response


def _looks_like_raw(text: str) -> bool:
    for line in _split_lines(text):
        if not line.strip():
            continue
        line = line.strip()
        return bool(_RAW_REQUEST_LINE_RE.match(line) or line.startswith("HTTP/"))
    return False


def detect_format(data: bytes) -> str:
    """按规格 §2.1 的五条判据识别格式，先匹配先赢；都不匹配抛 UnknownFormatError。"""
    if _looks_like_har(data):
        return "har"
    text = data.decode("latin-1")
    if REQUEST_MARKER in text and RESPONSE_MARKER in text:
        return "legacy"
    if _looks_like_burp(text):
        return "burp"
    if _looks_like_curl(text):
        return "curl"
    if _looks_like_raw(text):
        return "raw"
    raise UnknownFormatError(f"无法识别输入格式；支持：{describe_formats()}")


# ---------------------------------------------------------------------------
# 适配器：legacy
# ---------------------------------------------------------------------------
def adapt_legacy(data: bytes, path: Path, notes: list):
    """2.2/2.3 的标记格式：**原样**返回，一个字节都不改。"""
    text = data.decode("latin-1")
    return text, data


# ---------------------------------------------------------------------------
# 适配器：HAR
# ---------------------------------------------------------------------------
def _har_entries(payload, path: Path):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        log = payload.get("log")
        if isinstance(log, dict) and isinstance(log.get("entries"), list):
            return log["entries"]
        if isinstance(payload.get("entries"), list):
            return payload["entries"]
    raise AdapterError(f"{path.name}: HAR 结构里找不到 log.entries / entries")


def target_from_url(url: str, *, notes: list, label: str = "URL") -> str:
    """从绝对 URL 取 origin-form 的 request-target（路径 + `?` 后的**原始子串**）。

    不使用 ``urllib.parse`` 的查询参数解析：那会重排/丢空段，规格 §2.2 明令 query 取
    ``url`` 里 ``?`` 之后的原文。
    """
    text = str(url or "")
    if "://" in text:
        rest = text.split("://", 1)[1]
    elif text.startswith("//"):
        rest = text[2:]
    else:
        rest = text
    indexes = [index for index in (rest.find("/"), rest.find("?"), rest.find("#"))
               if index != -1]
    target = rest[min(indexes):] if indexes else "/"
    if not target:
        target = "/"
    elif target.startswith("?") or target.startswith("#"):
        notes.append(f"{label} 没有路径段，按 '/' 补齐：{text!r}")
        target = "/" + target
    return target


def _har_body(content, *, notes: list, label: str) -> str:
    """HAR 的 content/postData → 文本（base64 先解码，失败保留原文并记 notes）。"""
    if not isinstance(content, dict):
        return ""
    text = content.get("text")
    if text is None:
        return ""
    if not isinstance(text, str):
        return str(text)
    if str(content.get("encoding") or "").lower() == "base64":
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            notes.append(f"{label}：base64 正文解码失败，保留原始文本")
            return text
        notes.append(f"{label}：base64 正文已解码（{len(raw)} 字节）")
        return _bytes_to_text(raw)
    return text


def _har_headers(container, notes: list, label: str):
    headers = []
    items = container.get("headers")
    if not isinstance(items, list):
        return headers
    for entry in items:
        if not isinstance(entry, dict):
            notes.append(f"{label}：headers 里有非对象元素，已忽略")
            continue
        name = entry.get("name")
        value = entry.get("value")
        if name is None:
            notes.append(f"{label}：headers 里有缺 name 的条目，已忽略")
            continue
        headers.append((str(name), "" if value is None else str(value)))
    return headers


def adapt_har(data: bytes, path: Path, notes: list):
    """HAR → 标记文本；一条 entry 一个事务，顺序即原顺序。"""
    try:
        payload = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        line = getattr(exc, "lineno", None)
        where = f"第 {line} 行：" if line else ""
        raise AdapterError(f"{path.name}: HAR JSON 解析失败（{where}{exc}）") from exc

    entries = _har_entries(payload, path)
    if not entries:
        raise AdapterError(f"{path.name}: HAR 没有 entries")

    transactions = []
    cookies_noted = {"request": False, "response": False}
    query_noted = False
    for index, entry in enumerate(entries, start=1):
        label = f"entry {index}"
        if not isinstance(entry, dict):
            raise AdapterError(f"{path.name}: {label} 不是对象")
        request = entry.get("request")
        if not isinstance(request, dict):
            raise AdapterError(f"{path.name}: {label} 缺少 request 对象")

        method = str(request.get("method") or "GET")
        target = target_from_url(request.get("url"), notes=notes, label=label)
        version = request.get("httpVersion")
        if not version:
            notes.append(f"{label}: 请求缺 httpVersion，按 HTTP/1.1")
            version = "HTTP/1.1"
        version = normalize_request_version(version, notes, label)
        request_message = _Message(
            start_line=f"{method} {target} {version}",
            headers=_har_headers(request, notes, f"{label} 请求"),
        )
        if isinstance(request.get("queryString"), list) and request["queryString"]:
            if not query_noted:
                notes.append(
                    "HAR 的 queryString 数组已忽略（query 一律取 url 里 ? 之后的原文，"
                    "保顺序、保空段，不重拼）"
                )
                query_noted = True
        if isinstance(request.get("cookies"), list) and request["cookies"]:
            if not cookies_noted["request"]:
                notes.append(
                    "HAR 的 request.cookies 数组已忽略（Cookie 已在 request.headers 里，"
                    "重复来源会产重复证据）"
                )
                cookies_noted["request"] = True
        post_data = request.get("postData")
        if isinstance(post_data, dict):
            if post_data.get("mimeType"):
                notes.append(f"{label}: postData.mimeType={post_data.get('mimeType')!r}")
            request_message.body = _har_body(post_data, notes=notes,
                                             label=f"{label} 请求正文")

        response = entry.get("response")
        response_message = None
        if not isinstance(response, dict):
            notes.append(f"{label} 无响应")
        else:
            status = response.get("status")
            status_text = response.get("statusText") or ""
            resp_version = response.get("httpVersion")
            if not resp_version:
                notes.append(f"{label}: 响应缺 httpVersion，按 HTTP/1.1")
                resp_version = "HTTP/1.1"
            if status is None:
                raise AdapterError(f"{path.name}: {label} 的 response 缺少 status")
            status_line = f"{resp_version} {int(status)} {status_text}".rstrip()
            response_message = _Message(
                start_line=status_line,
                headers=_har_headers(response, notes, f"{label} 响应"),
            )
            content = response.get("content")
            if isinstance(content, dict):
                response_message.body = _har_body(
                    content, notes=notes, label=f"{label} 响应正文"
                )
                if content.get("size") and not content.get("text"):
                    notes.append(f"{label}: content.size={content.get('size')} 但无 text，正文按空处理")
            if isinstance(response.get("cookies"), list) and response["cookies"]:
                if not cookies_noted["response"]:
                    notes.append(
                        "HAR 的 response.cookies 数组已忽略（Set-Cookie 已在 "
                        "response.headers 里，重复来源会产重复证据）"
                    )
                    cookies_noted["response"] = True

        transactions.append(_Transaction(request=request_message,
                                         response=response_message))
    return _build_canonical(transactions, notes)


# ---------------------------------------------------------------------------
# 适配器：curl -v
# ---------------------------------------------------------------------------
def _split_line_records(text: str):
    """拆成 ``[(行内容, 行终止符), ...]``，正文能逐字节拼回。"""
    parts = re.split(r"(\r\n|\n|\r)", text)
    records = []
    for index in range(0, len(parts) - 1, 2):
        records.append((parts[index], parts[index + 1]))
    if parts[-1]:
        records.append((parts[-1], ""))
    return records


def _curl_blocks(text: str, notes: list):
    """把 curl -v 输出切成 ``[[方向, [头行], 正文文本], ...]``。

    ``* `` 是 curl 自身日志（丢弃，计一条 note）；``> `` / ``< `` 是请求/响应行；
    **无前缀的行是正文**——``curl -v`` 把正文原样打印（不加前缀），头块之后出现的
    无前缀行就是正文。正文必须原样带走：真实抓包里它可能已被 curl 解码，而头里的
    ``Transfer-Encoding: chunked`` 仍在，交给宽松模式按 opaque 处理，绝不改写头。
    """
    blocks = []
    current = None
    in_body = False
    star_lines = 0
    for content, terminator in _split_line_records(text):
        if content in (">", "<") or content.startswith(("> ", "< ")):
            kind = "request" if content[0] == ">" else "response"
            if current is None or current[0] != kind:
                current = [kind, [], []]
                blocks.append(current)
                in_body = False
            line = content[2:] if len(content) > 1 else ""
            if in_body:
                # 头块已结束又出现前缀行：说明这一块是新的响应/请求段
                if not line.strip():
                    in_body = False
                    continue
                current = [kind, [], []]
                blocks.append(current)
                in_body = False
            current[1].append(line)
            if not line.strip():
                in_body = True      # 空行 = 头块结束，后面是无前缀正文
            continue

        if content.startswith("* "):
            star_lines += 1
            if "[data not shown]" in content:
                notes.append("curl 未显示正文（[data not shown]），正文按「无正文」处理")
            continue

        if content.startswith("} ") or "[data not shown]" in content:
            notes.append("curl 未显示正文（[data not shown]），正文按「无正文」处理")
            continue

        if in_body and current is not None:
            current[2].append(content + terminator)
        # 其余无前缀行（进度条、TLS 日志等）出现在任何头块之前，直接丢弃

    if star_lines:
        notes.append(
            f"curl 的 {star_lines} 行 '* ' 连接信息已忽略（curl 自身日志，不是报文内容）"
        )
    return blocks


def _curl_message(kind: str, lines, notes: list, label: str,
                  body: str = "") -> _Message:
    while lines and not lines[0].strip():
        lines = lines[1:]
    if not lines:
        raise AdapterError(f"{label}: {kind} 块为空")
    start_line = lines[0].strip()
    if kind == "request" and not re.search(r"HTTP/\d", start_line):
        raise AdapterError(f"{label}: 请求块首行不像请求行：{start_line!r}")
    if kind == "response" and not start_line.startswith("HTTP/"):
        raise AdapterError(f"{label}: 响应块首行不像状态行：{start_line!r}")
    if kind == "request":
        head, _, version_token = start_line.rpartition(" ")
        if version_token.startswith("HTTP/"):
            normalized = normalize_request_version(version_token, notes, label)
            if normalized != version_token:
                start_line = f"{head} {normalized}"

    headers = []
    for content in lines[1:]:
        if content.strip() == "":
            break                       # 空行 = 头块结束（规格 §2.3 的“续行”处理）
        name, separator, value = content.partition(":")
        if not separator or not name.strip():
            notes.append(f"{label}: 无法解析的头行已忽略 {content!r}")
            continue
        headers.append((name.strip(), value.strip()))
    return _Message(start_line=start_line, headers=headers, body=body)


def adapt_curl(data: bytes, path: Path, notes: list):
    """curl -v → 标记文本；一段 ``> `` 一个请求，紧跟的 ``< `` 块是对应响应。"""
    text = _decode_source(data, notes)
    blocks = _curl_blocks(text, notes)
    if not blocks:
        raise AdapterError(f"{path.name}: 没有找到以 '> ' 开头的请求行")

    transactions = []
    current = None
    request_count = 0
    for kind, lines, body_lines in blocks:
        body_text = "".join(body_lines)
        if kind == "request":
            request_count += 1
            current = _Transaction(
                request=_curl_message(
                    "request", lines, notes,
                    f"{path.name} 第 {request_count} 段", body=body_text,
                )
            )
            transactions.append(current)
        else:
            if current is None:
                current = _Transaction()
                transactions.append(current)
            if current.response is None:
                current.response = _curl_message(
                    "response", lines, notes,
                    f"{path.name} 第 {len(transactions)} 段", body=body_text,
                )
            else:
                notes.append("curl 输出里出现连续两个响应块，后者已忽略")
    return _build_canonical(transactions, notes)


# ---------------------------------------------------------------------------
# 适配器：Burp XML
# ---------------------------------------------------------------------------
def _burp_payload(element, notes: list, label: str):
    """``<request>``/``<response>`` 元素 → 文本（base64 先解码，再按 latin-1 转文本）。"""
    if element is None:
        return ""
    text = element.text or ""
    is_base64 = str(element.get("base64", "")).strip().lower() == "true"
    if is_base64:
        payload = "".join(text.split())
        try:
            raw = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise AdapterError(f"{label}: base64 解码失败：{exc}") from exc
        notes.append(f"{label}: base64 已解码（{len(raw)} 字节），按 latin-1 转文本保字节")
        return _bytes_to_text(raw)
    return text


def _burp_message(payload_text: str, *, kind: str, notes: list, label: str):
    if not payload_text.strip():
        return None
    head_text, body_text = _split_head_body(payload_text)
    start_line, headers = _parse_start_line_and_headers(
        head_text, label=f"{label} {kind}", notes=notes
    )
    if kind == "response" and not start_line.startswith("HTTP/"):
        notes.append(f"{label}: 响应首行不像状态行 {start_line!r}")
    return _Message(start_line=start_line, headers=headers, body=body_text)


def adapt_burp(data: bytes, path: Path, notes: list):
    """Burp XML → 标记文本；一个 ``<item>`` 一个事务。"""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        position = getattr(exc, "position", None)
        where = f"第 {position[0]} 行第 {position[1]} 列：" if position else ""
        raise AdapterError(f"{path.name}: XML 解析失败（{where}{exc}）") from exc

    tag = root.tag.split("}")[-1] if isinstance(root.tag, str) else ""
    if tag == "item":
        items = [root]
    elif tag == "items":
        items = [child for child in root if child.tag.split("}")[-1] == "item"]
    else:
        raise AdapterError(
            f"{path.name}: 第 1 行：XML 根为 <{tag}>，不是 <items>（Burp 导出格式）"
        )
    if not items:
        raise AdapterError(f"{path.name}: <items> 里没有 <item>")

    transactions = []
    for index, item in enumerate(items, start=1):
        label = f"{path.name} item {index}"
        url = (item.findtext("url") or "").strip()
        host = (item.findtext("host") or "").strip()
        if url:
            notes.append(f"{label}: <url>={url}（元数据，权重低于报文里的 Host 头）")
        if host:
            notes.append(f"{label}: <host>={host}（元数据，权重低于报文里的 Host 头）")
        for field in ("mimetype", "extension", "comment"):
            value = (item.findtext(field) or "").strip()
            if value:
                notes.append(f"{label}: <{field}>={value!r}（元数据，不参与判定）")

        request_text = _burp_payload(item.find("request"), notes, f"{label} 请求")
        response_text = _burp_payload(item.find("response"), notes, f"{label} 响应")
        request_message = _burp_message(request_text, kind="request", notes=notes,
                                        label=label)
        response_message = _burp_message(response_text, kind="response", notes=notes,
                                         label=label)
        if request_message is None and response_message is None:
            notes.append(f"{label}: 请求与响应都为空，已跳过")
            continue
        if response_message is None:
            notes.append(f"{label}: 无响应内容，只产出请求侧")
        transactions.append(_Transaction(request=request_message,
                                         response=response_message))
    if not transactions:
        raise AdapterError(f"{path.name}: 没有任何可用的 <item>")
    return _build_canonical(transactions, notes)


# ---------------------------------------------------------------------------
# 适配器：裸报文
# ---------------------------------------------------------------------------
def _find_response_offset(text: str):
    """找第一处「以 HTTP/ 开头的行」的偏移（跳过第 0 行本身）。"""
    position = 0
    first_line_end = None
    for line in _split_lines(text):
        end = position + len(line)
        if first_line_end is None:
            first_line_end = end
        elif _HTTP_STATUS_LINE_RE.match(line.strip()):
            return position
        position = end + (1 if text[end:end + 1] in ("\r", "\n") else 0)
        if text[position:position + 1] == "\n":
            position += 1
            continue
        while text[position:position + 1] in ("\r", "\n"):
            position += 1
    return None


def _raw_message(text: str, *, kind: str, notes: list, label: str):
    if not text.strip():
        return None
    head_text, body_text = _split_head_body(text)
    start_line, headers = _parse_start_line_and_headers(
        head_text, label=f"{label} {kind}", notes=notes
    )
    return _Message(start_line=start_line, headers=headers, body=body_text)


def adapt_raw(data: bytes, path: Path, notes: list):
    """裸报文 → 标记文本；请求在前、响应在后，靠「以 HTTP/ 开头的行」分界。"""
    text = _decode_source(data, notes)
    stripped_lines = [line for line in _split_lines(text) if line.strip()]
    if not stripped_lines:
        raise AdapterError(f"{path.name}: 空文件")

    first_line = stripped_lines[0].strip()
    if first_line.startswith("HTTP/"):
        notes.append("只识别到响应（文件以状态行开头），无请求侧")
        response = _raw_message(text, kind="response", notes=notes, label=path.name)
        return _build_canonical([_Transaction(response=response)], notes)

    offset = _find_response_offset(text)
    if offset is None:
        notes.append("只识别到请求（未找到以 HTTP/ 开头的状态行），无响应侧")
        request = _raw_message(text, kind="request", notes=notes, label=path.name)
        return _build_canonical([_Transaction(request=request)], notes)

    request_text = text[:offset]
    response_text = text[offset:]
    request = _raw_message(request_text, kind="request", notes=notes, label=path.name)
    response = _raw_message(response_text, kind="response", notes=notes, label=path.name)
    if request is not None and not _RAW_REQUEST_LINE_RE.match(request.start_line):
        raise AdapterError(f"{path.name}: 首行不是合法请求行：{request.start_line!r}")
    return _build_canonical([_Transaction(request=request, response=response)], notes)


# ---------------------------------------------------------------------------
# 统一入口
# ---------------------------------------------------------------------------
_ADAPTERS = {
    "legacy": adapt_legacy,
    "har": adapt_har,
    "curl": adapt_curl,
    "burp": adapt_burp,
    "raw": adapt_raw,
}


LENIENT_BODY_NOTE = "宽松正文模式：声明与实际不符时降级不抛错（头部一字节不改）"


def explain_degraded_bodies(exchange, notes: list, source_format: str) -> None:
    """为降级过的正文补人读说明（D2 / D3）。

    * ``truncated`` + 请求是 HEAD -> RFC 9110 §9.3.2 规定响应没有正文，属正常现象，
      把 ``body-truncated`` 警告撤掉，只留 notes。
    * ``opaque`` + curl -> curl -v 打印的正文已由 curl 解码，头里的
      ``Transfer-Encoding: chunked`` 原样保留才导致降级，说明清楚。
    """
    for transaction in exchange.transactions:
        response = transaction.response
        if response is None:
            continue
        method = None if transaction.request is None else transaction.request.method
        if response.body_kind == hp.BODY_TRUNCATED and method == "HEAD":
            response.warnings[:] = [
                warning for warning in response.warnings
                if not warning.startswith("body-truncated")
            ]
            notes.append(
                f"事务 {transaction.index}：HEAD 响应没有正文符合 RFC 9110 §9.3.2，"
                f"Content-Length 声明值原样保留，不算异常"
            )
        elif response.body_kind == hp.BODY_OPAQUE and source_format == "curl":
            notes.append(
                f"事务 {transaction.index}：curl -v 打印的正文已由 curl 解码，"
                f"Transfer-Encoding 头原样保留（证据不动），正文按 opaque 处理"
            )


def load_exchange(path, *, fmt=None) -> LoadedExchange:
    """读取并适配一个输入文件，返回 :class:`LoadedExchange`。

    ``fmt`` 为 ``None`` 时按规格 §2.1 的五条判据自动识别；显式指定时跳过识别，
    解析失败抛 :class:`AdapterError`（含文件名，能拿到行号时带行号）。
    """
    file_path = path if isinstance(path, Path) else Path(path)
    data = file_path.read_bytes()

    notes: list = []
    if fmt is None:
        source_format = detect_format(data)
    else:
        normalized = str(fmt).strip().lower()
        if normalized not in _ADAPTERS:
            raise AdapterError(
                f"未知格式 {fmt!r}；支持：{describe_formats()}"
            )
        source_format = normalized
        notes.append(f"强制指定格式：{source_format}")

    if source_format == "legacy":
        canonical_text, raw_bytes = _ADAPTERS["legacy"](data, file_path, notes)
        encoding = "latin-1"
    else:
        canonical_text = _ADAPTERS[source_format](data, file_path, notes)
        raw_bytes, encoding = _encode_canonical(canonical_text, notes)

    strict = source_format == "legacy"
    notes.append(LENIENT_BODY_NOTE)
    try:
        exchange = hp.parse_http_bytes(
            raw_bytes, encoding=encoding, strict_markers=strict, lenient_body=True
        )
    except hp.HttpParseError as exc:
        raise AdapterError(f"{file_path.name}: 规范化报文无法解析：{exc}") from exc

    explain_degraded_bodies(exchange, notes, source_format)

    if not exchange.transactions:
        raise AdapterError(f"{file_path.name}: 规范化后没有任何事务")

    return LoadedExchange(
        exchange=exchange,
        canonical_text=canonical_text,
        source_format=source_format,
        encoding=encoding,
        notes=list(notes),
    )


# ---------------------------------------------------------------------------
# CLI（只报识别结果与 notes，方便排查“为什么认不出来”）
# ---------------------------------------------------------------------------
class _Parser(argparse.ArgumentParser):
    """参数错一律退出 3（规格 §3：成功 0 / 格式与适配失败 2 / 参数错 3）。

    argparse 默认用 2，与「格式未知/适配失败」的 2 撞车，这里显式分开。
    """

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(3)


def main(argv=None) -> int:
    parser = _Parser(
        prog="python -m src.loader",
        description="CyberMate 输入适配器：识别格式并输出规范化结果概况",
    )
    parser.add_argument("path", type=Path, help="待识别的报文文件")
    parser.add_argument("--format", default=None, help="强制指定格式：har/legacy/burp/curl/raw")
    parser.add_argument("--info", action="store_true", help="输出识别结果、notes 与规范化文本前 40 行")
    args = parser.parse_args(argv)

    if args.format is not None and str(args.format).strip().lower() not in _ADAPTERS:
        print(
            f"错误：未知格式 {args.format!r}；支持：{', '.join(FORMATS)}",
            file=sys.stderr,
        )
        return 3

    try:
        loaded = load_exchange(args.path, fmt=args.format)
    except FileNotFoundError:
        print(f"错误：文件不存在 {args.path}", file=sys.stderr)
        return 3
    except LoaderError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    print(f"source_format: {loaded.source_format}")
    print(f"transactions: {len(loaded.exchange.transactions)}")
    print(f"encoding: {loaded.encoding}")
    print(f"notes: {len(loaded.notes)}")
    for note in loaded.notes:
        print(f"  - {note}")
    if args.info:
        lines = loaded.canonical_text.splitlines()
        print(f"canonical_text（前 40 行，共 {len(lines)} 行）:")
        for line in lines[:40]:
            print(f"  {line}")
    return 0


if __name__ == "__main__":                      # pragma: no cover - CLI 入口
    raise SystemExit(main())
