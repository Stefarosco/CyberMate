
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
# P4-3：格式识别按 RFC 9110 token 语法（原先只认九个白名单方法，
# 导致 `M-SEARCH` 这类合法请求行整份文件被判「无法识别」）。
# 冒号不在 token 集内，`NOTE: xxx HTTP/1.1` 这类文本不会被误判成裸报文。
# Q1：目标位只认四种有形态的值（origin-form / asterisk / absolute-form / authority）。
# 原先是 `\S+`，于是 `HELLO WORLD HTTP/1.1` 这类「词 + 词 + HTTP/x」的文档行
# 会被整份当成裸报文分析，产出一份「只识别到请求」的报告而不是「无法识别格式」。
_RAW_REQUEST_LINE_RE = re.compile(
    r"^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]*[ \t]+(?:/[^ \t]*|\*|https?://[^ \t]+|[A-Za-z0-9.-]+:[0-9]+)[ \t]+HTTP/\d"
)
# P4-3：方法名按 RFC 9110 token 语法校验（允许 `-`、超长、非白名单方法）。
# 与上面**分开**：上面用于格式识别（宁可严），这里用于首行合法性（应当宽）。
_REQUEST_LINE_TOKEN_RE = re.compile(
    r"^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]*[ \t]+\S+[ \t]+HTTP/\d"
)
# HTTP/2 连接前言（h2c）：后面是二进制帧，本工具不解析，要给出明确原因。
# Q3：只认 HTTP/2。`PRI * HTTP/1.1` 是一条语法合法的 HTTP/1.1 请求行（PRI 在
# RFC 9110 里是合法 token），原来被当成 h2 前言拒、且理由与事实不符。
_H2_PREFACE_RE = re.compile(r"^PRI[ \t]+\*[ \t]+HTTP/2")
# 剩余内容是否以 XML 根元素开头（Burp 导出的 <items>、RSS 的 <item>）
_ITEM_ROOT_RE = re.compile(r"<item[\s>]", re.IGNORECASE)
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

    ``reason`` 是可选的**机器可读原因码**（见 ``ADAPTER_REASONS``），让上层按原因分档写文案，
    而不是去匹配错误字符串——后者一改文案就失效。

    ⚠ 维持可见性：`reason` 靠异常默认的 `__reduce__`（带 `__dict__`）才能被 pickle 带过河。
    将来若给本类或 `LoaderError` 加 `__slots__`，`reason` 会**静默丢失**——那时要自己实现
    `__reduce__` 或把 reason 塞进 args。
    """

    def __init__(self, message, *, reason=None):
        super().__init__(message)
        self.reason = reason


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
    # 2.5.2 D9：这份报文来自 HTTP 还是 HTTPS（"http" / "https" / None=未知）。
    # 适配层判得出来就填，判不出来填 None——绝不猜。
    scheme: str | None = None
    # 正文完整性（1 BOT / 4 BOT 共同要求的结构化事实）：
    # 只靠 notes 里的文字，程序化消费者只能 `'截断' in notes[0]`——正是 `reason` 要消灭的匹配。
    # 抓包 manifest 里已有 truncated 字段，报告侧缺它会造成两侧对账错位。
    body_truncated: bool | None = None
    body_declared_bytes: int | None = None
    body_available_bytes: int | None = None


# Burp 适配器可能抛出的原因码**闭集**（新增时必须同时加文案分支与用例）
ADAPTER_REASONS = ("not-xml", "root", "no-item", "payload")


# 适配器内部用的轻量结构
@dataclass
class _Message:
    start_line: str
    headers: list = field(default_factory=list)   # [(name, value), ...] 保序保重复
    body: str = ""                                # 已是 latin-1 文本（或原样 str）
    # 裸报文里头部块的**原始行**（含原有空格）。渲染 canonical_text 时优先用它：
    # 拼 `f"{name}: {value}"` 会把 `Cookie:   sid=abc` 压成 `Cookie: sid=abc`，
    # 于是报告里的 evidence 在客户文件里搜不到（P2-9②，实测踩过）。
    raw_header_lines: list | None = None
    # N10：头块**没有以空行结束**（文件在头部中途断了）。这是"没抓到"，不是"没有"。
    headers_unterminated: bool = False

    @property
    def method(self) -> str:
        """起始行里的方法名（``GET`` / ``HEAD`` / ``HTTP/1.1`` 这种状态行返回 ``"HTTP/1.1"``）。

        为什么要有这个属性：原先调用方写 `getattr(request, "method", "")`，
        而本类**没有** method 字段 —— `getattr` 静默返回 `""`，于是 `method == "HEAD"`
        是**死代码**，HEAD 响应被当成"正文截断"误报（4 BOT 实测 3 份）。
        加属性而不是让调用方继续 `getattr` 猜：名字写错当场 AttributeError，不会静默降级。
        """
        return (self.start_line or "").split(" ", 1)[0].upper()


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
    if message.raw_header_lines is not None:
        lines.extend(message.raw_header_lines)
    else:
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
    # Chrome / Firefox 导出的 HAR 在 HTTP/2 站点上写的是 `h2`（不是 `HTTP/2`），
    # Safari 与部分工具写 `h2c` / `HTTP/2.0`。`h2` 直接进请求行会被 2.2 的版本校验拒掉，
    # 于是**最常见的一种客户输入（Chrome HAR + 现代站点）会整份解析失败**。
    _ALIASES = {"h2": "HTTP/2.0", "h2c": "HTTP/2.0", "h3": "HTTP/3.0", "h3c": "HTTP/3.0",
                "http/2": "HTTP/2.0", "http/3": "HTTP/3.0"}
    alias = _ALIASES.get(text.lower())
    if alias and alias != text:
        notes.append(
            f"{label}: 版本串 {text!r} 归一为 {alias}"
            f"（浏览器 HAR 常用 h2/h3 写法；本工具不实现帧层语义，只保证版本串可校验）"
        )
        return alias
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


def _encode_canonical(text: str, notes: list, source_encoding: str | None = None):
    """规范化文本 → 字节，返回 ``(bytes, 编码名)``。

    必须**先按源文件的解码编码**编回：文本是用 utf-8 解的，就用 utf-8 编。

    老实现"优先 latin-1"看着无损，其实对 U+0080–U+00FF 区间**能编成功却改了字节**：
    UTF-8 的 ``°`` 是 ``C2 B0``，解码成 ``U+00B0`` 后再按 latin-1 编只剩 ``B0``
    ⇒ 每个多字节字符少 1 字节，而**尾部完全一致**，于是解析器把一份完整正文判成
    truncated，正文规则集体 skip（4 BOT 实测 10 份，差值 1/2/5 逐个等于该正文的多字节字符数）。
    """
    candidates = []
    if text.isascii():
        # 纯 ASCII：latin-1 与 utf-8 编出来的**字节完全相同**，
        # 保留 latin-1 是为了不打破既有契约（`test_encoding_is_latin1_for_ascii_sources`）。
        candidates.append("latin-1")
    elif source_encoding == "latin-1" or source_encoding is None:
        # 源本身按 latin-1 解（或来源不声明，例如 HAR 的 base64 二进制正文，
        # 那里的文本是 `_bytes_to_text` 用 latin-1 造的，1 字符 = 1 字节）。
        candidates += ["latin-1", "utf-8"]
    else:
        candidates += [source_encoding, "utf-8", "latin-1"]
    for candidate in candidates:
        try:
            return text.encode(candidate), candidate
        except (UnicodeEncodeError, LookupError):
            continue
    notes.append("规范化文本无法按 utf-8 / latin-1 编码，已退回 utf-8 + surrogateescape")
    return text.encode("utf-8", "surrogateescape"), "utf-8"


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


_XML_SPACE = "\ufeff\u00a0\u200b \t" + chr(13) + chr(10)


def _skip_quoted(text: str, index: int) -> int:
    """从 ``index`` 处的引号开始，跳过引号内内容，返回闭合引号之后的位置（没有闭合则返回 len）。"""
    quote = text[index]
    index += 1
    while index < len(text):
        if text[index] == quote:
            return index + 1
        index += 1
    return len(text)


def _skip_doctype(text: str, start: int) -> int:
    """跳过 ``<!DOCTYPE …>``，**同时处理内部子集 ``[…]`` 与引号内的 ``>`` / ``]``**。

    4 BOT 第二轮：原来的正则 `<!DOCTYPE[^\\[]*(?:\\[[\\s\\S]*?\\])?\\s*>` 有两个洞——
    - 没有内部子集时 `[^\\[]*` 会吃到文末再回溯到**最后一个** `>`，把 probe 吃空
    - 引号里出现 `>` 或 `]` 时会提前收尾
    所以这里用显式扫描：括号深度 + 引号状态。
    """
    index = start + len("<!DOCTYPE")
    depth = 0
    while index < len(text):
        char = text[index]
        if char in "\"'":
            index = _skip_quoted(text, index)
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        elif char == ">" and depth == 0:
            return index + 1
        index += 1
    return len(text)


def _strip_xml_prolog(text: str) -> str:
    """反复剥掉 XML prolog（``<?…?>`` / ``<!--…-->`` / ``<!DOCTYPE …>``），返回根元素起点。

    4 BOT 第二轮报的两个缺陷都在这里：
    - `<!DOCTYPE items>`（**不带内部子集**）被判 unknown —— 正则回溯把 probe 吃空
    - root 前的注释 / `<?xml-stylesheet?>` 让真 Burp 变 unknown（第一轮是 burp，属回归）
    真实 Burp 导出只写声明+DOCTYPE，但 XML 生态里注释与 PI 很常见，剥干净成本极低。
    """
    probe = text.lstrip(_XML_SPACE)
    guard = 0
    while probe and guard < 256:                  # 防御性上限，避免病态输入死循环
        guard += 1
        if probe.startswith("<?"):                # XML 声明 / 处理指令
            end = probe.find("?>")
            if end == -1:
                return ""
            probe = probe[end + 2:].lstrip(_XML_SPACE)
            continue
        if probe.startswith("<!--"):              # 注释
            end = probe.find("-->")
            if end == -1:
                return ""
            probe = probe[end + 3:].lstrip(_XML_SPACE)
            continue
        if probe.startswith("<!DOCTYPE"):         # 文档类型（可能带内部子集）
            probe = probe[_skip_doctype(probe, 0):].lstrip(_XML_SPACE)
            continue
        break
    return probe


def _looks_like_burp(text: str) -> bool:
    """判据：剥掉 XML prolog 后，**根元素就是 ``<items>`` / ``<item>``**。

    N11 三轮演进（每轮都是被实测打回来的）：
    - 第一轮 `ff90fad`：「全文任意位置含 ``<item``」→ 收窄为「第一条 HTTP 起始行之前出现」。
      挡住了 ``raw``，但挡不住 ``curl -v`` 转录（请求行写作 ``> GET …``），
      **4 BOT 反向测试打穿**：抓 RSS 时正文里的 ``<item`` 又被推去 burp。
    - 第二轮 `a72e37a`：不再切片，改判「文档开头是不是 XML 骨架」。
      修好了 curl，但 4 BOT 第二轮又打穿两处：
      ① `<!DOCTYPE items>`（无内部子集）因正则回溯被判 unknown；
      ② root 前的注释 / ``<?xml-stylesheet?>`` 让真 Burp 变 unknown（第一轮是对的，属回归）。
    - 第三轮（本次）：**显式剥 prolog**（PI / 注释 / DOCTYPE 状态机，处理引号与括号），
      再判根元素。与"正文里有什么"彻底解耦，也不再依赖窗口大小与正则回溯。
    """
    probe = _strip_xml_prolog(text)
    if not probe:
        return False
    return probe.startswith("<items") or re.match(r"<item[\s>]", probe) is not None


def _looks_like_curl(text: str) -> bool:
    """curl 转录的判据：**首行必须是 curl 的详细输出前缀**（``* `` / ``> `` / ``% ``）。

    N12（1 BOT 在 N11 验收时用最小反例证明可达）：原实现全文找 ``> GET … HTTP/1.1`` 或
    ``* `` + ``< HTTP/``，而识别顺序里 ``curl`` 排在 ``raw`` 之前 ⇒ **正常抓包里只要正文贴了
    一段 curl 转录**（文档站、博客、教程页极常见），整份抓包就被判成 curl。
    实测：raw + 正文含 ``> GET /x HTTP/1.1`` → 判 ``curl``（错）。

    curl 的 ``-v`` / ``--trace`` 输出**一定**以 ``* ``（连接信息）或 ``> ``（请求）开头；
    正常抓包首行是请求行、状态行或 ``#`` 注记，三者都不匹配 ⇒ 与正文内容解耦。
    """
    lines = [line for line in _split_lines(text) if line.strip()]
    if not lines:
        return False
    if not lines[0].startswith(("* ", "> ", "% ")):
        return False
    for line in lines:
        if line.startswith("> ") and _HTTP_VERSION_IN_CURL_RE.search(line):
            return True
    has_star = any(line.startswith("* ") for line in lines)
    has_response = any(line.startswith("< HTTP/") for line in lines)
    return has_star and has_response


_H2_FRAME_HINTS = (
    "HEADERS frame", "DATA frame", "SETTINGS frame", "GOAWAY frame",
    "recv HEADERS", "recv SETTINGS", "send HEADERS", "[h2]",
)


def _looks_like_raw(text: str) -> bool:
    for line in _split_lines(text):
        if not line.strip():
            continue
        line = line.strip()
        return bool(_RAW_REQUEST_LINE_RE.match(line) or line.startswith("HTTP/"))
    return False


# `# curl_url: <URL>` 这类元数据行可以出现在报文任意位置（含**首行**）。
# 2 BOT 黑盒：放在首行时整份输入被判「无法识别格式」——标记明明是我们让用户写的，
# 却因为它在第一行把格式识别搞崩了。识别前先把**开头连续的**元数据行剥掉。
_META_LINE = re.compile(rb"(?i)^[ \t]*#[ \t]*(?:curl_)?url[ \t]*:[ \t]*https?://\S*[ \t]*\r?$")


def _strip_leading_meta(data: bytes) -> bytes:
    """剥掉开头连续的 `# curl_url:` 元数据行（逐行做，免得被换行符转义坑到）。"""
    # Q2：Windows 记事本 / PowerShell 重定向会带 UTF-8 BOM，`strip()` 不去它，
    # 于是一条合法报文因为 `^[A-Z]` 失败被整份拒（前导空格却能被容忍）。
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    lines = data.splitlines(keepends=True)
    index = 0
    while index < len(lines) and _META_LINE.match(lines[index]):
        index += 1
    return b"".join(lines[index:])


_META_LINE_NO_HASH = re.compile(rb"(?im)^[ \t]*(?:curl_)?url[ \t]*:[ \t]*https?://\S*[ \t]*\r?$")


def detect_format(data: bytes) -> str:
    """按规格 §2.1 的五条判据识别格式，先匹配先赢；都不匹配抛 UnknownFormatError。"""
    raw = data
    # BOM 不是空白字符，`strip()` 去不掉它：只有 BOM 的文件也必须算空。
    raw_probe = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
    data = _strip_leading_meta(data)
    if not data.strip():
        # P4-5c：0 字节文件曾被报成「只有元数据行」——两种成因相反的错误共用一句话，
        # 会把排查方向指反（该查抓包为什么是空的，却被要求"把报文一起放进来"）。
        if not raw_probe.strip():
            raise UnknownFormatError(
                "这份输入是空的（0 字节或只有空白）。"
                "常见原因：抓包被中断、重定向写了一个空文件、或路径指向了目录。"
                "请确认文件里确实有报文内容。"
            )
        raise UnknownFormatError(
            "这份输入里只有 `# curl_url:` 元数据行、没有报文正文。"
            "元数据是**附加**在抓包上的，请把抓包内容一起放进来"
            "（或把这一行放到报文末尾/请求行之后，两种位置都支持）。"
        )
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
    # v1.5：识别得了的失败，比笼统的「格式不支持」有用。
    # HTTP/2 的帧日志（nghttp2 -v / Wireshark 导出）经常被当成抓包丢进来，
    # 这里必须说清「不是格式写错，是本工具不解析二进制帧」，并给出替代抓法。
    if any(hint in text for hint in _H2_FRAME_HINTS):
        raise UnknownFormatError(
            "这看起来是 HTTP/2 帧日志（nghttp2 / Wireshark 导出）："
            "本工具不解析 HTTP/2 二进制帧、不实现 HPACK 与多路复用，"
            "因此无法从帧日志还原响应头。"
            "请改抓同一次请求的 HAR（浏览器 DevTools / Burp 导出）或 curl -v 文本，"
            "那种输入里的头行才能被检查。"
        )
    hint = ""
    if raw != data:
        hint = "（已剥离开头的 `# curl_url:` 元数据行，剩下的内容仍不是五种格式之一）"
    # 2 BOT：写成 `curl_url: https://…`（漏了 `#`）时只得到笼统的"格式不支持"——
    # 这种错最容易发生在照着手册抄的时候，所以要点名。
    for line in raw.decode("latin-1").splitlines():
        if _META_LINE_NO_HASH.match(line.encode("latin-1")):
            hint += ("（这一行像元数据但缺少开头的 `#`：正确写法是 "
                     "`# curl_url: <完整 URL>`）")
            break
    # 4.1：error 只留一句，格式清单移到报告的 meta.supported_formats，
    # 否则 25 份全坏时同一段 332 字符会重复 25 遍。
    raise UnknownFormatError(f"无法识别输入格式（不是五种支持格式之一）{hint}")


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
    # v1.5（V2 复核）：HAR 里"数组被忽略"与"声明了正文"必须是**结构化事实**，
    # 不能靠嗅探 notes 里的中文文案——实测把「已忽略」换成同义的「已丢弃」（语义不变）
    # 就能让两条用例变红。文案是人看的，判定只认这些字段。
    ignored = {"cookies": False, "queryString": False}
    declared_body = []          # 每个事务一条：{"declared", "has_text", "has_params"}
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
            ignored["queryString"] = True
            if not query_noted:
                notes.append(
                    "HAR 的 queryString 数组已忽略（query 一律取 url 里 ? 之后的原文，"
                    "保顺序、保空段，不重拼）"
                )
                query_noted = True
        if isinstance(request.get("cookies"), list) and request["cookies"]:
            ignored["cookies"] = True
            if not cookies_noted["request"]:
                notes.append(
                    "HAR 的 request.cookies 数组已忽略（Cookie 已在 request.headers 里，"
                    "重复来源会产重复证据）"
                )
                cookies_noted["request"] = True
        post_data = request.get("postData")
        if isinstance(post_data, dict):
            text = post_data.get("text")
            params = post_data.get("params")
            declared_body.append({
                "declared": True,
                "has_text": bool(isinstance(text, str) and text.strip()),
                "has_params": bool(isinstance(params, list) and params),
            })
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
            # 响应状态行的版本串也要归一：否则同一份报告里注记写「归一为 HTTP/2.0」，
            # 证据却印原文 `h2 200`——读者会以为我们没归一、或以为证据不可信。
            resp_version = normalize_request_version(resp_version, notes, f"{label} 响应")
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
                ignored["cookies"] = True
                if not cookies_noted["response"]:
                    notes.append(
                        "HAR 的 response.cookies 数组已忽略（Set-Cookie 已在 "
                        "response.headers 里，重复来源会产重复证据）"
                    )
                    cookies_noted["response"] = True

        transactions.append(_Transaction(request=request_message,
                                         response=response_message))
    while len(declared_body) < len(transactions):
        # 没有 postData 的事务也占位：下标必须与事务号对齐，否则规则会读错行
        declared_body.append({"declared": False, "has_text": False, "has_params": False})

    return _build_canonical(transactions, notes), {
        "ignored": ignored,
        "declared_body": declared_body,
    }


# ---------------------------------------------------------------------------
# 适配器：curl -v
# ---------------------------------------------------------------------------
# 裁决 2.5.5-G1：curl 的进度/省略行不是正文（`{ [2443 bytes data]`、`} [data not shown]`）
CURL_METADATA_RE = re.compile(r"^(?:[{}](?:\s|$)|%(?:\s|$))")
# 裁决 2.5.10-K1：`curl -#` 的进度表是**两行**结构——
#   第 1 行 `% Total    % Received % Xferd  Average Speed …`（命中 CURL_METADATA_RE）
#   第 2 行以空白开头、含 Dload/Upload/Total/Spent 之一（`       Dload  Upload  Total  Spent`）
# 第二行不匹配 `^% `，过去会漏进正文并造出假 cl-leftover。这里按"进度表结构"判定，
# **不是**"凡空白开头就剔"——缩进的正文行（`  indented body`）必须保留。
CURL_PROGRESS_HEAD_RE = re.compile(r"^\s*\*?\s*%\s*(?:Total|Recv)")
CURL_PROGRESS_TOKENS = ("Dload", "Upload", "Total", "Spent")

# 裁决 2.5.11-L2：非 TTY 下 curl 用字符进度条 + `\r` 原地覆盖：
#   `####################  49.4%\r####################  100.0%* Connection #0 …`
# 两条判据同时成立才算进度条，防误杀（`#tag`、`Progress: 80%` 必须保留）：
#   1) 整行只由 `#` `=` `.` 空格 数字 `%` 组成，含 `#` 或 `=`，长度 >= 10
#   2) 行以 `\d+(\.\d+)?%` 结尾且行内没有冒号
CURL_BAR_CHARS_RE = re.compile(r"^[#=.\d%\s]+$")
CURL_BAR_TAIL_RE = re.compile(r"\d+(?:\.\d+)?%$")
CURL_BAR_PREFIX_RE = re.compile(r"^[#=.\d%\s]+")


def is_curl_progress_bar(line: str) -> bool:
    """整行是否是 curl 的字符进度条（两条判据缺一不可）。"""
    if len(line) < 10 or ":" in line:
        return False
    if "#" not in line and "=" not in line:
        return False
    if not CURL_BAR_CHARS_RE.match(line):
        return False
    return bool(CURL_BAR_TAIL_RE.search(line.rstrip()))


def strip_curl_progress_bar(line: str):
    """剥掉行首的字符进度条，返回 ``(剩余文本, 是否剥到条子)``。

    `\r` 原地覆盖会把 `####…   100.0%* Connection #0 …` 粘成一行：条子在前、
    curl 自己的 `* ` 行在后。剥掉条子后剩余部分继续走既有判定，`* ` 才能被认出来。
    """
    if not line:
        return line, False
    match = CURL_BAR_PREFIX_RE.match(line)
    if not match:
        return line, False
    prefix = match.group(0)
    if not prefix.strip() or not CURL_BAR_TAIL_RE.search(prefix.rstrip()):
        return line, False
    return line[match.end():], True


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
    curl_meta = 0
    percent_lines = 0
    in_progress_table = False
    bar_lines = 0
    # L1：`_split_line_records` 已把 `\r\n` / `\n` / `\r` 都当行终止符切分，
    # `\r` 原地覆盖出来的多段天然是独立行；这里只统计次数留痕。
    carriage_returns = text.count("\r") - text.count("\r\n")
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
            # `* % Total …` 是进度表首行（-\# 与 -v 混用），先按进度表处理
            if CURL_PROGRESS_HEAD_RE.match(content):
                percent_lines += 1
                in_progress_table = True
                continue
            star_lines += 1
            if "[data not shown]" in content:
                notes.append("curl 未显示正文（[data not shown]），正文按「无正文」处理")
            continue

        # L2：正文区里的字符进度条——整行命中则丢，贴在正文行首则剥掉再判
        if in_body:
            remainder, matched = strip_curl_progress_bar(content)
            if matched:
                bar_lines += 1
                if not remainder.strip():
                    continue
                if CURL_PROGRESS_HEAD_RE.match(remainder):
                    percent_lines += 1
                    in_progress_table = True
                    continue
                if remainder.startswith("* ") or remainder.startswith("} "):
                    star_lines += 1
                    continue
                content = remainder

        if content.startswith("} ") or "[data not shown]" in content:
            notes.append("curl 未显示正文（[data not shown]），正文按「无正文」处理")
            continue

        # K1：进度表第一行（`% Total …` / `* % Total …`）
        if CURL_PROGRESS_HEAD_RE.match(content):
            percent_lines += 1
            in_progress_table = True
            continue
        # K1：紧随其后的续行——以空白开头且含 Dload/Upload/Total/Spent 之一
        if (in_progress_table and content[:1].isspace()
                and any(token in content for token in CURL_PROGRESS_TOKENS)):
            percent_lines += 1
            continue
        in_progress_table = False

        if in_body and current is not None:
            if CURL_METADATA_RE.match(content):
                # 两类分开计数：`{ [N bytes data]` / `}` 与 `% Total …` 进度表
                if content.lstrip().startswith("%"):
                    percent_lines += 1
                else:
                    curl_meta += 1
                continue
            current[2].append(content + terminator)
        # 其余无前缀行（进度条、TLS 日志等）出现在任何头块之前，直接丢弃

    if curl_meta:
        notes.append(
            f"curl 的 {curl_meta} 行花括号元信息（如 '{{ [N bytes data] }}' / '}}'）"
            f"不是正文，已剔除"
        )
    if bar_lines:
        notes.append(
            f"curl 的 {bar_lines} 段字符进度条（'#'/'=' 组成、以百分比结尾）"
            f"不是正文，已剔除"
        )
    if carriage_returns > 0:
        notes.append(
            f"curl 输出里有 {carriage_returns} 处孤立的 \\r（原地覆盖进度条），"
            f"已按行终止符切分后逐段判定"
        )
    if percent_lines:
        notes.append(
            f"curl 的 {percent_lines} 行传输进度表（'% ' 行）不是正文，已剔除"
        )
    for block in blocks:
        # G1：正文起点之前的空行不算正文（curl 在头块后常多打一个空行）
        while block[2] and not block[2][0].strip():
            block[2].pop(0)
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
            raise AdapterError(f"{label}: base64 解码失败：{exc}",
                                   reason="payload") from exc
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
        raise AdapterError(f"{path.name}: XML 解析失败（{where}{exc}）",
                           reason="not-xml") from exc

    tag = root.tag.split("}")[-1] if isinstance(root.tag, str) else ""
    if tag == "item":
        items = [root]
    elif tag == "items":
        items = [child for child in root if child.tag.split("}")[-1] == "item"]
    else:
        raise AdapterError(
            f"{path.name}: 第 1 行：XML 根为 <{tag}>，不是 <items>（Burp 导出格式）",
            reason="root",
        )
    if not items:
        raise AdapterError(f"{path.name}: <items> 里没有 <item>", reason="no-item")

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
        raise AdapterError(f"{path.name}: 没有任何可用的 <item>", reason="no-item")
    return _build_canonical(transactions, notes)


# ---------------------------------------------------------------------------
# 适配器：裸报文
# ---------------------------------------------------------------------------
def _head_end(text: str):
    """请求头块的结束位置（空行之后），找不到返回 ``None``。

    判据必须是**最早出现**的那个分隔符，不能按类型顺序取第一个命中的：
    2BOT-4 实测——请求用 LF、响应用 CRLF 时，双 CRLF 出现在响应头末尾（更靠后），
    按顺序找会跳过请求自己的双 LF，把整段响应头当成请求头，
    于是状态行被当成「无法解析的头行已忽略」，而它根本没丢。
    """
    cr, lf = chr(13), chr(10)
    separators = (cr + lf + cr + lf, lf + lf, cr + cr)
    best_index = None
    best_len = 0
    for separator in separators:
        index = text.find(separator)
        if index != -1 and (best_index is None or index < best_index):
            best_index, best_len = index, len(separator)
    return None if best_index is None else best_index + best_len


def _char_index_at_byte(text: str, byte_offset: int, encoding: str) -> int:
    """字节偏移 → 字符下标（调用方拿它切片）。两个单位只在函数边界换一次。"""
    prefix = text.encode(encoding, "surrogateescape")[:byte_offset]
    return len(prefix.decode(encoding, "surrogateescape"))


def _consume_chunked_bytes(data: bytes, start: int):
    """按 chunked 结构消费正文，返回**字节**结束位置；结构不合法返回 ``None``。

    必须走字节：chunk 头里的尺寸是**字节**数（RFC 9112 §7.1）。
    在 str 上 `position += size` 会把多字节正文整体错位，
    把一份结构完整的 chunked 响应判成「分块没有正常结束」
    （4 BOT 实测：chunked 32 份里含非 ASCII 的 14 份，恰好全部误报）。
    """
    position = start
    hex_digits = set(b"0123456789abcdefABCDEF")
    while True:
        end = data.find(b"\r\n", position)
        if end < 0:
            return None
        token = data[position:end].split(b";", 1)[0].strip()
        if not token or any(character not in hex_digits for character in token):
            return None
        size = int(token, 16)
        position = end + 2
        if size == 0:
            while True:
                trailer_end = data.find(b"\r\n", position)
                if trailer_end < 0:
                    return None
                line = data[position:trailer_end]
                position = trailer_end + 2
                if line == b"":
                    return position
        position += size
        if data[position:position + 2] != b"\r\n":
            return None
        position += 2


def _consume_chunked_text(text: str, start: int, encoding: str = "latin-1"):
    """文本入口：字符起点换成字节再消费，返回**字符**下标（调用方拿它切片）。"""
    data = text.encode(encoding, "surrogateescape")
    start_bytes = len(text[:start].encode(encoding, "surrogateescape"))
    end_bytes = _consume_chunked_bytes(data, start_bytes)
    if end_bytes is None:
        return None
    return _char_index_at_byte(text, end_bytes, encoding)

def _header_value(pairs, name):
    lowered = name.lower()
    for header_name, header_value in pairs:
        if header_name.lower() == lowered:
            return header_value.strip()
    return None


def find_response_offset(text: str, *, notes: list, encoding: str):
    """找响应起点（D8）。

    分界**不再只靠"行首匹配 HTTP/"**：真实抓包里请求正文末尾常常没有 CRLF，响应
    状态行会贴在同一行末尾。判据改成"先按声明消费正文，再看后面是不是状态行"：

    1. 解析请求头块，取 ``Content-Length`` / ``Transfer-Encoding``；
    2. 从正文起点**精确消费** CL 字节（或按 chunked 结构消费完）；
    3. 跳过紧随的 ``\r\n`` / ``\n``，剩余内容的第一个"行"以 ``HTTP/`` 开头即响应起点；
       正文末尾没换行、状态行贴在同一行时也认，并记一条 note；
    4. 无 CL 也无 TE 时才退回"行首匹配 ``^HTTP/``"兜底。

    返回 ``(offset 或 None, 剩余字节数)``；``offset is None`` 且剩余字节 > 0 时由调用方
    抛错——绝不把响应侧当正文静默吞掉。
    """
    head_end = _head_end(text)
    if head_end is None:
        return None, 0

    head_text = text[:head_end]
    try:
        _, pairs = _parse_start_line_and_headers(
            head_text, label="请求", notes=notes
        )
    except AdapterError:
        pairs = []

    content_length = _header_value(pairs, "Content-Length")
    transfer_encoding = _header_value(pairs, "Transfer-Encoding") or ""

    body_end = None
    # 报给调用方的「剩余 N 字节」必须是**字节**：文件里有非 ASCII 时，
    # `len(text) - idx` 是字符数（实测 18 字节被报成 6 字节）。
    total_bytes = _byte_len(text, encoding)

    def bytes_after(index: int) -> int:
        return max(0, total_bytes - _byte_len(text[:index], encoding))

    if content_length and content_length.isdigit():
        # Content-Length 是**字节**：边界在字节上算，再换回字符下标给后面的切片用。
        # 直接在字符上 head_end + CL 会把多字节正文的边界算错（与 _declared_body_end 同源）。
        declared_bytes = int(content_length)
        head_bytes = _byte_len(text[:head_end], encoding)
        if head_bytes + declared_bytes <= _byte_len(text, encoding):
            body_end = _char_index_at_byte(text, head_bytes + declared_bytes, encoding)
    elif transfer_encoding.split(",")[-1].strip().lower() == "chunked":
        body_end = _consume_chunked_text(text, head_end, encoding)

    if body_end is not None:
        position = body_end
        glued = True
        while text[position:position + 1] in ("\r", "\n"):
            glued = False
            position += 1
        if _HTTP_STATUS_LINE_RE.match(text[position:position + 16].split("\n")[0].strip()):
            if glued:
                notes.append(
                    "请求正文末尾无 CRLF，响应起点贴在同一行（已按声明长度切开）"
                )
            return position, bytes_after(position)
        # 声明已精确消费完、后面没有状态行：正文完整，只是没有响应侧
        return None, bytes_after(body_end)

    # 兜底：行首匹配（无 CL / 无 TE，或声明与实际不符）
    position = 0
    first_line_end = None
    for line in _split_lines(text):
        end = position + len(line)
        if first_line_end is None:
            first_line_end = end
        elif _HTTP_STATUS_LINE_RE.match(line.strip()):
            return position, bytes_after(position)
        position = end
        while text[position:position + 1] in ("\r", "\n"):
            position += 1
    return None, bytes_after(head_end)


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
    # N10：`_split_head_body` 找不到空行时会把整段当头部并**静默**返回空正文。
    # 那两种情况（真的没有头 vs 抓包在头部断了）必须分开：
    # 后者若按前者判，就会断言"服务器没发这些头"，而证据只支持"没抓到"。
    _terminated = any(sep in text for sep in ("\r\n\r\n", "\n\n", "\r\r"))
    start_line, headers = _parse_start_line_and_headers(
        head_text, label=f"{label} {kind}", notes=notes
    )
    # 原始头部块：首行是起始行，其余逐行原样保留（含 OWS）。
    original_lines = _split_lines(head_text)
    raw_header_lines = original_lines[1:] if original_lines else []
    # 头部块末尾的空行是「头结束」标记，由 _render_message 自己补；
    # 留在 raw_header_lines 里会多出一个空行，跨格式 canonical_text 就不等了。
    while raw_header_lines and raw_header_lines[-1].strip() == "":
        raw_header_lines.pop()
    # N10 的范围**故意收窄**：只有「一个头都没解析出来 + 没有终止空行」才算截断。
    # 为什么不把「有头但缺终止空行」也算：很多抓包工具会裁掉尾部的空白行
    # （实测 `data/formats/*.raw` 三份构造样本、以及部分 curl -v 输出都这样），
    # 把它们一律判成"截断"会让 header 规则对正常抓包集体失明——那是更坏的错。
    # 收窄后：状态行之后就断了（0 个头）才判截断；看到头就说明头块确实抓到了。
    _head_looks_truncated = (not _terminated) and not headers
    return _Message(start_line=start_line, headers=headers, body=body_text,
                    raw_header_lines=list(raw_header_lines),
                    headers_unterminated=_head_looks_truncated)


def _text_encoding(data: bytes) -> str:
    """这份源文件是按哪种编码解成文本的（与 `_decode_source` 同一判据）。"""
    try:
        data.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        return "latin-1"


def _byte_len(text: str, encoding: str) -> int:
    """`text` 在给定编码下的**字节数**。

    为什么必须有它：`Content-Length` 是**字节**数，而 Python 的 `len(str)` 是**字符**数。
    两者混算会让多字节正文（中文/emoji）被误判成"截断"——4 BOT 实测 246 份报截断里
    123 份（50%）是这么来的假警报，「≤8 字节尾部缺失」32 份全落在这一档。
    `surrogateescape` 保证坏字节也能原样回算，不丢长度。
    """
    try:
        return len(text.encode(encoding, "surrogateescape"))
    except (UnicodeEncodeError, LookupError):
        # 调用方给的编码与文本不匹配时（例如把 utf-8 文本按 latin-1 算），
        # 宁可退回 utf-8 也不许抛——这条路径只用于报数，不该让整份文件解析失败。
        return len(text.encode("utf-8", "surrogateescape"))


def _declared_body_end(message_text, *, encoding: str, base=0):
    """按 Content-Length / chunked 算出正文结束的绝对偏移；算不出返回 None。

    O1 的核心：只报**算得出来**的事实，不猜。
    """
    head_end = _head_end(message_text)
    if head_end is None:
        return None
    try:
        _, pairs = _parse_start_line_and_headers(message_text[:head_end], label="响应", notes=[])
    except AdapterError:
        return None
    content_length = _header_value(pairs, "Content-Length")
    transfer_encoding = _header_value(pairs, "Transfer-Encoding") or ""
    if content_length and str(content_length).strip().isdigit():
        declared = int(str(content_length).strip())
        head_bytes = _byte_len(message_text[:head_end], encoding)
        total_bytes = _byte_len(message_text, encoding)
        if head_bytes + declared > total_bytes:
            return None
        # 返回值是**字符下标**（调用方拿它做 text[at:] 切片），
        # 但比较必须在字节上做——两个单位混用会把多字节正文误判成截断。
        end_bytes = head_bytes + declared
        prefix = message_text.encode(encoding, "surrogateescape")[:end_bytes]
        return base + len(prefix.decode(encoding, "surrogateescape"))
    if transfer_encoding.split(",")[-1].strip().lower() == "chunked":
        finish = _consume_chunked_text(message_text, head_end, encoding)
        return base + finish if finish is not None else None
    return None


def _body_end_cause(message_text, encoding="latin-1"):
    """`_declared_body_end` 返回 None 的**成因**，用来决定措辞。

    为什么必须区分：`None` 有两种完全不同的成因——
    * 真的没有 Content-Length/chunked；
    * **有 CL，但声明的长度超出文件实有字节（截断/未收全）**。
    旧版一律说「响应没有 Content-Length」，对后者是**说反话**
    （1 BOT 实测：CL 大于实有字节的 55 份全都命中了这句）。

    返回 ``(cause, detail)``：
      ``("truncated", (声明值, 实有正文字节))`` / ``("no-length", None)`` /
      ``("chunked-incomplete", None)`` / ``("bad-head", None)``
    """
    head_end = _head_end(message_text)
    if head_end is None:
        return "bad-head", None
    try:
        _, pairs = _parse_start_line_and_headers(message_text[:head_end], label="响应", notes=[])
    except AdapterError:
        return "bad-head", None
    content_length = _header_value(pairs, "Content-Length")
    transfer_encoding = _header_value(pairs, "Transfer-Encoding") or ""
    if content_length and str(content_length).strip().isdigit():
        declared = int(str(content_length).strip())
        head_bytes = _byte_len(message_text[:head_end], encoding)
        available = _byte_len(message_text, encoding) - head_bytes
        if available < declared:
            return "truncated", (declared, available)
        return "ok", (declared, available)
    if transfer_encoding.split(",")[-1].strip().lower() == "chunked":
        return "chunked-incomplete", None
    return "no-length", None


def _body_facts_and_note(message_text, method, encoding="latin-1"):
    """正文完整性：**结构化事实**与**人读注记**同源产出，返回 ``(facts, note|None)``。

    为什么必须同源：两处各写一遍会出现「注记说截断、字段说完整」的自相矛盾
    （1 BOT 实测 35 份）。事实进 `LoadedExchange` → 报告 `inputs[]`，给程序化消费者；
    note 给读者。两者永远一致。

    升级条件（1 BOT 裁决）：note 现在只是"口径"而非"结论前提"——没有任何响应体规则
    读正文内容。一旦 analyzer 开始读正文（CSP meta、表单、正文指纹），这条必须同时
    提到结论句旁并参与 coverage。
    """
    if _declared_body_end(message_text, encoding=encoding) is not None:
        return {"truncated": False, "declared": None, "available": None}, None

    cause, detail = _body_end_cause(message_text, encoding=encoding)
    declared, available = (detail if detail else (None, None))

    if method == "HEAD":
        # HEAD 按 RFC 9110 §9.3.2 没有正文：CL 只是"GET 时会是多少"，
        # 事实层不许标 truncated=True，否则和 RFC 豁免注记打架。
        return {"truncated": False, "declared": declared, "available": available}, None

    if cause == "truncated":
        facts = {"truncated": True, "declared": declared, "available": available}
        if available == 0:
            # 1 BOT 裁决：正文一字节都没到 ≠ 截断，比截断更严重，单列一档。
            return facts, (
                f"解析范围：响应声明 Content-Length: {declared}，但**正文一字节都没到**"
                "（连接中断 / 未收全）——这份文件没有可用的正文。"
            )
        missing = (declared or 0) - (available or 0)
        if missing <= 8:
            return facts, (
                f"解析范围：响应声明 Content-Length: {declared}，实有 {available} 字节，"
                f"相差 {missing} 字节——**疑似尾部字节缺失**（多为导出/换行处理造成），"
                "正文末尾可能不完整。"
            )
        return facts, (
            f"解析范围：响应声明 Content-Length: {declared}，实有 {available} 字节，"
            f"相差 {missing} 字节（截断 / 未收全）——无法据此判定其后是否还有内容。"
        )

    if cause == "chunked-incomplete":
        return {"truncated": True, "declared": declared, "available": available}, (
            "解析范围：响应声明 Transfer-Encoding: chunked，但分块没有正常结束"
            "（截断 / 未收全）——无法据此判定其后是否还有内容。"
        )

    # 真没有长度声明：D2 的降噪在这里——只有正文里真找到行首标记才报。
    facts = {"truncated": False, "declared": None, "available": None}
    candidate = _find_splice_candidate(message_text, encoding=encoding)
    if candidate is None:
        return facts, None
    line_no, at, kind = candidate
    return facts, (
        "解析范围：响应没有 Content-Length / chunked，正文按「到文件尾」处理；"
        f"但正文第 {line_no} 行（文件第 {at} 字节）出现{kind}——"
        "可能是拼接进来的第二份报文/文档，本工具未解析它。"
    )


def _describe_leftover(leftover: str) -> str:
    """给未消费的剩余字节一个**形态描述**（只描述看到的字符，不猜内容）。

    为什么要说形态：只报「还有 173 字节未被消费」，读者无法判断丢的是"另半份报文"
    还是"没声明的正文"。4 BOT 的 C3/N17 正是这种拼接件。
    """
    probe = leftover.lstrip()
    if not probe:
        return ""
    if probe.startswith("<?xml") or probe.startswith("<!DOCTYPE") \
            or probe.startswith("<items") or _ITEM_ROOT_RE.match(probe):
        return "，形态像另一份 XML/HTML 文档（Burp 导出、RSS 或网页）"
    if _REQUEST_LINE_TOKEN_RE.match(probe) or _RAW_REQUEST_LINE_RE.match(probe):
        return "，形态像另一份请求行"
    if probe.startswith("HTTP/"):
        return "，形态像另一份状态行"
    return "，形态不像任何报文首行（多半是未声明的正文）"


def _announce_parse_scope(text, notes, path, parsed_end=None, *, encoding: str):
    """O1（用户裁决）：只陈述本次解析到哪，不猜「还有几段」。

    无条件说明「一份文件 = 一笔事务」，同文件里的其它报文不会被静默当成已分析；
    **只在 Content-Length / chunked 能算出正文结束时**，报告其后还有多少字节没被消费。

    不再数状态行：3bot 用「CL 声明的正文里含状态行」打穿过（假警告），
    2bot 用「响应紧跟响应」打穿过（漏报）。靠形态猜，两头必漏。

    D1-B（用户批准）：允许**多报一句「还能切出 N 笔」**，但判据必须是
    「同一套严格解析器真的把剩余的报文切完并算出边界」——切不出来就只报字节数，
    绝不回到数起始行的老路。这样既能救 2bot 那种「响应紧跟响应」的漏报，
    又不会重新制造 3bot 那种「正文里含状态行」的假警告。
    """
    notes.append(
        "解析范围：本工具按「一份文件 = 一笔事务」解析，本份解析了 1 笔（请求 + 响应）。"
        "同一文件里的其它报文不会被分析——如需逐笔分析，请用 legacy 标记，或把报文拆成多个文件。"
    )
    if parsed_end is None:
        return
    leftover = text[parsed_end:]
    if not leftover.strip():
        return
    extra = _count_parsable_messages(text, parsed_end, encoding)
    if extra:
        notes.append(
            f"解析范围：其后还能按 Content-Length / chunked **完整切出 {extra} 笔报文**，"
            f"本次未分析（这不是猜测：边界是用与首笔相同的解析器算出来的）"
        )
    notes.append(
        f"解析范围：按 Content-Length / chunked 只消费到第 "
        f"{_byte_len(text[:parsed_end], encoding)} 字节，"
        f"其后还有 {_byte_len(leftover, encoding)} 字节未被消费"
        f"{_describe_leftover(leftover)}。"
    )


def _count_parsable_messages(text, start, encoding):
    """从 `start` 之后数出「能被严格切分器完整定界」的报文笔数（最多数 99 笔）。

    判据是可证伪的：每笔都必须 `_declared_body_end` 给出正数边界。
    给不出边界（无 CL / chunked、或剩余是未声明的正文）就停——**数不出来就不数**。
    """
    count = 0
    cursor = start
    while count < 99:
        rest = text[cursor:]
        lead = len(rest) - len(rest.lstrip())
        probe = rest[lead:]
        if not probe.strip():
            break
        end = _declared_body_end(probe, encoding=encoding)
        if not end or end <= 0:
            break
        count += 1
        cursor += lead + end
    return count


def _raw_facts(*messages) -> dict:
    """messages: ``(kind, _Message)`` 对。"""
    """把「头块没有以空行结束」这条结构化事实交回 `load_exchange`（N10）。

    为什么需要它：`_split_head_body` 找不到空行时会把整段当头部并静默返回空正文，
    于是「真的没有头」与「抓包在头部断了」在后续流程里长得一样。
    后者若按前者判，就会断言"服务器没发这些头"——而证据只支持"没抓到"。
    """
    kinds = [kind for kind, message in messages
             if message is not None and getattr(message, "headers_unterminated", False)]
    return {"unterminated_headers": kinds}


def _find_splice_candidate(response_text: str, encoding="latin-1"):
    """在正文里找**拼接进来的第二份材料**的起始标记。

    返回 ``(行号, 字节偏移, 描述)`` 或 ``None``。

    判据来自两轮实测（4 BOT 各打一次）：

    1. **位置**：标记必须在**行首**，**或紧跟在一个 ``>`` 之后**。
       只认行首会漏掉最常见的拼接方式——`cat a.raw b.xml`，而 a.raw 末尾没有换行时
       ``</rss><?xml …`` 拼在同一行，旧判据完全静默。放宽后误报面实测 0/722。
    2. **XML 根要严**：裸 ``<items`` 会误报（722 份里 3 份正文本身就是 XML），
       必须**邻近出现 ``<request`` / ``<response``**（Burp 导出才有）才算。
       严判据 0 误报，同时补上一个空白：**没有 ``<?xml`` 声明**的 Burp 拼接。

    正文第一行就是标记时不算拼接（那是正文本身）。
    """
    body_start = _head_end(response_text)
    if body_start is None:
        return None
    body = response_text[body_start:]
    total = len(body)

    def _at_boundary(index: int) -> tuple[bool, bool]:
        """(是否行首, 是否紧跟 '>')"""
        probe = index - 1
        while probe >= 0 and body[probe] in " 	":
            probe -= 1
        at_line_start = probe < 0 or body[probe] in (chr(13), chr(10))
        after_gt = probe >= 0 and body[probe] == ">"
        return at_line_start, after_gt

    def _line_of(index: int) -> int:
        return body.count(chr(10), 0, index) + 1

    for match in re.finditer(r"<\?xml|HTTP/\d(?:\.\d)?[ 	]+\d{3}|<items[\s>]|<item[\s>]",
                             body, re.IGNORECASE):
        index = match.start()
        at_line_start, after_gt = _at_boundary(index)
        if not (at_line_start or after_gt):
            continue
        line_no = _line_of(index)
        if line_no == 1 and at_line_start:
            continue                      # 正文第一行 = 正文本身，不是拼接件
        token = match.group(0)
        lowered = token.lower()
        if lowered.startswith("<item"):
            # 严格形态：后面不远处必须出现 Burp 的 <request>/<response>
            window = body[index:index + 400].lower()
            if "<request" not in window and "<response" not in window:
                continue
            kind = "Burp 导出的 <items> 根元素"
        elif lowered.startswith("<" + "?" + "xml"):
            kind = ("行首对齐的 <?xml 声明" if at_line_start
                    else "紧贴在前一份报文末尾的 <?xml 声明")
        else:
            kind = "状态行" if lowered.startswith("http/") else "请求行"
        return line_no, _byte_len(response_text[:body_start + index], encoding), kind
    return None


def adapt_raw(data: bytes, path: Path, notes: list):
    """裸报文 → 标记文本；请求在前、响应在后，靠「以 HTTP/ 开头的行」分界。"""
    text = _decode_source(data, notes)
    encoding = _text_encoding(data)
    stripped_lines = [line for line in _split_lines(text) if line.strip()]
    if not stripped_lines:
        raise AdapterError(f"{path.name}: 空文件")

    first_line = stripped_lines[0].strip()
    if _H2_PREFACE_RE.match(first_line):
        raise AdapterError(
            f"{path.name}: 这是 HTTP/2 连接前言（PRI * HTTP/1.1），其后是二进制帧，"
            "本工具不支持 h2 帧层解析；请改用 curl -v 或 HAR 采集。"
        )
    if first_line.startswith("HTTP/"):
        notes.append("只识别到响应（文件以状态行开头），无请求侧")
        response = _raw_message(text, kind="response", notes=notes, label=path.name)
        _announce_parse_scope(text, notes, path, _declared_body_end(text, base=0, encoding=encoding),
                              encoding=encoding)
        facts = _raw_facts(("response", response))
        # 响应-only 分支同样走同一个函数：事实与注记同源，这里也要出注记。
        body_facts, body_note = _body_facts_and_note(text, "", encoding)
        if body_note:
            notes.append(body_note)
        facts["body"] = body_facts
        return _build_canonical([_Transaction(response=response)], notes), facts

    offset, remaining = find_response_offset(text, notes=notes, encoding=encoding)
    if offset is None:
        if remaining > 0:
            # D8 禁止静默吞掉响应侧：既没按声明切开、也没找到状态行，就报错
            # remaining 是**字节**数：切尾部要先换成字符下标，否则多字节文件切错位置。
            _tail_start = _char_index_at_byte(
                text, max(0, _byte_len(text, encoding) - remaining), encoding)
            _rest = text[_tail_start:].lstrip()
            # P4-5/P4-3 衍生：剩余内容以请求行开头时，问题在**请求**侧，
            # 报「疑似响应」会把排查方向指反。
            _which = "请求" if (_REQUEST_LINE_TOKEN_RE.match(_rest)
                                or _RAW_REQUEST_LINE_RE.match(_rest)) else "响应"
            raise AdapterError(
                f"{path.name}: 疑似{_which}未解析：剩余 {remaining} 字节"
                f"（既未按 Content-Length/chunked 切开，也没有以 HTTP/ 开头的行）"
            )
        notes.append("只识别到请求（未找到以 HTTP/ 开头的状态行），无响应侧")
        request = _raw_message(text, kind="request", notes=notes, label=path.name)
        _announce_parse_scope(text, notes, path, None, encoding=encoding)
        facts = _raw_facts(("request", request))
        facts["body"] = {"truncated": False, "declared": None, "available": None}
        return _build_canonical([_Transaction(request=request)], notes), facts

    request_text = text[:offset]
    response_text = text[offset:]
    request = _raw_message(request_text, kind="request", notes=notes, label=path.name)
    response = _raw_message(response_text, kind="response", notes=notes, label=path.name)
    if request is not None and _H2_PREFACE_RE.match(request.start_line):
        raise AdapterError(
            f"{path.name}: 这是 HTTP/2 连接前言（PRI * HTTP/1.1），"
            "其后是二进制帧，本工具不支持 h2 帧层解析；"
            "请改用 curl -v 或 HAR 采集。"
        )
    if request is not None and not _REQUEST_LINE_TOKEN_RE.match(request.start_line):
        raise AdapterError(f"{path.name}: 首行不是合法请求行：{request.start_line!r}")

    method = request.method if request is not None else ""
    # 事实与注记同源：一个函数产出两者，杜绝「注记说截断、字段说完整」。
    body_facts, body_note = _body_facts_and_note(response_text, method, encoding)
    if body_note:
        notes.append(body_note)
    _announce_parse_scope(text, notes, path, _declared_body_end(response_text, base=offset, encoding=encoding), encoding=encoding)
    return _build_canonical([_Transaction(request=request, response=response)], notes), {
        **_raw_facts(("request", request), ("response", response)),
        "body": body_facts,
    }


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
        # G1 收口：curl 元信息剔除后没有正文 → 按无正文处理，不产降级警告
        if (source_format == "curl"
                and response.body_kind in (hp.BODY_TRUNCATED, hp.BODY_OPAQUE)
                and not response.raw_body_bytes.strip()
                and (transaction.request is None
                     or transaction.request.method != "HEAD")):
            response.body_kind = hp.BODY_NONE
            response.warnings[:] = [
                warning for warning in response.warnings
                if not warning.startswith(("body-truncated", "chunked-unparsable"))
            ]
            notes.append(
                f"事务 {transaction.index}：剔除 curl 元信息后没有正文，按无正文处理"
                f"（不产生降级警告）"
            )
        # G3：压缩正文不解压（证据不动），但必须交代清楚
        encoding_header = ""
        for name, value in response.headers.pairs:
            if name.lower() == "content-encoding":
                encoding_header = value.strip().lower()
        if encoding_header and any(
            token in encoding_header for token in ("gzip", "deflate", "br", "zstd")
        ):
            notes.append(
                f"事务 {transaction.index}：正文为 {encoding_header} 压缩，未解压"
                f"（证据保持原样，正文类判据不适用）"
            )
        # G2：解析层为让标记独立成行补的换行不算"未覆盖字节"
        if response.leftover_bytes in (b"\r\n", b"\n", b"\r"):
            response.warnings[:] = [
                warning for warning in response.warnings
                if not warning.startswith("cl-leftover")
            ]
        if transaction.request is not None and transaction.request.leftover_bytes in (
                b"\r\n", b"\n", b"\r"):
            transaction.request.warnings[:] = [
                warning for warning in transaction.request.warnings
                if not warning.startswith("cl-leftover")
            ]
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


SCHEME_PORT_HINTS = {"443": "https", "80": "http", "8443": "https", "8080": "http"}


def _scheme_from_url(url) -> str | None:
    text = str(url or "").strip().lower()
    if text.startswith("https://"):
        return "https"
    if text.startswith("http://"):
        return "http"
    return None


def _scheme_from_host_header(headers) -> str | None:
    values = headers.get_all("Host")
    if not values:
        return None
    host = values[0].strip()
    if ":" in host:
        return SCHEME_PORT_HINTS.get(host.rsplit(":", 1)[1].strip())
    return None


def detect_scheme(source_format: str, data: bytes, exchange) -> str | None:
    """判断这份报文来自 HTTP 还是 HTTPS（裁决 2.5.2-D9）。

    来源逐格式固定，**判不出来就返回 None**（下游据此让 HSTS 进 skipped，既不当通过
    也不当失败）：

    * ``har``：``entries[0].request.url`` 的协议前缀；
    * ``burp``：``<item><url>`` 的协议前缀；
    * ``curl``：``* `` 行里的 URL，或 ``* Connected to … (…:443)`` 的端口线索；
    * ``raw``：absolute-form 请求目标里的协议，或 ``Host`` 带端口；
    * ``legacy``：None（2.1.1 的标记文本不带协议信息）。
    """
    if source_format == "legacy":
        return None

    # v1.5：`curl -D` 只写响应头，协议前缀不进文件 → 通道判不出来（91 份语料里 78 份如此，
    # 于是 HSTS 类规则全进 skipped）。若抓包时把 URL 记成一行元数据，就按它判：
    #   抓完后追加一行：  # curl_url: <完整 URL>
    # （python/printf 都行，只要是以 # 开头、含 url: 的一行，见下面前缀正则）
    # 只认这一种显式行，不从文件名/目录名猜。
    try:
        text = _decode_source(data, [])
    except Exception:                                            # noqa: BLE001
        text = ""
    meta = re.search(r"(?im)^[ 	]*#[ 	]*(?:curl_)?url[ 	]*:[ 	]*(https?://\S+)", text)
    if meta:
        return _scheme_from_url(meta.group(1))

    if source_format == "har":
        try:
            payload = json.loads(_decode_source(data, []))
        except (ValueError, TypeError):
            return None
        entries = payload.get("entries") if isinstance(payload, dict) else payload
        if not isinstance(entries, list) and isinstance(payload, dict):
            entries = (payload.get("log") or {}).get("entries")
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            request = entries[0].get("request")
            if isinstance(request, dict):
                return _scheme_from_url(request.get("url"))
        return None

    if source_format == "burp":
        try:
            root_element = ET.fromstring(data)
        except ET.ParseError:
            return None
        for element in root_element.iter():
            if str(element.tag).split("}")[-1] != "item":
                continue
            url = (element.findtext("url") or "").strip()
            if url:
                return _scheme_from_url(url)
        return None

    if source_format == "curl":
        source_text = _decode_source(data, [])
        for line in _split_lines(source_text):
            if not line.startswith("* "):
                continue
            url_match = re.search(r"https?://[^\s'\"]+", line)
            if url_match:
                return _scheme_from_url(url_match.group(0))
            # 端口线索：`(1.2.3.4:443)`、`port 443`、`Connected to host:8080`
            for port in re.findall(r":([0-9]{2,5})\)?|port ([0-9]{2,5})", line):
                candidate = port[0] or port[1]
                hint = SCHEME_PORT_HINTS.get(candidate)
                if hint:
                    return hint
            # TLS 握手行：curl 在 HTTPS 上一定打印
            if "SSL connection using" in line or "TLS 1." in line:
                return "https"
        return None

    if source_format == "raw":
        request = exchange.request
        if request is None:
            return None
        if request.target is not None:
            hint = _scheme_from_url(request.target.raw)
            if hint:
                return hint
            if request.target.scheme:
                hint = _scheme_from_url(str(request.target.scheme) + "://x")
                if hint:
                    return hint
        hint = _scheme_from_host_header(request.headers)
        if hint:
            return hint
        # 请求头里出现 X-Forwarded-Proto 也算线索（与报文一致的协议声明）
        forwarded = request.headers.get_all("X-Forwarded-Proto")
        if forwarded:
            return _scheme_from_url(str(forwarded[0]).strip() + "://x")
        return None

    return None


def note_header_line_breaks(exchange, notes: list) -> int:
    """N2：头值里出现 CR/LF 时记一条 note（解析层行为不改，缺的是"告诉用户"）。

    2.2 会把语法不合法的头行放进 ``headers.invalid_lines``，那是对的；但如果没人
    告诉复核者，报告看起来就是完整的——"证据缺失"必须有人在报告里说出来。
    返回受影响的消息数（同类合并，一条 note 说明总数）。
    """
    affected = 0
    for transaction in exchange.transactions:
        for message in (transaction.request, transaction.response):
            if message is None:
                continue
            broken = list(getattr(message.headers, "invalid_lines", ()) or ())
            for name, value in getattr(message.headers, "pairs", ()):
                if "\r" in value or "\n" in value:
                    broken.append(f"{name}: {value}")
            if broken:
                affected += 1
    if affected:
        notes.append(
            f"{affected} 条报文的头部含行终止符（CR/LF）或语法不合法的行（已收进 invalid_lines），"
            f"头属性判定可能不完整"
        )
    return affected


def load_exchange(path, *, fmt=None) -> LoadedExchange:
    """读取并适配一个输入文件，返回 :class:`LoadedExchange`。

    ``fmt`` 为 ``None`` 时按规格 §2.1 的五条判据自动识别；显式指定时跳过识别，
    解析失败抛 :class:`AdapterError`（含文件名，能拿到行号时带行号）。
    """
    file_path = path if isinstance(path, Path) else Path(path)
    data = file_path.read_bytes()
    # 开头的 `# curl_url:` 元数据行要被剥掉再交给适配器：detect_format 认了它，
    # 但 raw 适配器仍会把它当"首行请求行"校验并报「首行不是合法请求行」
    # （2 BOT 黑盒：标记放首行 → 整份输入失败）。元数据本身留在 data 里供通道判定使用。
    stripped = _strip_leading_meta(data)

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

    # v1.5-A3：HAR 里每条头是 JSON 的 name/value 两个字段，报告把它重建成
    # `头名: 值` 一行。**重建这件事必须写在注记里**——否则读者会以为
    # 证据是原样子串，拿去 grep 一个都找不到（实测 har_multi_2entries：1/14）。
    if source_format in ("har", "h2-har"):
        notes.append("证据为重建：HAR 的头是 JSON 的 name/value 两个字段，"
                     "报告拼成「头名: 值」一行（字段可在文件里逐字搜到）")

    har_facts: dict = {}          # legacy 分支不产生事实，但下面要读
    if source_format == "legacy":
        canonical_text, raw_bytes = _ADAPTERS["legacy"](stripped, file_path, notes)
        encoding = "latin-1"
    else:
        try:
            adapted = _ADAPTERS[source_format](stripped, file_path, notes)
        except AdapterError as burp_exc:
            # 2 BOT 黑盒第 10 格：判成 burp 但解析失败时，原实现只报
            # 「XML 解析失败（第 N 行 junk after document element）」——把读者的注意力
            # 引向 XML 语法，而真实情况通常是"这不是 Burp 导出，是一份带前缀的报文"。
            # 试过"回落 raw"，但 v2 判据下这条路径无法成功（raw 适配器要求首行是请求行，
            # 而这类文件首行是 `<item…>`），写成回落只会留下一条不可达分支。
            # 所以按 2 BOT 的第二个方案：**把失败理由说清**，不假装能救。
            if source_format != "burp":
                raise
            # N22（本批自查）：上一版把**所有**内部原因都写成「但不是合法 XML」，
            # 于是"XML 合法、只是没有可用 <item>"也被说成非法——前半句与括号里的原因打架，
            # 会把读者引去查 XML 语法。改成按 `reason` 分档，文案与事实一致。
            reason = getattr(burp_exc, "reason", None)
            if reason == "root":
                raise AdapterError(
                    f"{file_path.name}: 文档是**合法 XML**，但根元素不是 Burp 的 <items>"
                    f"（{burp_exc}）。如果这是网页或其它 XML，说明它不是抓包；"
                    "如果确实是 Burp 导出，请用 Burp 重新导出。",
                    reason=reason,
                ) from burp_exc
            if reason == "no-item":
                raise AdapterError(
                    f"{file_path.name}: 文档是**合法 XML**，但没有可解析的 <item>（{burp_exc}）。"
                    "Burp 导出的每个 <item> 至少要带 <request> 或 <response>；"
                    "若这份是从别处拼出来的，请用 Burp 重新导出。",
                    reason=reason,
                ) from burp_exc
            if reason == "payload":
                # D3（4 BOT 打出）：XML 完全合法，坏的是内嵌报文的 base64。
                # 旧版落到兜底分支，说成「但不是合法 XML」——与 N22 同一个病，换了条路径。
                raise AdapterError(
                    f"{file_path.name}: 文档是**合法 XML**，但内嵌报文解不开（{burp_exc}）。"
                    "通常是 <request>/<response> 的 base64 被截断或替换；"
                    "请用 Burp 重新导出，或把该字段还原成完整的 base64。",
                    reason=reason,
                ) from burp_exc
            if "junk after document element" in str(burp_exc):
                # N17 的拼接方向：合法的 Burp 导出后面还粘着第二份报文。
                # 这时只报"XML 语法错"会把排查引向导出文件本身，而真正的问题是拼接。
                # 但「不是合法 XML」在这里是**事实**（XML 文档后还有内容），
                # 所以把拼接提示**并进** 2 BOT 验证过的四要素，而不是替换它。
                raise AdapterError(
                    f"{file_path.name}: 判成 Burp 导出（文档以 <items>/<item> 开头），"
                    f"但不是合法 XML（{burp_exc}）。"
                    "其中「junk after document element」表示**第一个 XML 文档之后还有内容**——"
                    "看起来是两份材料被拼进了同一个文件，本工具只解析第一份。"
                    "若是抓包，请确认首行是请求行（`GET /path HTTP/1.1`）并单独成文件；"
                    "若确实是 Burp 导出，请用 Burp 重新导出。",
                    reason=reason,
                ) from burp_exc
            if reason is not None and reason not in ADAPTER_REASONS:
                # 兜底：将来新增 reason 却忘了加文案分支时，宁可给中性事实，也不要说反话。
                # 注意 `not-xml` 属于闭集且已有正确文案，不能进这里。
                raise AdapterError(
                    f"{file_path.name}: Burp 解析失败（原因码 {reason}）：{burp_exc}",
                    reason=reason,
                ) from burp_exc
            raise AdapterError(
                f"{file_path.name}: 判成 Burp 导出（文档以 <items>/<item> 开头），但不是合法 XML（{burp_exc}）。"
                "常见原因：报文前面多了 XML/注释片段，或这份根本不是 Burp 导出。"
                "若是抓包，请确认首行是请求行（`GET /path HTTP/1.1`）；"
                "若确实是 Burp 导出，请用 Burp 重新导出。",
                reason=reason,
            ) from burp_exc
        else:
            # v1.5：HAR 适配器除了正文，还要交回"解析时看到的结构化事实"（数组被忽略、
            # postData 是否声明正文）。别的适配器只返回文本，两种形状在这里归一。
            if isinstance(adapted, tuple):
                canonical_text, har_facts = adapted
            else:
                canonical_text, har_facts = adapted, {}
            # 源文件的解码口径（utf-8 或 latin-1）必须原样用于编回，否则字节不保真。
            # 例外：HAR 的正文来自 base64，文本是 `_bytes_to_text`（latin-1，1 字符 = 1 字节）造的，
            # 按整个 JSON 文件的 utf-8 编回会把二进制正文改成 C2/C3 前缀（实测 b'\x89PNG…' → b'\xc2\x89PNG…'）。
            canonical_source_encoding = None if source_format == "har" else _text_encoding(data)
            raw_bytes, encoding = _encode_canonical(
                canonical_text, notes, source_encoding=canonical_source_encoding)

    strict = source_format == "legacy"
    notes.append(LENIENT_BODY_NOTE)
    try:
        exchange = hp.parse_http_bytes(
            raw_bytes, encoding=encoding, strict_markers=strict, lenient_body=True
        )
    except hp.HttpParseError as exc:
        raise AdapterError(f"{file_path.name}: 规范化报文无法解析：{exc}") from exc

    explain_degraded_bodies(exchange, notes, source_format)
    note_header_line_breaks(exchange, notes)

    if not exchange.transactions:
        raise AdapterError(f"{file_path.name}: 规范化后没有任何事务")

    # N10：头块**没有以空行结束**（文件在头部中途断了）必须传给判定层。
    # 为什么不能靠解析层看：loader 渲染 canonical 文本时会自己补那个空行，
    # 所以 hp 解析出来的 line_records 在「头块完整」与「头块被截断」上**完全相同**
    # （2026-11-08 实测：两份夹具的 line_records 都是 [('HTTP/1.1 200 OK','\r\n'), ('','\r\n')]）。
    # 事实只能从适配器带回，与 har_ignored 同一套做法：结构化事实，不从 notes 文案反推。
    unterminated = list(har_facts.get("unterminated_headers") or [])
    if unterminated:
        exchange.unterminated_headers = tuple(unterminated)
        notes.append(
            "头部块未以空行结束（文件可能在头部中途截断）："
            f"{'、'.join(unterminated)} 侧的头部判定改为「证据不足」，不按「服务器没发」处理"
        )

    # v1.5（5 BOT 口子 #3）：HAR 的 cookies / queryString 数组不参与判定。
    # 光在 notes 里写一句不够——覆盖率表里 cookie 规则显示 not-applicable，
    # 读者会读成"没有 cookie 问题"。把这件事挂到 exchange 上，让 analyzer 记成 skipped。
    if source_format in ("har", "h2-har"):
        # 标记来自适配器交回的结构化事实，**不从 notes 文案反推**——
        # 文案改一个字不该改判定（V2 实测：把「已忽略」换成「已丢弃」能让两条用例变红）。
        exchange.har_ignored = dict(har_facts.get("ignored") or {"cookies": False, "queryString": False})
        exchange.har_declared_body = list(har_facts.get("declared_body") or [])

    body_facts = har_facts.get("body") or {}
    return LoadedExchange(
        exchange=exchange,
        canonical_text=canonical_text,
        source_format=source_format,
        encoding=encoding,
        notes=list(notes),
        scheme=detect_scheme(source_format, data, exchange),
        body_truncated=body_facts.get("truncated"),
        body_declared_bytes=body_facts.get("declared"),
        body_available_bytes=body_facts.get("available"),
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
