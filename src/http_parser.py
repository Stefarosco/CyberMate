
"""CyberMate HTTP 报文解析器（阶段 2.2：正文 / 多事务 / 查询串 / 编码）。

取证原则：
* 原始名称、原始值、原始行、原始字节一律保留，不因解析便利而丢弃；
* 畸形输入不猜、不修：能报错就报错，不能归类的记入 ``invalid_lines``；
* 大小写不敏感只作用于"查询层"，不修改"证据层"；
* 阶段 2.2 起编码层默认 latin-1（单字节双向保真），``to_bytes()`` 必须能逐字节
  还原输入；正文只保存原文与长度，**不解压、不解 URL 编码、不解析 JSON**。

边界声明（重要）：
* 本模块是**文本请求行解析器**：只处理 ``method SP request-target SP HTTP-version``
  形式的文本请求行。``HTTP/2.0`` 仅作为版本字符串通过语法校验，**不代表支持
  HTTP/2**。HTTP/2 的二进制帧、HPACK、流多路复用均不在此实现范围内。
* ``raw_lines`` / ``trailing_lines`` 保存的是**行内容**（按 CR/LF 拆分后），
  不含行终止符。需要字节级证据时使用 ``HttpMessage.to_bytes()`` 或
  ``HttpMessage.line_records``（后者逐行保留原始终止符）。
* NUL(0x00)、DEL(0x7F) 及 0x00-0x1F 中除 HTAB 外的字符**不属于** RFC 9110 的
  obs-text：本模块原样保留它们，并单独记入 ``control_char_lines`` 作为异常信号。
* 正文定界严格按 RFC 9112 §6 优先级取证：``Transfer-Encoding: chunked`` 与
  ``Content-Length`` 并存时**只记 ``te-cl-conflict``，不猜哪个为准**（请求走私
  的分歧点本身即证据）；``Content-Length`` 声称的长度超过实际字节时抛
  :class:`MalformedBody`，绝不静默截断。
* chunked 分块严格按 RFC 9112 §7.1 要求 CRLF：块大小行、块数据之后缺 CRLF 都抛
  :class:`MalformedBody`，错误消息带出错位置的报文内行号（以本报文起始行为第
  1 行计）。
* 多事务按 ``========== REQUEST/RESPONSE ==========`` 标记的**出现顺序**切分，
  不假设请求/响应交替出现；标记行本身不属于任何报文。
* 查询串只按 ``&`` 拆分，保留原始顺序与重复项，**不做百分号解码**；需要解码请
  显式调用 ``RequestTarget.decoded_query_pairs()``。
* 本模块只做解析：不做漏洞判断、不写扫描逻辑、不发网络请求。
"""

import codecs
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import unquote


# 获取项目根目录
PROJECT_DIR = Path(__file__).resolve().parent.parent

# HTTP 样本文件
SAMPLE_FILE = PROJECT_DIR / "data" / "sample_http.txt"

# 请求 / 响应分隔标记
REQUEST_MARKER = "========== REQUEST =========="
RESPONSE_MARKER = "========== RESPONSE =========="

# 阶段 2.2：取证默认编码。latin-1 是单字节编码，任何 0x00-0xFF 字节都能原样
# 解码、再原样编码回去，因此「解码不报错」与「回写逐字节相等」同时成立。
DEFAULT_ENCODING = "latin-1"

# 阶段 2.2：UTF-8 BOM。只在文档最开头识别；识别后从文本里剥掉并单独记录，
# 否则 BOM 会变成第一行（往往是标记行或请求行）的首字符，凭空造出假证据。
UTF8_BOM = codecs.BOM_UTF8

# RFC 9110 §5.6.2 token 允许的字符（用于字段名与方法名校验）
_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~"
    "0123456789"
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

# RFC 9112 §2.3：HTTP-version = HTTP-name "/" DIGIT "." DIGIT，HTTP-name 大小写敏感
_HTTP_VERSION_RE = re.compile(r"HTTP/[0-9]\.[0-9]")

# 阶段 2.2：行终止符。RFC 9112 规定报文行以 CRLF 结束；这里同时容忍裸 LF / 裸 CR
# （纯文本抓包记录里很常见），但**逐行记录原始终止符**，以便 to_bytes() 逐字节
# 还原，不做 CRLF 归一化。
_LINE_BREAK_RE = re.compile(r"(\r\n|\n|\r)")

# 阶段 2.2：absolute-form（http://host/path）的 scheme + authority 前缀
_SCHEME_AUTHORITY_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)")

# 阶段 2.2：Content-Length 只接受十进制数字（RFC 9110 §8.6 允许前导零，不允许符号）
_DECIMAL_RE = re.compile(r"[0-9]+")

# RFC 9112 §7.1：chunked 的块大小是十六进制数字
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def find_control_chars(value):
    """返回 value 中的非法控制字符列表。

    NUL(0x00)、DEL(0x7F) 以及 0x00-0x1F 中除 HTAB 之外的字符都不属于
    RFC 9110 的字段值字符集（obs-text 指 0x80-0xFF），因此这里不把它们
    当作合法内容，只作为异常信号上报；字符本身仍原样保留，不删除。
    """
    return [
        ch for ch in value
        if (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F
    ]


class HttpParseError(ValueError):
    """解析错误基类。

    继承 ValueError：旧调用方（以及 2.0 时期的测试）里 ``except ValueError``
    的分支继续有效，但调用方可以按需捕获更精确的子类。
    """


class MalformedRequestLine(HttpParseError):
    """请求行不符合 RFC 9112 的 ``method SP request-target SP HTTP-version``。"""


class MalformedBody(HttpParseError):
    """正文字节流与报文的定界声明矛盾（阶段 2.2 新增）。

    只在「报文自己声明了定界方式，实际字节却对不上」时抛：chunksize 写错、
    块数据后缺 CRLF、``Content-Length`` 声称的长度超过实际字节等。没有任何
    定界声明不算畸形（那是 ``body_kind="none"``）。错误消息一律带报文内行号，
    方便回到原始样本定位。
    """


def is_token(value):
    """RFC 9110 §5.6.2 token 校验：非空且全部字符属于 token 字符集。"""
    return bool(value) and all(ch in _TOKEN_CHARS for ch in value)


class HeaderMap:
    """有序、可重复、保留原始拼写的头部集合，附带大小写不敏感的查询视图。

    三层视图，越往下越原始：

    * **查询层**：``h["host"]`` / ``h.get("HOST")`` / ``h.get_all("set-cookie")``
      大小写不敏感，返回 strip 后的值，方便业务代码使用。
    * **结构层**：``h.pairs`` / ``h.items()`` -> ``[(原始名, 原始值), ...]``
      保留原始拼写、顺序与重复次数，一条不合并。
    * **行层**：``h.raw_lines`` -> 头部块每行内容（含无效行）；
      ``h.trailing_lines`` -> 终止符之后的行（响应侧即正文原文）；
      ``h.invalid_lines`` -> 无法解析的行；
      ``h.control_char_lines`` -> 含 NUL/DEL 等非法控制字符的行。

    注意：行层是**行内容**，不含行终止符，因此不是字节级取证；字节级还原请用
    :meth:`HttpMessage.to_bytes`。

    ``raw_value`` 保留冒号之后的全部字符（含前导/尾随空白与控制字符）；
    查询层负责 strip。
    """

    __slots__ = (
        "_pairs",
        "_raw_lines",
        "_invalid_lines",
        "_trailing_lines",
        "_control_lines",
    )

    def __init__(self):
        self._pairs = []
        self._raw_lines = []
        self._invalid_lines = []
        self._trailing_lines = []
        self._control_lines = []

    # ------------------------------------------------------------------
    # 构建（解析器内部使用）
    # ------------------------------------------------------------------
    def add(self, raw_name, raw_value):
        """登记一条有效头部，原样保存名称与值。"""
        self._pairs.append((raw_name, raw_value))
        return self

    def add_raw_line(self, raw_line):
        """登记头部块的原始行（无论是否有效），用于行级取证（非字节级）。"""
        self._raw_lines.append(raw_line)
        return self

    def add_invalid(self, raw_line):
        """登记无法作为 ``名称: 值`` 解析的行，绝不静默丢弃。"""
        self._invalid_lines.append(raw_line)
        return self

    def add_trailing(self, raw_line):
        """登记头部终止符之后的行，避免正文/多余内容随断点消失。"""
        self._trailing_lines.append(raw_line)
        return self

    def add_control_char_line(self, raw_line):
        """登记含非法控制字符（NUL/DEL/其他 CTL）的行，字符本身不删除。"""
        self._control_lines.append(raw_line)
        return self

    # ------------------------------------------------------------------
    # 证据层：结构 / 字节
    # ------------------------------------------------------------------
    @property
    def pairs(self):
        """全部 ``(原始名, 原始值)`` 元组，含重复项，顺序即报文顺序。"""
        return tuple(self._pairs)

    def items(self):
        """同 :attr:`pairs`，以方法形式提供，避免与 ``dict.items`` 视图混淆。"""
        return tuple(self._pairs)

    def names(self):
        """全部原始名称（含重复项，保留各自拼写）。"""
        return tuple(name for name, _ in self._pairs)

    @property
    def raw_lines(self):
        """头部块每一行原文，包含被判定为无效的行。"""
        return tuple(self._raw_lines)

    @property
    def invalid_lines(self):
        """无法解析为头部的原始行（无冒号 / 非法字段名 / obs-fold / 仅空白行）。"""
        return tuple(self._invalid_lines)

    @property
    def trailing_lines(self):
        """头部终止符之后的行（响应侧即正文原文）。"""
        return tuple(self._trailing_lines)

    @property
    def control_char_lines(self):
        """含非法控制字符（NUL/DEL/其余 CTL）的行；字符原样保留，仅作异常信号。"""
        return tuple(self._control_lines)

    # ------------------------------------------------------------------
    # 查询层：大小写不敏感
    # ------------------------------------------------------------------
    def _match(self, name):
        key = str(name).lower()
        return [(n, v) for n, v in self._pairs if n.lower() == key]

    def get_all(self, name):
        """返回该名称的全部值（大小写不敏感、顺序保留、已 strip），无则空列表。"""
        return [value.strip() for _, value in self._match(name)]

    def get_all_raw(self, name):
        """返回该名称的全部 ``(原始名, 原始值)``，无则空列表。"""
        return list(self._match(name))

    def __getitem__(self, name):
        found = self._match(name)
        if not found:
            raise KeyError(name)
        return found[0][1].strip()

    def get(self, name, default=None):
        found = self._match(name)
        return found[0][1].strip() if found else default

    def __contains__(self, name):
        return bool(self._match(name))

    # ------------------------------------------------------------------
    # 唯一名视图：保持 dict 式的行为（迭代 / 长度 / 相等比较）
    # ------------------------------------------------------------------
    def __iter__(self):
        seen = set()
        for name, _ in self._pairs:
            key = name.lower()
            if key not in seen:
                seen.add(key)
                yield name

    def __len__(self):
        return len({name.lower() for name, _ in self._pairs})

    def _view(self):
        """内部视图：小写名 -> 全部值（strip 后，顺序保留）。供 __eq__ 用。"""
        view = {}
        for name, value in self._pairs:
            view.setdefault(name.lower(), []).append(value.strip())
        return view

    def to_dict(self):
        """导出为普通 dict：**小写名** -> 首个值（strip 后）。

        **有损**：重复项被折叠只留首个、原始拼写被丢弃、值两端的空白被去掉。
        仅供展示或与旧代码比较使用，取证场景请使用 :attr:`pairs` /
        :attr:`raw_lines` / :attr:`control_char_lines`。

        保证 ``len(to_dict()) == len(self)``（唯一名数量）。
        """
        result = {}
        for name, value in self._pairs:
            key = name.lower()
            if key not in result:
                result[key] = value.strip()
        return result

    def __eq__(self, other):
        """相等规则：

        * 与另一个 HeaderMap：``pairs``、``raw_lines``、``invalid_lines``、
          ``trailing_lines``、``control_char_lines`` 五层全等才相等（严格）。
        * 与 Mapping：两侧都按小写名归组为「名 -> [全部值]」，dict 侧必须给
          **单值**；重复头不会等于单值 dict（避免有损比较掩盖证据）。
        * 其他类型：返回 NotImplemented。
        """
        if isinstance(other, HeaderMap):
            return (
                self._pairs == other._pairs
                and self._raw_lines == other._raw_lines
                and self._invalid_lines == other._invalid_lines
                and self._trailing_lines == other._trailing_lines
                and self._control_lines == other._control_lines
            )
        if isinstance(other, Mapping):
            theirs = {}
            for key, value in other.items():
                theirs.setdefault(str(key).lower(), []).append(value)
            return self._view() == theirs
        return NotImplemented

    def __repr__(self):
        return (
            f"HeaderMap(pairs={len(self._pairs)}, "
            f"invalid={len(self._invalid_lines)}, "
            f"control={len(self._control_lines)}, "
            f"raw_lines={len(self._raw_lines)}, "
            f"trailing={len(self._trailing_lines)})"
        )


def duplicated_names(headers):
    """返回出现次数 >= 2 的头部名称及次数（保留首次出现的拼写）。"""
    counts = {}
    order = []
    for name, _ in headers.items():
        key = name.lower()
        if key not in counts:
            counts[key] = [name, 0]
            order.append(key)
        counts[key][1] += 1
    return [(counts[key][0], counts[key][1]) for key in order if counts[key][1] > 1]


def parse_request_line(raw_line):
    """严格解析请求行，返回 ``(method, request_target, http_version)``。

    RFC 9112 §3：``method SP request-target SP HTTP-version``，字段之间恰好
    一个空格。多空格、制表符、字段数不对都属于畸形报文，直接抛
    :class:`MalformedRequestLine`，不做归一化猜测——畸形本身即证据。
    """
    line = raw_line.splitlines()[0] if raw_line else ""
    parts = line.split(" ")

    if len(parts) != 3 or any(part == "" for part in parts):
        raise MalformedRequestLine(
            "非法请求行：期望 'method SP request-target SP HTTP-version' "
            f"三个单空格分隔字段，实际得到 {len(parts)} 段 {parts!r}；原文 {line!r}"
        )

    method, target, version = parts

    if not is_token(method):
        raise MalformedRequestLine(
            f"非法请求方法（含非 token 字符）：{method!r}；原文 {line!r}"
        )

    # RFC 9112 §2.3 要求 HTTP-name 大小写敏感、版本为 DIGIT "." DIGIT。
    # 这里只校验文本版本字符串：即使通过 HTTP/2.0，也不代表支持 HTTP/2
    # 二进制帧（本模块是文本请求行解析器）。
    if not _HTTP_VERSION_RE.fullmatch(version):
        raise MalformedRequestLine(
            f"非法 HTTP 版本：{version!r}"
            "（期望 HTTP/<DIGIT>.<DIGIT>，HTTP 部分大小写敏感）；"
            f"原文 {line!r}"
        )

    return method, target, version


def parse_header_block(lines):
    """解析头部块，返回 :class:`HeaderMap`。

    规则：
    * **真正的空行**（``""``）是头部终止符。它本身记入 ``raw_lines``，
      终止符之后的每一行进入 ``trailing_lines``，不因断点消失；
    * **仅含空格/Tab 的行**不是终止符，也不能静默吞掉：记入 ``invalid_lines``
      后继续解析后续行（RFC 9112 中这类行是请求走私的分歧点）；
    * ``name: value`` 且 name 是合法 token -> 登记为有效头部，名称与值原样保存；
      值中含 NUL/DEL 等非法控制字符时，**原样保留**并同时记入
      ``control_char_lines``；
    * 无冒号、名称含非法字符（含 ``Host : v`` 这种冒号前空格）、obs-fold 续行
      -> 记入 ``invalid_lines``，同时仍保留在 ``raw_lines`` 里。

    守恒式：``len(raw_lines) + len(trailing_lines)`` 恒等于传入行数。
    """
    headers = HeaderMap()
    terminated = False

    for raw_line in lines:
        if terminated:
            headers.add_trailing(raw_line)
            continue

        headers.add_raw_line(raw_line)

        if raw_line == "":
            # 真正的空行：头部结束。后续行进 trailing_lines。
            terminated = True
            continue

        # 仅空白行：不终止、不丢弃，记为异常后继续
        if not raw_line.strip():
            headers.add_invalid(raw_line)
            continue

        # obs-fold（RFC 9110 §5.2 已废弃的折行）：不并入上一条头的值，
        # 以免篡改证据，单独记录待后续阶段处理。
        if raw_line[:1] in (" ", "\t"):
            headers.add_invalid(raw_line)
            continue

        if ":" not in raw_line:
            headers.add_invalid(raw_line)
            continue

        raw_name, _, raw_value = raw_line.partition(":")
        if not is_token(raw_name):
            headers.add_invalid(raw_line)
            continue

        headers.add(raw_name, raw_value)

        # NUL(DEL) 等不属于 obs-text：字符保留，同时作为异常信号上报
        if find_control_chars(raw_value):
            headers.add_control_char_line(raw_line)

    return headers


# ---------------------------------------------------------------------------
# 阶段 2.2 §1：行记录层与编码层
# ---------------------------------------------------------------------------
def split_line_records(text):
    """把文本拆成 ``[(行内容, 行终止符), ...]``，行终止符原样保留。

    只按 CRLF / LF / CR 拆行（RFC 9112 的行概念），**不**沿用
    ``str.splitlines()`` 那套超集规则：后者还会在 ``\\x0b`` / ``\\x0c`` /
    ``\\x1c``-``\\x1e`` / ``\\x85`` / ``\\u2028`` / ``\\u2029`` 处断行，而这些
    字符在 latin-1 取证视图里是合法字节（``\\x85`` 属 obs-text），被当成换行
    就会凭空多切出行，属于篡改证据。

    记录层是 ``to_bytes()`` 的基础：``"".join(内容 + 终止符)`` 恒等于原文本。
    """
    records = []
    position = 0
    for match in _LINE_BREAK_RE.finditer(text):
        records.append((text[position:match.start()], match.group(1)))
        position = match.end()
    if position < len(text):
        records.append((text[position:], ""))
    return records


def records_to_text(records):
    """把 ``(行内容, 行终止符)`` 记录拼回文本（:func:`split_line_records` 的逆）。"""
    return "".join(content + terminator for content, terminator in records)


def _decode_payload(data, encoding):
    """按 encoding 解码字节，返回 ``(文本, has_bom, bom_bytes)``。

    UTF-8 BOM 在这里被剥掉并单独记录：留在文本里它会变成第一行开头的几个字符，
    在头部块里就伪装成字段名的一部分，产生假证据。剥离是无损的——原始 BOM 字节
    保存在 ``bom_bytes`` 中，``to_bytes()`` 会原样加回去。
    """
    bom_bytes = b""
    payload = data
    if data.startswith(UTF8_BOM):
        bom_bytes = UTF8_BOM
        payload = data[len(UTF8_BOM):]
    return payload.decode(encoding), bool(bom_bytes), bom_bytes


def _is_utf8_decodable(data):
    """data 能否按 UTF-8 严格解码（试解码不抛异常即为真）。"""
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _decode_body_bytes(body_bytes, encoding):
    """把正文字节按 encoding 解码，返回 ``(文本, 是否严格成功)``。

    正文不做语义处理（不解压、不解 URL 编码、不解析 JSON），只给出文本视图。
    严格解码失败时不抛异常也不丢字节：用 ``backslashreplace`` 保留非法字节的
    转义形式，并由调用方记一条警告。
    """
    try:
        return body_bytes.decode(encoding), True
    except UnicodeDecodeError:
        return body_bytes.decode(encoding, errors="backslashreplace"), False


# ---------------------------------------------------------------------------
# 阶段 2.2 §4：查询串拆分（RequestTarget）
# ---------------------------------------------------------------------------
def _unquote_pair(text, encoding):
    """单个片段的百分号解码，返回 ``(结果, 是否成功)``；失败时原样返回。"""
    try:
        return unquote(text, encoding=encoding, errors="strict"), True
    except (UnicodeDecodeError, UnicodeEncodeError, LookupError):
        return text, False


def split_query_pairs(query):
    """按 ``&`` 拆分查询串，返回 ``[(key, value, has_equal), ...]``。

    保持原始顺序、保留重复、不做解码；``;`` 不是分隔符（旧式 ``;`` 拆分属于
    改写证据，本模块不干）。空查询串（``?`` 后面什么都没有）返回空元组——
    "没有参数"和"有一个名为空字符串的参数"是两件事，不制造幽灵参数；而连续
    ``&&`` 造出的空段则如实保留（空段本身可能是伪造/走私痕迹）。
    """
    if query is None or query == "":
        return ()
    pairs = []
    for segment in query.split("&"):
        key, has_equal, value = segment.partition("=")
        pairs.append((key, value, bool(has_equal)))
    return tuple(pairs)


class RequestTarget:
    """request-target 的结构化证据视图（阶段 2.2 §4）。

    分工原则：``raw`` / ``path`` / ``query`` 全部**原样**保存，不做路径归一化
    （不合并 ``//``、不解析 ``%2e``、不折叠 ``..``），也不做百分号解码——解码
    属于"查询层"的事情，由 :meth:`decoded_query_pairs` 显式提供。

    ``query_pairs`` 的拆分规则刻意保守：

    * 只按 ``&`` 切。``;`` 在值里是合法字符，不当作分隔符；
    * 保留原始顺序；
    * 保留重复（``a=1&a=2`` 出两条，不合并）；
    * ``b``（无等号）-> ``("b", "", False)``；``c=``（空值）-> ``("c", "", True)``；
    * 连续 ``&&`` 之间的空段 -> ``("", "", False)``，**不丢弃**。
    """

    __slots__ = (
        "raw",
        "path",
        "query",
        "fragment",
        "scheme",
        "authority",
        "form",
        "query_pairs",
        "warnings",
    )

    def __init__(self, raw, path, query, fragment, scheme, authority, form,
                 query_pairs, warnings):
        self.raw = raw
        self.path = path
        self.query = query
        self.fragment = fragment
        self.scheme = scheme
        self.authority = authority
        self.form = form
        self.query_pairs = tuple(query_pairs)
        self.warnings = tuple(warnings)

    # ------------------------------------------------------------------
    # 证据层
    # ------------------------------------------------------------------
    def keys(self):
        """全部查询参数名（含重复项，原样、未解码）。"""
        return tuple(key for key, _, _ in self.query_pairs)

    def get_all(self, name):
        """取某参数名的全部值（区分大小写，保留顺序与重复），未解码。"""
        return [value for key, value, _ in self.query_pairs if key == name]

    # ------------------------------------------------------------------
    # 查询层：显式解码视图
    # ------------------------------------------------------------------
    def decoded_query_pairs(self, encoding="utf-8"):
        """返回百分号解码后的参数视图 ``[(key, value, has_equal, 解码成功?), ...]``。

        解码失败（非法转义 / 非法字节）时**原样返回**该片段并把标志置
        ``False``，不抛异常、不丢数据。默认按 UTF-8 解码，可用 ``encoding``
        覆盖。
        """
        decoded = []
        for key, value, has_equal in self.query_pairs:
            decoded_key, key_ok = _unquote_pair(key, encoding)
            decoded_value, value_ok = _unquote_pair(value, encoding)
            decoded.append((decoded_key, decoded_value, has_equal, key_ok and value_ok))
        return tuple(decoded)

    def anomalies(self):
        """查询串取证异常清单（供 main() 只打印有取证价值的内容）。"""
        found = []
        counts = {}
        for index, (key, value, has_equal) in enumerate(self.query_pairs, start=1):
            if key == "" and not has_equal:
                found.append(f"空段：第 {index} 段为空")
            elif not has_equal:
                found.append(f"无等号：第 {index} 段 {key!r}")
            else:
                counts[key] = counts.get(key, 0) + 1
            if "%" in key:
                found.append(f"百分号编码（未解码）：第 {index} 段名 {key!r}")
            if "%" in value:
                found.append(f"百分号编码（未解码）：第 {index} 段值 {value!r}")
        for key, count in counts.items():
            if count > 1:
                found.append(f"重复键：{key!r} 出现 {count} 次")
        if self.fragment is not None:
            found.append(f"fragment 不属于 query，单独保存: {self.fragment!r}")
        for warning in self.warnings:
            found.append(warning)
        return found

    def __eq__(self, other):
        if isinstance(other, RequestTarget):
            return (
                self.raw == other.raw
                and self.path == other.path
                and self.query == other.query
                and self.fragment == other.fragment
                and self.scheme == other.scheme
                and self.authority == other.authority
                and self.query_pairs == other.query_pairs
            )
        return NotImplemented

    def __repr__(self):
        return (
            f"RequestTarget(raw={self.raw!r}, path={self.path!r}, "
            f"query={self.query!r}, form={self.form!r}, "
            f"pairs={len(self.query_pairs)})"
        )


def parse_target(raw_target):
    """把 request-target 拆成 :class:`RequestTarget`。

    RFC 9112 §3.2 的形式全部识别：origin-form（``/p?q``）、absolute-form
    （``http://h/p?q``）、authority 形式（``//h/p``）、asterisk-form（``*``）。
    识别不了的（例如缺前导 ``/`` 的裸 ``host:port/a``）**不猜**：整段原样留在
    ``path`` 里，``form`` 记 ``"unknown"`` 并记警告——畸形本身是证据。
    """
    raw = raw_target
    warnings = []

    # 片段标识符不属于 query（RFC 3986 §4.2）：先切出去，再拆查询串
    before_fragment, has_fragment, fragment_value = raw.partition("#")
    fragment = fragment_value if has_fragment else None

    scheme = None
    authority = None
    form = None
    rest = before_fragment

    scheme_match = _SCHEME_AUTHORITY_RE.match(before_fragment)
    if scheme_match:
        scheme = scheme_match.group(1)
        authority = scheme_match.group(2)
        form = "absolute-form"
        rest = before_fragment[scheme_match.end():]
    elif before_fragment.startswith("//"):
        authority_end = len(before_fragment)
        for delimiter in ("/", "?"):
            index = before_fragment.find(delimiter, 2)
            if index != -1:
                authority_end = min(authority_end, index)
        authority = before_fragment[2:authority_end]
        form = "authority-form"
        rest = before_fragment[authority_end:]
    elif before_fragment == "*":
        form = "asterisk-form"
        rest = "*"
    elif before_fragment.startswith("/"):
        form = "origin-form"
        rest = before_fragment
    else:
        form = "unknown"
        rest = before_fragment
        warnings.append(
            f"无法识别的 request-target 形式，原样处理: {raw_target!r}"
        )

    path, has_query, query_value = rest.partition("?")
    query = query_value if has_query else None

    if path == "" and form in ("absolute-form", "authority-form"):
        # 绝对/authority 形式下空路径等价于 "/"（RFC 9112 §3.2.2），但这是
        # "解释"而非"证据"：path 仍留空字符串，只在警告里说明。
        warnings.append('absolute/authority 形式下路径为空（语义等价于 "/"）')

    return RequestTarget(
        raw=raw,
        path=path,
        query=query,
        fragment=fragment,
        scheme=scheme,
        authority=authority,
        form=form,
        query_pairs=split_query_pairs(query),
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# 阶段 2.2 §2：正文定界
# ---------------------------------------------------------------------------
# 正文定界结论（RFC 9112 §6 的四种 + 三种"拒绝猜测"的结论）
BODY_NONE = "none"
BODY_CONTENT_LENGTH = "content-length"
BODY_CHUNKED = "chunked"
BODY_CONFLICT = "conflict"
BODY_INVALID_CL = "invalid-cl"
BODY_INVALID_TE = "invalid-te"
BODY_CLOSE_DELIMITED = "close-delimited"
# 2.5.1 宽松正文模式（lenient_body=True）才可能出现的两种归类：
BODY_TRUNCATED = "truncated"        # 声明长度大于实际剩余，正文取实际部分
BODY_OPAQUE = "opaque"              # chunked 结构不可解析，按原始文本处理


class BodyEvidence:
    """正文取证结果：解析后的内容 + 原始字节 + 取证警告，三者并存。"""

    __slots__ = (
        "body",
        "body_bytes",
        "raw_bytes",
        "leftover_bytes",
        "kind",
        "warnings",
        "chunk_extensions",
        "trailers",
        "declared_length",
    )

    def __init__(self, *, body="", body_bytes=b"", raw_bytes=b"", leftover_bytes=b"",
                 kind=BODY_NONE, warnings=(), chunk_extensions=(), trailers=None,
                 declared_length=None):
        self.body = body
        self.body_bytes = body_bytes
        self.raw_bytes = raw_bytes
        self.leftover_bytes = leftover_bytes
        self.kind = kind
        self.warnings = tuple(warnings)
        self.chunk_extensions = tuple(chunk_extensions)
        self.trailers = trailers if trailers is not None else HeaderMap()
        self.declared_length = declared_length


def _collect_warning(warnings, tag):
    """去重追加一条取证警告（保留首次出现顺序）。"""
    if tag not in warnings:
        warnings.append(tag)


def _split_transfer_encoding(headers):
    """把全部 Transfer-Encoding 头按出现顺序展开成令牌列表。

    RFC 9112 §6.1：多个 Transfer-Encoding 头等价于按顺序拼接的列表。这里逐项
    展开并去空白，令牌参数（``gzip;q=1``）原样保留，只在判断「末项是否为
    chunked」时忽略参数。
    """
    tokens = []
    for value in headers.get_all("Transfer-Encoding"):
        for token in value.split(","):
            token = token.strip()
            if token:
                tokens.append(token)
    return tokens


def _token_without_parameters(token):
    """取令牌名（去掉 ``;`` 之后的参数）并小写。"""
    return token.split(";", 1)[0].strip().lower()


def _parse_chunked_body(raw_bytes, base_line, *, lenient=False):
    """按 RFC 9112 §7.1 解析 chunked 正文。

    返回 ``(块拼接后的字节, 扩展列表, trailer HeaderMap, 末块之后的剩余字节)``。

    严格程度刻意拉满：块大小行与块数据后面都必须紧跟 CRLF，块数据长度必须与
    声明的块大小一致，任何不符都抛 :class:`MalformedBody` 并给出报文内行号——
    真实世界里 chunksize 写错、少写 CRLF 正是解析器差异被利用的地方，静默容错
    等于把证据洗掉。

    ``lenient=True``（2.5.1，仅适配层显式开启）放宽**一处**：块大小行接受裸
    ``\n`` 作终止符。块数据本身仍要求 CRLF、块长度仍必须严格相符——放宽到
    那一步就叫重写报文了。其余失败由 :func:`resolve_body` 降级成 ``opaque``。
    """
    position = 0
    line_number = base_line
    body = bytearray()
    extensions = []
    trailers = HeaderMap()

    while True:
        crlf_at = raw_bytes.find(b"\r\n", position)
        lf_at = raw_bytes.find(b"\n", position)
        if lf_at != -1 and (crlf_at == -1 or lf_at < crlf_at):
            # 裸 LF 先到：块大小行以 LF 结尾（真实抓包里被工具改写过）
            if not lenient:
                raise MalformedBody(
                    f"chunked 正文（第 {line_number} 行）：块大小行缺少 CRLF 终止符"
                )
            end_of_line = lf_at
            terminator_length = 1
        elif crlf_at != -1:
            end_of_line = crlf_at
            terminator_length = 2
        else:
            raise MalformedBody(
                f"chunked 正文（第 {line_number} 行）：块大小行缺少行终止符"
            )
        size_line = raw_bytes[position:end_of_line]
        line_number += 1
        position = end_of_line + terminator_length

        size_token, _, extension = size_line.partition(b";")
        size_token = size_token.strip()
        if not size_token or not all(chr(byte) in _HEX_DIGITS for byte in size_token):
            raise MalformedBody(
                f"chunked 正文（第 {line_number} 行）：非法块大小 {size_line!r}"
            )
        if extension:
            extensions.append(extension.decode(DEFAULT_ENCODING))

        size = int(size_token, 16)

        if size == 0:
            # 末块：后面是可选的 trailer 头，直到一个空行。trailer 单独收集，
            # 不并进 headers——它们是"尾随"的，语义与头部不同。
            while True:
                trailer_end = raw_bytes.find(b"\r\n", position)
                if trailer_end < 0:
                    raise MalformedBody(
                        f"chunked 正文（第 {line_number} 行）：trailer 段缺少 CRLF 终止符"
                    )
                trailer_line = raw_bytes[position:trailer_end]
                line_number += 1
                position = trailer_end + 2
                if trailer_line == b"":
                    break
                text = trailer_line.decode(DEFAULT_ENCODING)
                name, separator, value = text.partition(":")
                if separator and is_token(name):
                    trailers.add(name, value)
                else:
                    trailers.add_invalid(text)
            return bytes(body), tuple(extensions), trailers, raw_bytes[position:]

        remaining = len(raw_bytes) - position
        if size + 2 > remaining:
            raise MalformedBody(
                f"chunked 正文（第 {line_number} 行）：块声明 {size} 字节，"
                f"实际只剩 {remaining} 字节"
            )

        chunk = raw_bytes[position:position + size]
        position += size
        if raw_bytes[position:position + 2] != b"\r\n":
            raise MalformedBody(
                f"chunked 正文（第 {line_number} 行）：块数据之后缺少 CRLF"
            )
        position += 2
        body += chunk
        line_number += chunk.count(b"\r\n")


def resolve_body(headers, raw_body_bytes, *, encoding, base_line, kind,
                 lenient=False):
    """按 RFC 9112 §6 的优先级判定并取出正文，返回 :class:`BodyEvidence`。

    判定顺序（先取证、不猜）：

    1. ``Transfer-Encoding`` 与 ``Content-Length`` **同时出现** -> ``conflict``，
       记 ``te-cl-conflict``，正文留空。请求走私的核心分歧点就在这里，猜哪一个
       为准等于替攻击者做决定。
    2. 只有 ``Transfer-Encoding``：末项是 ``chunked`` 就按块解析；末项不是
       ``chunked`` 时，请求侧记 ``invalid-te``（RFC 9112 §6.3 要求 400），
       响应侧按 ``close-delimited`` 取到段末。
    3. 只有 ``Content-Length``：多个值不一致 -> ``conflict`` + ``cl-mismatch``；
       多个值一致 -> 按该值取 + ``cl-duplicate``；非十进制或负数 -> ``invalid-cl``；
       声明长度超过实际字节 -> 抛 :class:`MalformedBody`。
    4. 两者都没有 -> ``none``，正文留空，**不吞后续行**（原始字节仍在
       ``raw_bytes`` 里）。
    """
    warnings = []
    transfer_tokens = _split_transfer_encoding(headers)
    content_lengths = headers.get_all("Content-Length")

    if transfer_tokens and content_lengths:
        _collect_warning(
            warnings,
            f"te-cl-conflict: Transfer-Encoding={transfer_tokens!r} 与 "
            f"Content-Length={content_lengths!r} 并存",
        )
        if not lenient:
            return BodyEvidence(
                kind=BODY_CONFLICT,
                warnings=warnings,
                raw_bytes=raw_body_bytes,
                chunk_extensions=transfer_tokens,
            )
        # 裁决 2.5.3-E2：宽松模式按 RFC 9112 §6.3 —— TE 存在就只按 TE 语义走，
        # CL 一律忽略，只保留上面那条 te-cl-conflict 警告。宽松只放宽"不符就崩"，
        # 不放宽"谁优先"。

    if transfer_tokens:
        last_token = _token_without_parameters(transfer_tokens[-1])
        if last_token != "chunked":
            if kind == "request":
                _collect_warning(
                    warnings,
                    f"te-not-chunked: 请求的 Transfer-Encoding 末项为 "
                    f"{transfer_tokens[-1]!r}（RFC 9112 §6.3 视为错误，正文不定界）",
                )
                return BodyEvidence(
                    kind=BODY_INVALID_TE,
                    warnings=warnings,
                    raw_bytes=raw_body_bytes,
                )
            _collect_warning(
                warnings,
                f"close-delimited: 响应的 Transfer-Encoding 末项为 "
                f"{transfer_tokens[-1]!r}，正文以段末为界（离线取证，不猜连接何时关闭）",
            )
            text, strict = _decode_body_bytes(raw_body_bytes, encoding)
            if not strict:
                _collect_warning(warnings, "body-decode-error: 正文无法按声明编码严格解码")
            return BodyEvidence(
                body=text,
                body_bytes=raw_body_bytes,
                raw_bytes=raw_body_bytes,
                kind=BODY_CLOSE_DELIMITED,
                warnings=warnings,
            )

        try:
            body_bytes, extensions, trailers, leftover = _parse_chunked_body(
                raw_body_bytes, base_line, lenient=lenient
            )
        except MalformedBody as exc:
            if not lenient:
                raise
            # 宽松模式：chunked 结构不可解析（典型：curl -v 已解码正文但头仍留 TE）
            # 头一个字节不动，只把正文归类改成 opaque 并留痕。
            text, strict = _decode_body_bytes(raw_body_bytes, encoding)
            if not strict:
                _collect_warning(warnings, "body-decode-error: 正文无法按声明编码严格解码")
            _collect_warning(
                warnings,
                f"chunked-unparsable: 按原始文本处理（{exc}）",
            )
            return BodyEvidence(
                body=text,
                body_bytes=raw_body_bytes,
                raw_bytes=raw_body_bytes,
                kind=BODY_OPAQUE,
                warnings=warnings,
            )
        text, strict = _decode_body_bytes(body_bytes, encoding)
        if not strict:
            _collect_warning(warnings, "body-decode-error: 正文无法按声明编码严格解码")
        if leftover:
            _collect_warning(
                warnings,
                f"chunked-leftover: 末块之后还有 {len(leftover)} 字节未被块定界覆盖",
            )
        return BodyEvidence(
            body=text,
            body_bytes=body_bytes,
            raw_bytes=raw_body_bytes,
            leftover_bytes=leftover,
            kind=BODY_CHUNKED,
            warnings=warnings,
            chunk_extensions=extensions,
            trailers=trailers,
            declared_length=len(body_bytes),
        )

    if content_lengths:
        declared = []
        for value in content_lengths:
            if not _DECIMAL_RE.fullmatch(value):
                headers.add_invalid(f"Content-Length: {value}")
                _collect_warning(
                    warnings,
                    f"invalid-content-length: Content-Length 不是十进制数字 {value!r}",
                )
                return BodyEvidence(
                    kind=BODY_INVALID_CL,
                    warnings=warnings,
                    raw_bytes=raw_body_bytes,
                )
            declared.append(int(value))

        if len(set(declared)) > 1:
            _collect_warning(
                warnings,
                f"cl-mismatch: 多个 Content-Length 值不一致 {declared!r}",
            )
            return BodyEvidence(
                kind=BODY_CONFLICT,
                warnings=warnings,
                raw_bytes=raw_body_bytes,
            )

        length = declared[0]
        if len(declared) > 1:
            _collect_warning(
                warnings,
                f"cl-duplicate: 多个 Content-Length 值相同 {length}（仅提示，不算冲突）",
            )

        if length > len(raw_body_bytes):
            if not lenient:
                raise MalformedBody(
                    f"Content-Length 声明 {length} 字节，实际只剩 "
                    f"{len(raw_body_bytes)} 字节（正文起始于第 {base_line} 行）；"
                    f"不静默截断"
                )
            # 宽松模式：常见于 HEAD 响应、curl 未落盘正文、HAR 无 content.text。
            # 声明值原样保留（它是证据），正文取实际剩余并标记 truncated。
            actual = len(raw_body_bytes)
            text, strict = _decode_body_bytes(raw_body_bytes, encoding)
            if not strict:
                _collect_warning(warnings, "body-decode-error: 正文无法按声明编码严格解码")
            _collect_warning(
                warnings,
                f"body-truncated: 声明 {length} 实际 {actual}"
                f"（第 {base_line} 行起，声明值原样保留）",
            )
            return BodyEvidence(
                body=text,
                body_bytes=raw_body_bytes,
                raw_bytes=raw_body_bytes,
                kind=BODY_TRUNCATED,
                warnings=warnings,
                declared_length=length,
            )

        body_bytes = raw_body_bytes[:length]
        text, strict = _decode_body_bytes(body_bytes, encoding)
        if not strict:
            _collect_warning(warnings, "body-decode-error: 正文无法按声明编码严格解码")
        leftover = raw_body_bytes[length:]
        if leftover:
            _collect_warning(
                warnings,
                f"cl-leftover: Content-Length 之后还有 {len(leftover)} 字节未被正文覆盖",
            )
        return BodyEvidence(
            body=text,
            body_bytes=body_bytes,
            raw_bytes=raw_body_bytes,
            leftover_bytes=leftover,
            kind=BODY_CONTENT_LENGTH,
            warnings=warnings,
            declared_length=length,
        )

    return BodyEvidence(kind=BODY_NONE, raw_bytes=raw_body_bytes)


# ---------------------------------------------------------------------------
# 阶段 2.2 §1/§2：单个报文
# ---------------------------------------------------------------------------
class HttpMessage:
    """单个 HTTP 报文（请求或响应）：起始行 + 头部块 + 正文。

    证据分四层，越往下越原始：

    * ``body`` / ``body_kind`` / ``body_bytes``：正文视图与定界结论；
    * ``headers``：:class:`HeaderMap`，行内容级证据；
    * ``line_records``：``[(行内容, 行终止符), ...]``，含前导空行、起始行、头部
      行、终止符与正文行，**保留原始 CRLF/LF**；
    * ``data``：本报文的原始字节，用来交叉验证 :meth:`to_bytes` 是否无损。
    """

    def __init__(self, *, kind, start_line, start_record, header_records,
                 tail_records, leading_records, headers, encoding=DEFAULT_ENCODING,
                 is_utf8=True, has_bom=False, lenient_body=False):
        self.kind = kind                    # "request" / "response"
        self.start_line = start_line
        self.start_record = start_record
        self.leading_records = tuple(leading_records)
        self.header_records = tuple(header_records)
        self.tail_records = tuple(tail_records)
        self.headers = headers
        self.encoding = encoding
        self.is_utf8 = is_utf8
        self.has_bom = has_bom

        # 起始行字段（另一侧的字段保持 None）
        self.method = None
        self.version = None
        self.target = None
        self.status_code = None
        self.status_message = None

        # 正文
        self.body = ""
        self.body_bytes = b""
        self.body_kind = BODY_NONE
        self.raw_body_bytes = b""
        self.leftover_bytes = b""
        self.chunk_extensions = ()
        self.trailers = HeaderMap()
        self.warnings = []
        self.data = b""
        # 2.5.1：宽松正文模式（默认关；只有适配层 load_exchange 会打开）
        self._lenient_body = lenient_body

    # ------------------------------------------------------------------
    # 证据层
    # ------------------------------------------------------------------
    @property
    def line_records(self):
        """本报文全部「行内容 + 原始终止符」，拼起来即原始字节。"""
        return (
            self.leading_records
            + (self.start_record,)
            + self.header_records
            + self.tail_records
        )

    def _interpret_start_line(self):
        """按报文方向解释起始行：请求走严格请求行校验，响应走状态行校验。"""
        if self.kind == "request":
            self.method, raw_target, self.version = parse_request_line(self.start_line)
            self.target = parse_target(raw_target)
            return

        status_line = self.start_line.strip()
        status_parts = status_line.split(" ", 2)
        try:
            self.status_code = int(status_parts[1])
        except (IndexError, ValueError) as exc:
            raise HttpParseError(f"非法响应状态行：{status_line!r}") from exc
        self.status_message = status_parts[2] if len(status_parts) > 2 else ""
        self.version = status_parts[0]

    def _collect_body(self):
        """按 RFC 9112 §6 取出正文（原始尾部字节在 line_records 里逐字保留）。"""
        tail_text = records_to_text(self.tail_records)
        self.raw_body_bytes = tail_text.encode(self.encoding, errors="surrogateescape")
        # 正文起始行号 = 前导行数 + 起始行 1 行 + 头部行数（含终止符）+ 1
        base_line = len(self.leading_records) + 1 + len(self.header_records) + 1
        evidence = resolve_body(
            self.headers,
            self.raw_body_bytes,
            encoding=self.encoding,
            base_line=base_line,
            kind=self.kind,
            lenient=self._lenient_body,
        )
        self.body = evidence.body
        self.body_bytes = evidence.body_bytes
        self.body_kind = evidence.kind
        self.chunk_extensions = evidence.chunk_extensions
        self.trailers = evidence.trailers
        self.leftover_bytes = evidence.leftover_bytes
        for warning in evidence.warnings:
            self.warnings.append(warning)

    # ------------------------------------------------------------------
    # 字节还原
    # ------------------------------------------------------------------
    def to_bytes(self):
        """按 ``encoding`` 把本报文回写为字节，用于验证「不丢字节」。

        由行记录逐段拼回（前导空行 + 起始行 + 头部行 + 终止符 + 正文原始行），
        不依赖任何被 strip / 归一化过的字段；对合法输入恒等于 ``self.data``。
        """
        text = records_to_text(self.line_records)
        return text.encode(self.encoding, errors="surrogateescape")

    def to_dict(self):
        """导出为可 JSON 序列化的 dict（展示用；正文是文本视图，另有长度）。"""
        result = {
            "kind": self.kind,
            "start_line": self.start_line,
            "version": self.version,
            "encoding": self.encoding,
            "is_utf8": self.is_utf8,
            "has_bom": self.has_bom,
            "headers": self.headers.to_dict(),
            "header_pairs": [list(pair) for pair in self.headers.pairs],
            "invalid_lines": list(self.headers.invalid_lines),
            "body_kind": self.body_kind,
            "body": self.body,
            "body_length": len(self.body_bytes),
            "raw_body_length": len(self.raw_body_bytes),
            "leftover_length": len(self.leftover_bytes),
            "warnings": list(self.warnings),
        }
        if self.kind == "request":
            result["method"] = self.method
            result["target"] = None if self.target is None else self.target.raw
            result["request_target"] = None if self.target is None else {
                "path": self.target.path,
                "query": self.target.query,
                "fragment": self.target.fragment,
                "form": self.target.form,
                "scheme": self.target.scheme,
                "authority": self.target.authority,
                "query_pairs": [list(pair) for pair in self.target.query_pairs],
            }
        else:
            result["status_code"] = self.status_code
            result["status_message"] = self.status_message
        if self.chunk_extensions:
            result["chunk_extensions"] = list(self.chunk_extensions)
        if len(self.trailers.pairs) or self.trailers.invalid_lines:
            result["trailers"] = self.trailers.to_dict()
            result["trailer_pairs"] = [list(pair) for pair in self.trailers.pairs]
        return result

    def __repr__(self):
        return (
            f"HttpMessage(kind={self.kind!r}, start_line={self.start_line!r}, "
            f"body_kind={self.body_kind!r}, body_length={len(self.body_bytes)})"
        )


# ---------------------------------------------------------------------------
# 阶段 2.2 §3：多事务
# ---------------------------------------------------------------------------
class Transaction:
    """一次「请求 / 响应」配对（任一可为 ``None``）。"""

    __slots__ = ("index", "request", "response")

    def __init__(self, index, request=None, response=None):
        self.index = index
        self.request = request
        self.response = response

    @property
    def parts(self):
        """本事务实际出现的报文方向（固定顺序列出）。"""
        return tuple(
            kind
            for kind, message in (("request", self.request), ("response", self.response))
            if message is not None
        )

    def to_dict(self):
        return {
            "index": self.index,
            "request": None if self.request is None else self.request.to_dict(),
            "response": None if self.response is None else self.response.to_dict(),
        }

    def __repr__(self):
        return f"Transaction(index={self.index}, parts={self.parts})"


def _build_message(kind, segment_records, *, encoding, is_utf8, has_bom,
                   lenient_body=False):
    """从一段行记录构造 :class:`HttpMessage`（前导空行单独保存，不丢）。"""
    leading = []
    position = 0
    while (
        position < len(segment_records)
        and not segment_records[position][0].strip()
    ):
        leading.append(segment_records[position])
        position += 1

    if position >= len(segment_records):
        raise HttpParseError(
            f"{'REQUEST' if kind == 'request' else 'RESPONSE'} 部分为空，找不到起始行"
        )

    start_record = segment_records[position]
    rest = segment_records[position + 1:]

    # 终止符的位置必须与 parse_header_block 的判定一致：只有真正的空行才算终止
    # （仅空白行、obs-fold 都不算），否则正文起点会与证据层错位。
    terminated_at = None
    for index, (content, _) in enumerate(rest):
        if content == "":
            terminated_at = index
            break
    if terminated_at is None:
        header_records = rest
        tail_records = []
    else:
        header_records = rest[:terminated_at + 1]
        tail_records = rest[terminated_at + 1:]

    headers = parse_header_block([content for content, _ in rest])

    message = HttpMessage(
        kind=kind,
        start_line=start_record[0],
        start_record=start_record,
        header_records=header_records,
        tail_records=tail_records,
        leading_records=leading,
        headers=headers,
        encoding=encoding,
        is_utf8=is_utf8,
        has_bom=has_bom,
        lenient_body=lenient_body,
    )
    message._interpret_start_line()
    message.data = records_to_text(message.line_records).encode(
        encoding, errors="surrogateescape"
    )
    message._collect_body()
    return message


def _segment_document(records):
    """按标记把文档行记录切段，返回 ``(前导记录, [(方向, 标记记录, 段记录), ...])``。"""
    preamble = []
    segments = []
    current = None

    for record in records:
        content = record[0]
        if content == REQUEST_MARKER:
            current = ("request", record, [])
            segments.append(current)
            continue
        if content == RESPONSE_MARKER:
            current = ("response", record, [])
            segments.append(current)
            continue
        if current is None:
            preamble.append(record)
        else:
            current[2].append(record)

    return preamble, segments


class HttpExchange(dict):
    """一份文档的解析结果：兼容 2.1.1 的 8 键 dict + 2.2 的新证据视图。

    继承 ``dict`` 是刻意的：2.1.1 的调用方（以及那 77 条旧用例）拿到的必须还是
    一个 ``dict``，且键集合恰好是那 8 个。2.2 的新能力全部挂在属性上
    （``.request`` / ``.response`` / ``.transactions`` / ``.encoding`` /
    ``.to_bytes()``），键集合一个都不加，旧断言因此逐字不变。

    ``exchange["path"]`` 保持 2.1.1 语义：**原始 request-target**（含查询串、
    含 ``http://`` 前缀）。要结构化视图请用 ``exchange.request.target``——两者
    刻意不同：前者是兼容契约，后者是取证视图。
    """

    def __init__(self, *, request, response, transactions, preamble_records,
                 segment_records, encoding, is_utf8, has_bom, bom_bytes, data,
                 warnings):
        super().__init__()
        self.request = request
        self.response = response
        self.transactions = list(transactions)
        self.preamble_lines = tuple(content for content, _ in preamble_records)
        self.encoding = encoding
        self.is_utf8 = is_utf8
        self.has_bom = has_bom
        self.bom_bytes = bom_bytes
        self.data = data
        self.warnings = list(warnings)
        self._preamble_records = tuple(preamble_records)
        self._segment_records = tuple(segment_records)

        self["method"] = None if request is None else request.method
        self["path"] = None if request is None else request.target.raw
        self["version"] = None if request is None else request.version
        self["raw_request_line"] = None if request is None else request.start_line
        self["request_headers"] = HeaderMap() if request is None else request.headers
        self["status_code"] = None if response is None else response.status_code
        self["status_message"] = "" if response is None else response.status_message
        self["response_headers"] = HeaderMap() if response is None else response.headers

    # ------------------------------------------------------------------
    # 字节还原
    # ------------------------------------------------------------------
    def to_bytes(self):
        """把整份文档按 ``encoding`` 回写为字节（含 BOM 字节与标记行）。"""
        records = list(self._preamble_records)
        for _, marker_record, segment in self._segment_records:
            records.append(marker_record)
            records.extend(segment)
        text = records_to_text(records)
        return self.bom_bytes + text.encode(self.encoding, errors="surrogateescape")

    def to_dict(self):
        """完整视图（可 JSON 序列化）：8 个兼容字段 + 2.2 证据字段。"""
        return {
            "method": self["method"],
            "path": self["path"],
            "version": self["version"],
            "raw_request_line": self["raw_request_line"],
            "request_headers": self["request_headers"].to_dict(),
            "status_code": self["status_code"],
            "status_message": self["status_message"],
            "response_headers": self["response_headers"].to_dict(),
            "encoding": self.encoding,
            "is_utf8": self.is_utf8,
            "has_bom": self.has_bom,
            "preamble_lines": list(self.preamble_lines),
            "warnings": list(self.warnings),
            "transactions": [transaction.to_dict() for transaction in self.transactions],
        }

    def __repr__(self):
        return (
            f"HttpExchange(transactions={len(self.transactions)}, "
            f"encoding={self.encoding!r}, is_utf8={self.is_utf8}, "
            f"has_bom={self.has_bom})"
        )


def _document_warnings(request, response, preamble_records):
    """文档级取证警告：标记前的垃圾行、请求/响应缺失等。"""
    warnings = []
    if preamble_records:
        _collect_warning(
            warnings,
            f"preamble-lines: 首个标记之前有 {len(preamble_records)} 行不属于任何报文",
        )
    if request is None:
        _collect_warning(warnings, "missing-request: 文档中没有可解析的请求")
    if response is None:
        _collect_warning(warnings, "missing-response: 文档中没有可解析的响应")
    return warnings


def _suppress_head_body_warnings(transactions):
    """HEAD 响应的 ``body-truncated`` 警告不是异常：撤掉它，保留正文归类与声明值。"""
    for transaction in transactions:
        request = transaction.request
        response = transaction.response
        if request is None or response is None:
            continue
        if request.method != "HEAD" or response.body_kind != BODY_TRUNCATED:
            continue
        response.warnings[:] = [
            warning for warning in response.warnings
            if not warning.startswith("body-truncated")
        ]


def _parse_document(data, *, encoding, strict_markers, lenient_body=False):
    """把一份文档的字节解析成 :class:`HttpExchange`（内部实现）。"""
    text, has_bom, bom_bytes = _decode_payload(data, encoding)
    is_utf8 = _is_utf8_decodable(data[len(bom_bytes):])
    records = split_line_records(text)
    preamble, segments = _segment_document(records)

    kinds = [kind for kind, _, _ in segments]
    if strict_markers:
        for kind, marker in (("request", REQUEST_MARKER), ("response", RESPONSE_MARKER)):
            if kind not in kinds:
                raise HttpParseError(
                    f"HTTP 文件缺少 {kind.upper()} 标记：未找到 {marker!r}"
                )

    transactions = []
    current = None
    for kind, _, segment in segments:
        message = _build_message(
            kind, segment, encoding=encoding, is_utf8=is_utf8, has_bom=has_bom,
            lenient_body=lenient_body,
        )
        if kind == "request":
            # 每个 REQUEST 标记开一个新事务：连续两个 REQUEST 时，后一个就是新
            # 事务的请求，前一个事务的 response 保持 None。
            current = Transaction(index=len(transactions))
            current.request = message
            transactions.append(current)
        else:
            if current is None or current.response is not None:
                current = Transaction(index=len(transactions))
                transactions.append(current)
            current.response = message

    first_request = next(
        (
            transaction.request
            for transaction in transactions
            if transaction.request is not None
        ),
        None,
    )
    first_response = next(
        (
            transaction.response
            for transaction in transactions
            if transaction.response is not None
        ),
        None,
    )

    # D13（2.5.2）：HEAD 请求的响应恒无正文（RFC 9110 §9.3.2），
    # Content-Length 表示"同一 URL 用 GET 会取回多少字节"，不是"必须有正文"。
    # 这一条在解析层判定（拿到请求方法之后），四种格式一律适用。
    _suppress_head_body_warnings(transactions)

    return HttpExchange(
        request=first_request,
        response=first_response,
        transactions=transactions,
        preamble_records=preamble,
        segment_records=segments,
        encoding=encoding,
        is_utf8=is_utf8,
        has_bom=has_bom,
        bom_bytes=bom_bytes,
        data=data,
        warnings=_document_warnings(first_request, first_response, preamble),
    )


def parse_http_bytes(data, *, encoding=DEFAULT_ENCODING, strict_markers=True,
                     lenient_body=False):
    """解析内存里的报文文档字节，返回 :class:`HttpExchange`。

    默认 ``encoding="latin-1"``：单字节双向保真，任何字节都能解析，且
    ``to_bytes()`` 能逐字节还原——这是取证默认。需要按其它编码解释时显式传入；
    非 latin-1 编码下「解码-回写」不一定无损，``is_utf8`` 字段会告诉你这份数据
    能否按 UTF-8 严格解码。

    ``strict_markers=True``（默认）保持 2.1.1 契约：文档里必须同时出现
    ``REQUEST`` 与 ``RESPONSE`` 标记，否则抛 :class:`HttpParseError`。只做宽松
    取证分析请用 :func:`parse_http_transactions`。

    ``lenient_body=False``（默认）保持 2.2 的严格定界：声明与实际不符一律抛
    :class:`MalformedBody`。真实抓包经常"没有正文"（HEAD 响应、``curl`` 未落盘
    正文、HAR 的 302 无 content.text），适配层因此显式传 ``lenient_body=True``，
    降级为三种留痕形态：

    * ``Content-Length`` 大于实际剩余 -> ``body_kind="truncated"``，正文取实际
      剩余，``warnings`` 记 ``body-truncated: 声明 N 实际 M``；
    * ``Transfer-Encoding: chunked`` 但正文不是合法块结构 ->
      ``body_kind="opaque"``，正文按原始文本整体保留，``warnings`` 记
      ``chunked-unparsable``；
    * chunked 块大小行接受裸 ``\n``（块数据仍必须 CRLF、块长度仍必须相符）。

    **头部一个字节都不改**：``Content-Length`` / ``Transfer-Encoding`` 是证据，
    宽松模式只改正文归类与警告，绝不修正、绝不补写。
    """
    if isinstance(data, str):
        raise TypeError(
            "parse_http_bytes 只接受 bytes；文本请用 parse_http_transactions"
        )
    return _parse_document(
        bytes(data),
        encoding=encoding,
        strict_markers=strict_markers,
        lenient_body=lenient_body,
    )


def parse_http_transactions(document, *, encoding=DEFAULT_ENCODING):
    """按标记出现顺序切分报文，返回 ``list[Transaction]``（阶段 2.2 §3）。

    不假设请求/响应交替：响应可以先于请求出现，也可以连着出现两个请求。规则只有
    两条——每个 ``REQUEST`` 标记开一个新事务；``RESPONSE`` 挂到最近一个还没有
    响应的事务上，否则自己开一个新事务。标记之前的行收进
    ``HttpExchange.preamble_lines``，不报错。

    参数可以是 ``str`` 或 ``bytes``；传 ``bytes`` 时按 ``encoding`` 解码。
    """
    if isinstance(document, (bytes, bytearray)):
        data = bytes(document)
    elif isinstance(document, str):
        data = document.encode(encoding, errors="surrogateescape")
    else:
        raise TypeError("parse_http_transactions 只接受 str 或 bytes")

    exchange = _parse_document(data, encoding=encoding, strict_markers=False)
    return exchange.transactions


def parse_http_file(file_path, *, encoding=None):
    """读取并解析 HTTP 样本文件，返回 :class:`HttpExchange`。

    阶段 2.2 起改为**二进制读取**（``file_path.read_bytes()``），不再用文本模式
    打开，因此不会再出现"读文件阶段就丢字节"的问题。

    ``encoding=None``（默认）保持 2.1.1 的兼容契约：按 UTF-8 严格解码，非 UTF-8
    文件抛 :class:`UnicodeDecodeError`。取证场景请显式传 ``encoding="latin-1"``
    （或直接用 :func:`parse_http_bytes`）：任意字节都能解析，且 ``to_bytes()``
    逐字节还原。

    仍然只接受 ``Path``：传 ``str`` 会因缺少 ``read_bytes`` 抛 ``AttributeError``
    （2.1.1 既有契约，本阶段未改动）。
    """
    raw = file_path.read_bytes()
    if encoding is None:
        # 先按 UTF-8 严格解码一次：失败时让 UnicodeDecodeError 原样抛出，
        # 保持 2.1.1 的既有契约（调用方靠它区分"这份文件根本不是 UTF-8 文本"）。
        raw.decode("utf-8")
        return _parse_document(raw, encoding="utf-8", strict_markers=True)
    return parse_http_bytes(raw, encoding=encoding, strict_markers=True)


# ---------------------------------------------------------------------------
# 输出层
# ---------------------------------------------------------------------------
def _print_evidence(label, headers):
    """仅在存在重复头、无效行或控制字符行时打印原始证据段。"""
    duplicates = duplicated_names(headers)
    has_anomaly = duplicates or headers.invalid_lines or headers.control_char_lines

    if not has_anomaly:
        return

    print(f"\n[RAW EVIDENCE: {label}]")

    for name, count in duplicates:
        print(f"  {name}: 出现 {count} 次 -> {headers.get_all(name)}")

    for line in headers.invalid_lines:
        print(f"  [invalid] {line!r}")

    for line in headers.control_char_lines:
        print(f"  [control-char] {line!r}")


def _print_encoding_evidence(exchange):
    """编码取证段：只在编码异常（非 UTF-8 / 带 BOM）时打印。"""
    if exchange.is_utf8 and not exchange.has_bom:
        return
    print("\n[ENCODING]")
    print("Encoding:", exchange.encoding)
    print("Is UTF-8:", exchange.is_utf8)
    print("Has BOM:", exchange.has_bom)


def _print_target_evidence(exchange):
    """请求目标取证段：非 origin-form 或查询串有异常时才打印。

    与 :func:`_print_evidence` 同一原则——正常报文不增加任何输出，样本文件的
    2.1.1 输出因此逐字不变。
    """
    request = exchange.request
    if request is None or request.target is None:
        return
    target = request.target

    if target.form != "origin-form":
        print("\n[REQUEST TARGET]")
        print("Form:", target.form)
        if target.scheme is not None:
            print("Scheme:", target.scheme)
        if target.authority is not None:
            print("Authority:", target.authority)
        print("Raw Target:", target.raw)
        print("Path (无查询串):", target.path)

    anomalies = target.anomalies()
    if not anomalies:
        return
    print("\n[QUERY EVIDENCE]")
    print("Query (原文):", target.query)
    for key, value, has_equal in target.query_pairs:
        print(f"  [pair] key={key!r} value={value!r} has_equal={has_equal}")
    for line in anomalies:
        print(f"  [query] {line}")


def _print_body_evidence(label, message):
    """正文取证段：只在存在正文或定界异常时打印。"""
    if message is None:
        return
    if message.body_kind == BODY_NONE and not message.body_bytes:
        return
    print(f"\n[BODY: {label}]")
    print("Body Kind:", message.body_kind)
    print("Body Length:", len(message.body_bytes))
    if message.leftover_bytes:
        print("Leftover Length:", len(message.leftover_bytes))
    if message.chunk_extensions:
        print("Chunk Extensions:", list(message.chunk_extensions))
    if len(message.trailers.pairs):
        print("Trailers:", message.trailers.to_dict())
    for warning in message.warnings:
        print(f"  [body] {warning}")
    if message.body:
        preview = message.body if len(message.body) <= 200 else message.body[:200] + "..."
        print("Body (原文前 200 字符):", preview)


def main():
    result = parse_http_file(SAMPLE_FILE)

    print("========== CyberMate HTTP Parser ==========")

    print("\n[REQUEST]")
    print("Method:", result["method"])
    print("Path:", result["path"])
    print("HTTP Version:", result["version"])
    print("Host:", result["request_headers"].get("Host", "未提供"))

    print("\n[RESPONSE]")
    print("Status Code:", result["status_code"])
    print("Status Message:", result["status_message"])
    print(
        "Content-Type:",
        result["response_headers"].get("Content-Type", "未提供")
    )

    _print_evidence("REQUEST HEADERS", result["request_headers"])
    _print_evidence("RESPONSE HEADERS", result["response_headers"])

    # 阶段 2.2 新增段落：一律"有异常才打印"，样本输出与 2.1.1 逐字一致
    _print_encoding_evidence(result)
    _print_target_evidence(result)
    _print_body_evidence("REQUEST", result.request)
    _print_body_evidence("RESPONSE", result.response)

    print("\n========== Parsing Complete ==========")


if __name__ == "__main__":
    main()
