"""CyberMate 报告层（阶段 2.4）：批量分析 + Markdown / 单文件 HTML 渲染 + CI 门禁。

分层原则（与 2.2/2.3/2.5 一致）：

* 本模块**只读**分析结果（`loader.load_exchange` + `analyzer.analyze`），不碰解析、
  规则与适配逻辑；三层行为零改动。
* 报告里每一个数字都能从 `analyze()` 的结果直接复算——**禁止占位、示例、编造**。
* 安全优先：证据原文来自真实报文，可能含 ``<script>``、``" onerror=``、``javascript:``。
  一切来自报文的字符串（证据、头名、文件名、rationale 里引用的原文）在 HTML 里必须
  经 :func:`html.escape` 且 ``quote=True``；**先转义再高亮**，绝不把证据拼进
  ``href``/``src``/事件属性。Markdown 侧同理：反引号、``|``、换行都不能破坏表格。
* 确定性：同一输入 + 不写时间，两次渲染**字节完全相同**；排序固定为
  severity 降序 → rule_id 升序 → transaction 升序 → 证据在规范化文本里的首次位置；
  不写绝对路径。

命令行：

    python -m src.report data/real/                       # 目录批量，Markdown 到 stdout
    python -m src.report data/real/ -o report.md --format markdown
    python -m src.report data/real/ --format html -o report.html
    python -m src.report a.har b.curl --min-severity medium
    python -m src.report data/real/ --fail-on high        # CI 门禁
    python -m src.report data/real/ --no-timestamp        # 报告可 diff
"""

from __future__ import annotations

import argparse
import html
import dataclasses
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:                                             # 包内运行（python -m src.report）
    from . import actions as ac
    from . import analyzer as az
    from . import loader as ld
    from .gitinfo import anchor_report as _anchor_report
    from .gitinfo import git as _git
except ImportError:                              # 脚本直跑（python src/report.py）
    import actions as ac                         # type: ignore[no-redef]
    import analyzer as az                        # type: ignore[no-redef]
    import loader as ld                          # type: ignore[no-redef]
    from gitinfo import anchor_report as _anchor_report  # type: ignore[no-redef]
    from gitinfo import git as _git              # type: ignore[no-redef]

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
INPUT_SUFFIXES = (".txt", ".har", ".xml", ".curl", ".raw")
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_DISPLAY = ("high", "medium", "low", "info")
# 2.4.1-M3-2：摘要下方必须给出 severity 语义，避免读者把 info 当高危
# v1.5：报告自带的"检查范围 / 不检查什么"。放在结论下面，用引用块，不新增小节
# （四节守恒的断言按小节标题解析，加小节会被算成第五节）。
SCOPE_LINES = (
    "**检查范围**：你提供的抓包里出现的 HTTP 响应头、Cookie 属性与请求侧配置，"
    f"共 {len(ac.ACTIONS)} 条规则。证据出处按容器不同：raw / curl / legacy（本工具的标记文本）是原文"
    "（可在文件里逐字搜到）；"
    "Burp(XML) 是解码后的报文文本（`base64=\"true\"` 的元素在文件里是 base64 串，搜不到明文）；"
    "HAR 是按 name/value 重建的头行（头字段的 name 与 value 都能在文件里逐字搜到）；"
    "HAR 的**起始行/状态行**（如 `HTTP/1.1 200 OK`）由 `httpVersion` + `status` + `statusText` "
    "三个字段重建，文件里搜不到这行原文——这也是重建。",
    "**不检查**：不验证漏洞是否可被利用、不发任何请求、不做注入/目录/弱口令扫描、"
    "不判断业务逻辑缺陷，也看不到抓包里没出现的响应。"
    "HAR 的 `cookies` / `queryString` 数组不参与判定（只看头行与 URL 原文，见输入注记）。",
    "**结论性质**：这是配置层信号 + 整改建议，不是漏洞报告；"
    "severity 的 high 表示「影响大、修复成本低，建议立刻处理」，**不等于本站已经被利用**。",
    # 口径总闸 §5：`--redact` 存在的意义是"能对外发"，但它只做了一半，
    # 读者拿到的第一份报告若没这句，会把"已遮蔽"读成"已匿名化"——
    # 实测站点名在 `--redact` 的 md 里仍出现 5 次、json 6 次。
    # 1.7 决策 ①-②：URL 查询参数的值**不遮**（它是证据主体），必须在此明说；
    # 否则读者会以为 `--redact` 连 URL 里的 token 也一起遮了，带着真凭据发出去。
    "**`--redact` 的射程**：它只遮蔽 Cookie / `Authorization` 凭据的**值**"
    "（名字、属性、位置全部保留，因为规则判的就是这些）；"
    "**URL 查询参数的值不专门遮** —— 规则判的就是「哪个参数带了会话」，"
    "值本身就是证据，遮掉不可复核，遮罩层不会针对它做替换；"
    "但若它出现在被遮罩的头部行里（`Cookie:` / `Authorization:`），会随那一段一起被替换；"
    "**若 URL 里确有真凭据，请自行处理后再对外发送**；"
    "**不做站点匿名化** —— 域名、完整 URL、文件名在报告里仍是原文。"
    "对外发送前请自行判断哪些字段需要手工删除。",
)

SEVERITY_MEANING = {
    # v1.5：原写"已可被利用"——那是在替客户下漏洞结论，与"只报信号、不判漏洞"的红线
    # 直接冲突（一份纯配置报告没有资格说"已可被利用"）。改成描述**影响与成本**，
    # 并显式否定"本站已被利用"这一读法。
    # 四档统一口径：这是**处置优先级**，不是可利用性判定——每档都要能读出
    # "我该多急"，而不是"我的站是不是已经被人打了"。
    "high": "影响大、修复成本低，建议立刻处理（不等于本站已被利用）",
    "medium": "影响取决于具体上下文；急不急以 verdict 为准（不等于本站已被利用）",
    "low": "加固建议；若 verdict 是 must-fix，说明后果是确定的，照样要立刻做",
    # 这里的例子必须是**真实存在**的 info+should-fix，否则图例自己在编例子。
    # A3/A4 之后 CSP 类降了 optional，旧例子（CSP 通配来源）已不成立——
    # 现在语料里仅剩 `header.referrer-policy-unsafe` 是 info 却仍要动手的：
    # 写了 `unsafe-url` / `no-referrer-when-downgrade` 比完全不写更危险（URL 参数会漏给第三方）。
    "info": "提示；是否需要动手只看 verdict——info 也可能进「现在就要动手」"
            "（例如 Referrer-Policy 写成 unsafe-url，比不写更危险："
            "URL 里的参数会被带到第三方）",
}
# 2.4.1-M4a：分析类 cookie 的过期时间长是统计需要，不是会话风险
ANALYTICS_COOKIE_MARKERS = ("_ga", "_gid", "_fbp", "_hjid", "_clck")
# 2.4.1-M9：配置自相矛盾导致功能失效的规则（与"数据泄露"区分开，决策层必须点明）
CONFIG_CONFLICT_RULES = {
    "header.cors-wildcard-with-credentials": "CORS 通配来源 + 允许凭据并存（浏览器会拒绝，接口不可用）",
    "header.cors-null-origin": "CORS 放行 null 来源（沙箱/本地页可借道）",
    "cookie.samesite-none-without-secure": "SameSite=None 却缺 Secure（浏览器会丢弃该 Cookie）",
    "cookie.prefix-violation": "Cookie 前缀约束被违反（浏览器会拒收）",
}
CATEGORY_DISPLAY = ("cookie", "response-header", "request")
COVERAGE_STATES = ("hit", "clean", "skipped", "not-applicable", "not-triggered")
FORMATS = ("har", "curl", "burp", "raw", "legacy")
NO_TIMESTAMP = False          # sentinel：报告里写"时间：未记录"
NEWLINE_MARK = "\u23ce"       # ⏎ 证据里的换行在 Markdown 里的可视化替换

# 已知局限（附录照抄；与 2.5 实现说明 §7 一致，**只写事实不写承诺**）
KNOWN_LIMITATIONS = (
    "curl -v 不承载正文：适配器按「无正文」处理，并把 [data not shown] 记进 notes。",
    "raw 的请求/响应分界按声明长度消费后再找状态行；正文里恰有一行以 HTTP/ 开头"
    "且声明长度不可用时，可能误判分界。",
    "HAR 不补 Content-Length：适配器不伪造头，源报文没有定界信息时正文不落进原始字节里；"
    "但条目声明了 postData 时 `request.get-with-body` 仍会触发（判据取自 postData，不是 CL）。",
    "HTTP/2、HTTP/3 的版本串会被归一（`h2`/`h3`/`h2c`/`HTTP/2` → `HTTP/2.0` 等）才能通过"
    "请求行校验；本工具不实现长连接与帧层语义（HAR 里的 h2 头已经是解码后的明文头）。",
    "Burp 的 <url>/<host>/<mimetype>/<extension>/<comment> 只进 notes，不参与判定。",
    "正文为 gzip/deflate 时解压后只查敏感字段字面量（证据仍取 Content-Encoding 那一行原文，"
    "解压内容不进报告）；br/zstd 标准库无实现，仍记 not-applicable 并写明编码名。",
    "证据以规范化文本（canonical_text）为基准，不是原始文件；HAR 等格式的原文里"
    "找不到头行原文属正常。",
    "本工具只列信号，不下漏洞结论，也不发起任何网络请求。",
)


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------
@dataclass
class InputResult:
    """一个输入的完整结果（成功或失败都在里面，批量不因单个失败中断）。"""

    label: str                            # 相对路径（不写绝对路径）
    path: Path
    source_format: str | None = None
    transactions: int = 0
    findings: list = field(default_factory=list)          # Finding，已排序
    counters: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    skipped: list = field(default_factory=list)
    message_warnings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    error: str | None = None
    # v1.5（候选 5）：这份输入的通道是 http / https / 未知。
    # 未知时 HSTS 类规则整条不报——**必须让读者看见"这条没检查"**，不能静默跳过。
    scheme: str | None = None
    # 正文完整性（来自 loader 的结构化事实，见 LoadedExchange 同名注释）
    body_truncated: bool | None = None
    body_declared_bytes: int | None = None
    body_available_bytes: int | None = None
    canonical_text: str = ""
    # N1：除 message_warnings 之外的证据缺口（invalid_lines / 控制字符 /
    # chunk 扩展 / trailer），逐条记录，报告必须展示
    integrity: list = field(default_factory=list)
    # A5：通道判不出、但响应头里有线索的输入（只做可见化，不进 JSON 契约）
    scheme_clues: tuple = ()

    @property
    def ok(self) -> bool:
        return self.error is None


# ---------------------------------------------------------------------------
# 批量收集与分析
# ---------------------------------------------------------------------------
# P4-5：被展开器跳过的子目录（模块级，供 build_json_text 取出）。
_SKIPPED_DIRS = []


def collect_inputs(paths, skipped=None) -> list:
    """把文件 / 目录 / 混合输入展开成待分析文件列表（递归，跳过点文件）。

    顺序固定：按路径字符串排序，保证同一输入两次得到同样的清单。

    P4-5 / Q4：`skipped` 传入列表时，把**没有进入 inputs[] 的文件**记进去，
    带原因（点文件 / 后缀不在支持列表）。子目录本身不记 —— `rglob` 是递归的，
    子目录里的文件会被正常分析，记成「跳过」反而是假话。
    原先这些文件既不进 inputs[] 也不留任何痕迹，调用方看 JSON 会以为整棵树都分析过了。
    """
    collected = []
    for item in paths:
        path = Path(item)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_dir():
                    continue
                if not child.is_file():
                    continue
                if child.name.startswith("."):
                    if skipped is not None:
                        skipped.append({"path": str(child), "reason": "点文件"})
                    continue
                if child.suffix.lower() not in INPUT_SUFFIXES:
                    if skipped is not None:
                        skipped.append({"path": str(child), "reason": "后缀不在支持列表"})
                    continue
                collected.append(child)
        else:
            collected.append(path)
    return collected


def _relative_label(path: Path, roots) -> str:
    """取相对路径（便于共享与 diff）；不在任何根之下时退回文件名。"""
    resolved = path.resolve()
    for root in roots:
        root_path = Path(root).resolve()
        base = root_path if root_path.is_dir() else root_path.parent
        try:
            return resolved.relative_to(base).as_posix()
        except ValueError:
            continue
    return path.name


_DECLARED_SCHEME = {"yes": "https", "no": "http"}


def _hint_for(loaded, https_hint):
    """抓包能判出通道时**以抓包为准**；判不出来才退到用户显式声明。

    抓包证据是传输层事实（URL 前缀 / `:443` 端口），用户声明只是意图；
    两者相反时不许静默采信用户那句——由 _hint_conflict() 出一条 message_warnings。
    """
    scheme = getattr(loaded, "scheme", None)
    if scheme == "https":
        return True
    if scheme == "http":
        return False
    if https_hint == "yes":
        return True
    if https_hint == "no":
        return False
    return None


def _hint_conflict(loaded, https_hint) -> str | None:
    """用户显式声明的通道与抓包判出的通道相反时，返回要写进报告的那句话。"""
    scheme = getattr(loaded, "scheme", None)
    declared = _DECLARED_SCHEME.get(str(https_hint).lower())
    if not scheme or not declared or scheme == declared:
        return None
    return (f"通道：抓包里的协议是 {scheme}，而 --https-hint {https_hint} 声明的是 {declared}；"
            f"两者不一致，已按抓包证据计算，HSTS 类规则按 {scheme} 判定")


def _clue_headers(exchange) -> tuple:
    """响应头里"能提示源站部署了 TLS"的头名（可见化用，**不参与判定**）。

    * ``Strict-Transport-Security``：RFC 6797 §7.2 要求 UA 忽略非安全传输上的 STS，
      所以它只说明源站按 HTTPS 在配置，不证明本次报文走了 TLS；
    * ``Alt-Svc`` 且值里含 ``:443``：声明的是替代服务地址，同样不是传输层证据。

    放在报告层而不是 loader：LoadedExchange 的字段集合有契约用例钉着（test_loader），
    为一个纯展示字段去改公共数据结构不划算。
    """
    clues = set()
    for transaction in exchange.transactions:
        response = transaction.response
        if response is None:
            continue
        if response.headers.get_all("Strict-Transport-Security"):
            clues.add("Strict-Transport-Security")
        for name, value in response.headers.pairs:
            if name.strip().lower() == "alt-svc" and ":443" in value:
                clues.add("Alt-Svc")
    return tuple(sorted(clues))


def _clueful_unknown(results) -> int:
    """通道未判定、但响应头里有 STS / Alt-Svc:443 的输入数（只数，不改判定）。"""
    return sum(1 for item in results
               if item.ok and not getattr(item, "scheme", None)
               and getattr(item, "scheme_clues", ()))


def _clue_sentence(results) -> str:
    count = _clueful_unknown(results)
    if not count:
        return ""
    return (f"；其中 {count} 项响应头含 `Strict-Transport-Security` 或 `Alt-Svc`（含 :443），"
            f"可作为你判断通道的线索，但不是传输层证据")


def analyze_input(path: Path, label: str, *, https_hint="auto") -> InputResult:
    """分析一个文件；失败不抛，转成带 error 的结果（批量继续）。"""
    result = InputResult(label=label, path=path)
    try:
        loaded = ld.load_exchange(path)
        report = az.analyze(loaded.exchange, https_hint=_hint_for(loaded, https_hint))
    except Exception as exc:                          # noqa: BLE001 - 批量必须不中断
        first_line = str(exc).splitlines()[0] if str(exc) else ""
        result.error = f"{type(exc).__name__}: {first_line}"
        return result

    result.source_format = loaded.source_format
    # 通道：抓包自己判得出来就用它；判不出来但用户**显式**指定了 https_hint，
    # 就按指定的写（那种情况下 HSTS 确实判过）。两者都没有 → 未知，报告里要写明后果。
    result.scheme = loaded.scheme or {"yes": "https", "no": "http"}.get(str(https_hint).lower())
    # 正文完整性作为结构化事实带进报告（与 manifest 的 truncated 字段对得上；
    # 不再让程序化消费者去 notes 里做字符串匹配）。
    result.body_truncated = getattr(loaded, "body_truncated", None)
    result.body_declared_bytes = getattr(loaded, "body_declared_bytes", None)
    result.body_available_bytes = getattr(loaded, "body_available_bytes", None)
    result.transactions = len(loaded.exchange.transactions)
    result.coverage = dict(report.coverage)
    result.skipped = list(report.skipped)
    result.message_warnings = list(report.message_warnings)
    conflict = _hint_conflict(loaded, https_hint)
    if conflict:
        result.message_warnings.append(
            {"transaction": 0, "where": "request", "warning": conflict})
    result.scheme_clues = _clue_headers(loaded.exchange)
    result.notes = list(loaded.notes)
    result.canonical_text = loaded.canonical_text
    result.counters = {
        severity: sum(1 for f in report.findings if f.severity == severity)
        for severity in SEVERITY_DISPLAY
    }
    result.findings = sorted(report.findings, key=_finding_sort_key(loaded.canonical_text))

    # N1：把"证据缺口"的四类来源逐条收下来（message_warnings 在渲染时另行合并）
    integrity = []
    for transaction in loaded.exchange.transactions:
        for where, message in (("request", transaction.request),
                               ("response", transaction.response)):
            if message is None:
                continue
            headers = getattr(message, "headers", None)
            for line in getattr(headers, "invalid_lines", ()) or ():
                integrity.append({"where": where, "transaction": transaction.index,
                                  "kind": "invalid-header-line", "detail": line})
            for line in getattr(headers, "control_char_lines", ()) or ():
                integrity.append({"where": where, "transaction": transaction.index,
                                  "kind": "control-char-line", "detail": line})
            for extension in getattr(message, "chunk_extensions", ()) or ():
                integrity.append({"where": where, "transaction": transaction.index,
                                  "kind": "chunk-extension", "detail": str(extension)})
            trailers = getattr(message, "trailers", None)
            for name, value in getattr(trailers, "pairs", ()) or ():
                integrity.append({"where": where, "transaction": transaction.index,
                                  "kind": "trailer", "detail": f"{name}: {value}"})
    result.integrity = integrity
    return result


def _finding_sort_key(canonical_text: str):
    """severity 降序 → rule_id 升序 → transaction 升序 → 证据首次位置。"""

    def key(finding):
        position = canonical_text.find(finding.evidence)
        return (
            -SEVERITY_ORDER.get(finding.severity, -1),
            finding.rule_id,
            finding.transaction,
            -1 if position < 0 else position,
            finding.evidence,
        )

    return key


# ---------------------------------------------------------------------------
# 转义工具
# ---------------------------------------------------------------------------
def escape_html(value) -> str:
    """HTML 转义（含引号）：一切来自报文的字符串都要过这里。"""
    return html.escape("" if value is None else str(value), quote=True)


def markdown_code(value) -> str:
    """把任意文本包成 Markdown 行内代码，同时不破坏表格。

    * 换行 → ``⏎``（行内代码里换行会截断，表格里更会直接崩）；
    * ``|`` → ``\\|``（表格分隔符）；
    * 反引号 → 用比内容里最长连续反引号更长的栅栏包裹，内容原样保留。
    """
    text = "" if value is None else str(value)
    text = text.replace("\r\n", NEWLINE_MARK).replace("\n", NEWLINE_MARK)
    text = text.replace("\r", NEWLINE_MARK).replace("|", "\\|")
    longest = 0
    run = 0
    for character in text:
        run = run + 1 if character == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    if text.startswith("`") or text.endswith("`"):
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def markdown_text(value) -> str:
    """多行文本进段落：保持换行但用两个空格强制软换行，管道符不处理（非表格）。"""
    text = "" if value is None else str(value)
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "  \n")


def markdown_cell(value) -> str:
    """表格单元格：换行转空格、管道符转义。"""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("|", "\\|")

def _code_span_bounds(text: str, cut: int):
    """切点落在代码片段内部时，返回 (片段起点, 片段终点)；否则 None。

    5 BOT 实测：定长硬折会把规则 ID 劈成 `head\\ner.cors-wildcard-with-credentials`、
    `cookie.expires-too-\\nlong`——而 CSS 注释里写着"规则 ID 不许断开：客户要按它去搜"。
    """
    for open_tag, close_tag in (("<code>", "</code>"), ("`", "`")):
        start = text.rfind(open_tag, 0, cut)
        if start < 0:
            continue
        end = text.find(close_tag, start + len(open_tag))
        if end < 0:
            continue
        end += len(close_tag)
        if end > cut:                          # 切点确实在片段内
            return start, end
    return None


def wrap_long_text(value, width: int = 900) -> str:
    """把超长证据折行，行宽**永不超过 width**，且尽量不切断代码片段与行内标识符。

    优先级：行内空白 → 片段终点（放得下才用）→ 片段起点（退得不难看才用）→ 定长硬折。
    行宽上限是硬约束（手机可读、下游断言 ≤2000）：宁可切得难看，也不许越界。
    """
    text = "" if value is None else str(value)
    if len(text) <= width:
        return text
    lines = []
    rest = text
    while len(rest) > width:
        cut = width
        space = rest.rfind(" ", width // 2, width + 1)
        if space > 0:
            cut = space
        bounds = _code_span_bounds(rest, cut)
        if bounds is not None:
            start, end = bounds
            if end <= width:
                cut = end                     # 放到片段之后
            elif start >= width // 2:
                cut = start                   # 退到片段之前
        lines.append(rest[:cut].rstrip())
        rest = rest[cut:].lstrip()
    if rest:
        lines.append(rest)
    return chr(10).join(lines)


def is_long_evidence(evidence) -> bool:
    """2.4.5-Q2：>400 字符或 >=3 换行 → 折叠展示。"""
    text = "" if evidence is None else str(evidence)
    return len(text) > 400 or text.count(chr(10)) >= 3


def bound_line_lengths(text: str, limit: int = 1800) -> str:
    """2.4.5-Q2 收尾：把超长行折到 <=limit。表格行按单元格截断，保住列结构。"""
    out = []
    for line in text.splitlines():
        if len(line) <= limit:
            out.append(line)
            continue
        if line.startswith("|"):
            cells = line.split(" | ")
            out.append(" | ".join(cell[:300] for cell in cells))
        else:
            out.extend(wrap_long_text(line, limit).splitlines())
    return chr(10).join(out) + chr(10)


def _now_text(timestamp) -> str:
    if timestamp is NO_TIMESTAMP or timestamp == "":
        return "未记录"
    if isinstance(timestamp, str):
        try:                                     # ISO 文本统一成 UTC 的 Z 形式
            timestamp = datetime.fromisoformat(timestamp)
        except ValueError:
            return timestamp
    moment = timestamp or datetime.now(timezone.utc)
    if isinstance(moment, datetime):
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(moment)


def _version_module():
    """按路径加载同目录的 `version.py`——不依赖 sys.path（`python -m src.report` 时它不在）。

    读不到就返回 None，调用方写 `unknown`：**宁可显式 unknown，也不猜版本号**。
    """
    import importlib.util
    path = Path(__file__).resolve().parent / "version.py"
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("_cybermate_version", path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception:                                  # noqa: BLE001
        return None
    return module


def tool_version() -> str:
    module = _version_module()
    if module is not None and getattr(module, "__version__", None):
        return str(module.__version__)
    return "unknown"


def ruleset_version() -> str:
    module = _version_module()
    if module is not None and getattr(module, "RULESET_VERSION", None):
        return str(module.RULESET_VERSION)
    return "unknown"


def git_commit(root=None) -> str:
    """出报告时代码处于哪个提交。

    用 `gitinfo` 的解析器，不用裸 `"git"`：本机 PATH 上的 `/mingw64/bin/git`
    会间歇 Permission denied，那样同一棵树会写成 `not-a-git-worktree`——
    把"判不出"写成了"不在工作树里"，是两种完全不同的事。
    判不出时写 `unknown-commit`，与"不是工作树"分开。
    """
    here = Path(root or Path(__file__).resolve().parent.parent)
    rev = _git(["rev-parse", "--short", "HEAD"], cwd=str(here))
    if rev is None:
        return "unknown-commit"          # 本机找不到能跑的 git：判不出
    commit = (rev.stdout or "").strip()
    if rev.returncode != 0 or not commit:
        # V2：空仓（`git init` 后零提交）原来也落进 `not-a-git-worktree` —— 那是把
        # "还没提交"说成"这里没有仓库"，客户会去重发一个带 .git 的包（而问题只是没提交）。
        # 两支的 stderr 可区分，不许猜：
        #   空仓   → fatal: Needed a single revision / unknown revision / ambiguous argument
        #   非仓库 → fatal: not a git repository
        err = (rev.stderr or "").lower()
        if "needed a single revision" in err or "unknown revision" in err \
                or "ambiguous argument" in err:
            return "no-commit-yet"
        return "not-a-git-worktree"      # git 能跑，但这里确实不是工作树
    # 脏判据与门禁**同源**：都走 `gitinfo.anchor_report`。
    # 原来这里自己跑了一次 `git status`（没钉 core.autocrlf），于是新检出的干净树会写成
    # `+dirty`，而同一时刻 `check_all.py` 打的是「工作树 干净」——两个自家工具结论相反；
    # 而且这个差别依赖 stat 缓存（手动跑一次 status 之后再跑就变干净）。
    anchor = _anchor_report(here)
    if not anchor.get("ok"):
        return commit + "+unknown-state"     # 判不出就说判不出，不许冒充干净
    return commit + ("+dirty" if (anchor.get("dirty") or "").strip() else "")


def input_digest(path) -> str:
    """输入文件指纹：客户可据此核对"报告对应哪份抓包"。"""
    import hashlib
    try:
        data = Path(path).read_bytes()
    except OSError:
        return "unreadable"
    return hashlib.sha256(data).hexdigest()[:16]


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
def summarize(results, results_all=None) -> dict:
    """摘要表用到的全部数字（都能从 analyze() 结果复算）。"""
    results_all = list(results if results_all is None else results_all)
    ok = [item for item in results_all if item.ok]
    failed = [item for item in results_all if not item.ok]
    # v1.5（候选 5）：通道判不出来的输入数——HSTS 类规则对这些输入是"没检查"，不是"没问题"
    scheme_unknown = sum(1 for item in ok if not getattr(item, "scheme", None))
    severity = {name: 0 for name in SEVERITY_DISPLAY}
    category = {name: 0 for name in CATEGORY_DISPLAY}
    formats = {name: 0 for name in FORMATS}
    for item in ok:
        if item.source_format in formats:
            formats[item.source_format] += 1
        for finding in item.findings:
            severity[finding.severity] = severity.get(finding.severity, 0) + 1
            category[finding.category] = category.get(finding.category, 0) + 1
    return {
        "inputs": len(results_all),
        "ok": len(ok),
        "failed": len(failed),
        "findings": sum(severity.values()),
        "severity": severity,
        "category": category,
        "formats": formats,
        "scheme_unknown": scheme_unknown,
    }


def all_findings(results):
    """全部成功输入里的 findings（按文件顺序拼接，渲染时再各自分组）。"""
    collected = []
    for item in results:
        if item.ok:
            collected.extend(item.findings)
    return collected


def is_analytics_cookie_noise(finding) -> bool:
    """2.4.1-M4a：`cookie.expires-too-long` 命中分析类 cookie → 视为可忽略。"""
    if finding.rule_id != "cookie.expires-too-long":
        return False
    evidence = finding.evidence.lower()
    return any(marker in evidence for marker in ANALYTICS_COOKIE_MARKERS)


VERDICT_RANK = {"must-fix": 0, "should-fix": 1, "optional": 2, "ignore": 3}


def decision_blocks(results, meta) -> dict:
    """M1 三块：一句话结论 / 现在就要动手 / 可以忽略。"""
    findings = all_findings(results)
    suppressed = [f for f in findings if is_analytics_cookie_noise(f)]
    # M4 收紧：分析类 cookie 的 finding 照报，只是处置降为 ignore（不再从计数里剔除）
    def verdict_of(finding):
        action = ac.effective_action(finding)
        return action.verdict if action else "optional"

    # G5：可见集合的唯一来源。--min-severity 过滤后的集合，动手表 / 结论句 /
    # 可忽略 三处必须同源，否则「共 190 条信号」配 0 条明细（4BOT-2）。
    # counters（meta.summary）**不跟着变** —— --help 明示「不改 counters」。
    _min_sev = meta.get("min_severity")
    if _min_sev is None:
        visible = list(findings)
    else:
        # 必须走 `_visible_findings()`，不许在这里再写一遍阈值比较 ——
        # 否则就是「同一个过滤有两份实现」，正是 G5 的根因。
        # 4bot v2 的反向锚就靠替换这一个函数来验证过滤是否真生效。
        visible = [f for item in results if item.ok
                   for f in _visible_findings(item, _min_sev)]

    top = []
    for entry in ac.top_actions(visible, limit=40):
        # 判"要不要进动手表"必须读**分组代表档**（top_actions 已按最高档算好），
        # 不能回头看"该规则命中的第一条"——那条可能是 ignore/optional：
        # 同一条 cookie.missing-httponly 里，CSRF token 那几枚判 ignore、
        # 另外 17 枚是 should-fix，取第一条会把整条规则从表里删掉。
        # 实测（同一份 25 份语料，只把输入文件顺序倒过来）：
        #   正序 → 前三条 [samesite 13, secure 12, cache-on-sensitive 3]（httponly 消失）
        #   倒序 → 前三条 [httponly 17, samesite 13, secure 12]
        # 即"报告的行动清单取决于文件名排序"，这是绝不能有的性质。
        if entry["verdict_representative"] not in ("must-fix", "should-fix"):
            continue
        rule_counts = {}
        for finding in visible:
            if finding.rule_id != entry["rule_id"]:
                continue
            verdict = verdict_of(finding)
            if verdict not in ("must-fix", "should-fix"):
                continue          # 动手档口径：optional/ignore 不在这张表里
            rule_counts[verdict] = rule_counts.get(verdict, 0) + 1
        if rule_counts:
            entry = dict(entry)
            entry["verdicts"] = rule_counts
            entry["count"] = sum(rule_counts.values())
            # v1.5-C（第二批）：人工确认条数必须在**两份渲染器共用**的数据里算，
            # 否则 Markdown 有、HTML 没有（实测就是这么漏的）。
            entry["human_n"] = sum(
                1 for finding in findings
                if finding.rule_id == entry["rule_id"]
                and verdict_of(finding) in ("must-fix", "should-fix")
                and getattr(finding, "verified_by", "tool") == "human")
            if entry["human_n"]:
                entry["human_suffix"] = f"（人工确认 {entry['human_n']}）"
            # 组内**代表值**（条数最多的那一档），不是分桶依据。
            # 名字必须一眼看出它不能相加：早先叫 "verdict"，下游 sum(a["verdict"]) 会
            # 得到"组数"而不是"条数"，而总数仍然自洽（55 组 = 55），任何"总数对不对"
            # 的检查都抓不到 —— 静默错分桶。分桶请用 verdicts。
            entry["verdict_representative"] = max(
                rule_counts.items(),
                key=lambda kv: (kv[1], -VERDICT_RANK.get(kv[0], 9)))[0]
            top.append(entry)
        else:
            top.append(dict(entry, verdicts={}, count=entry.get("count", 0),
                            verdict_representative=entry.get("verdict_representative")))
        if len(top) >= 10:
            break
    headline = ac.summary_line(
        visible, inputs=meta["summary"]["ok"],
        optional_hardening=sum(1 for f in visible if ac.is_optional_hardening(f)),
        failed=meta["summary"].get("failed", 0))
    if len(visible) != len(findings):
        # summary_line 在 0 条时写「没有发现信号」——过滤到 0 时这句会被读成
        # 「文件干净」，与「隐藏了 N 条」直接矛盾。统一改成「共 0 条信号」。
        headline = headline.replace("没有发现信号", "共 0 条信号", 1)
        headline += (
            f"（本次 --min-severity {_min_sev} 已隐藏 {len(findings) - len(visible)} 条低于阈值的信号；"
            f"摘要表的「信号总数」等 counters 仍按全量 {len(findings)} 条统计）")
    if meta.get("fail_on"):
        if meta["summary"].get("ok"):
            headline += (f"（门禁：--fail-on {meta['fail_on']} 按**过滤前**集合判定，"
                         f"所以报告里看不到的条目也可能让 rc=1）")
        else:
            headline += ("（门禁未评估：没有成功判定的输入，"
                         "rc=2 的含义是没有结论，不是通过）")
    if suppressed:
        # 总数必须与 analyze() 的 findings 数一致（137），分析类 cookie 只注明、不扣减
        analytics_ignored = [
            finding for finding in findings
            if finding.rule_id == "cookie.expires-too-long"
            and ac.effective_action(finding).verdict == "ignore"
        ]
        headline = headline.replace(
            "条可忽略",
            f"条可忽略（其中 {len(analytics_ignored)} 条为长期有效期 Cookie 的正常配置——"
            "多数是第三方分析/广告类，个别用途从抓包判不出；逐条见 rationale）",
            1,
        )
    return {
        "headline": headline,
        "top": top,
        "ignorable": [f for f in visible if verdict_of(f) in ("optional", "ignore")],
        "suppressed_analytics": len(suppressed),
    }


def aggregate_rows(results):
    """M8：跨文件按 (rule_id, 目标) 聚合；文件数按该规则出现过几个输入来算。"""
    findings = all_findings(results)
    files_by_rule = {}
    for item in results:
        if not item.ok:
            continue
        for rule_id in {finding.rule_id for finding in item.findings}:
            files_by_rule[rule_id] = files_by_rule.get(rule_id, 0) + 1
    return ac.aggregate(findings, files_by_rule=files_by_rule)


def _visible_findings(item: InputResult, min_severity):
    if min_severity is None:
        return list(item.findings)
    threshold = SEVERITY_ORDER[min_severity]
    return [f for f in item.findings if SEVERITY_ORDER[f.severity] >= threshold]


def _visible_id_set(results, min_severity):
    """可见集合的对象身份集；用于把**别处**已算好的分类结果裁到当前视图。

    为什么要身份集而不是再写一遍 predicate：现写一遍就是第二个过滤实现，
    正是 G5 的根因（vibec-1 4b5/4b6：标题按全量、正文按可见，同节自相矛盾）。
    走 `_visible_findings()` 才能让反向锚也打得红。
    """
    if min_severity is None:
        return None
    return {id(f) for item in results if item.ok
            for f in _visible_findings(item, min_severity)}


def _coverage_stats(results) -> dict:
    stats = {state: 0 for state in COVERAGE_STATES}
    for item in results:
        if not item.ok:
            continue
        for state in item.coverage.values():
            stats[state] = stats.get(state, 0) + 1
    return stats


def _premise_never_met(results):
    """「判据前提在这批输入里没出现过」的规则：既没有 hit，也没有 clean。

    三种状态不能混读，混了就会把「没测」和「不适用」都说成「没问题」：
    - clean：判据前提成立、检查后未命中 → 确实看过，确实没中
    - not-applicable：看过前提，判定这条规则对这份输入没有意义 → 不是「没看」
    - skipped：证据不足（通道未知、正文不完整），想看看不了

    这里只收 hit=0 且 clean=0 的规则：它们的「0 命中」不能当作「没风险」的证据。
    """
    seen = {}
    for item in results:
        if not item.ok:
            continue
        for rule_id, state in item.coverage.items():
            seen.setdefault(rule_id, {name: 0 for name in COVERAGE_STATES})
            seen[rule_id][state] = seen[rule_id].get(state, 0) + 1
    rows = []
    for rule_id in az.RULE_IDS:
        counter = seen.get(rule_id) or {name: 0 for name in COVERAGE_STATES}
        if counter.get("hit", 0) == 0 and counter.get("clean", 0) == 0:
            rows.append((rule_id, counter))
    return rows


def _skipped_rows(results):
    rows = []
    for item in results:
        if not item.ok:
            continue
        for rule_id, reason in item.skipped:
            rows.append((item.label, rule_id, reason))
    return rows


INTEGRITY_KIND_LABEL = {
    "invalid-header-line": "头行不符合语法（已排除在解析之外，正文/属性判定可能不完整）",
    "control-char-line": "头行含控制字符（已排除在解析之外）",
    "chunk-extension": "chunk 扩展（原样记录，未参与判定）",
    "trailer": "trailer 头（尾随字段，未并入 headers）",
}


def integrity_rows(results):
    """N1：证据完整性 = message_warnings + 四类解析缺口，逐条列出。"""
    rows = []
    for item in results:
        if not item.ok:
            continue
        for entry in item.message_warnings:
            rows.append({
                "input": item.label, "transaction": entry.get("transaction", 0),
                "where": entry.get("where", "?"),
                "kind": "message-warning",
                "detail": entry.get("warning", ""),
            })
        for entry in item.integrity:
            rows.append({
                "input": item.label, "transaction": entry["transaction"],
                "where": entry["where"], "kind": entry["kind"],
                "detail": entry["detail"],
            })
    return rows


def _warning_rows(results):
    rows = []
    for item in results:
        if not item.ok:
            continue
        for entry in item.message_warnings:
            rows.append((item.label, entry.get("transaction", 0),
                         entry.get("where", "?"), entry.get("warning", "")))
    return rows


# ---------------------------------------------------------------------------
# Markdown 渲染
# ---------------------------------------------------------------------------
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _third_party_payload(meta) -> dict:
    """E1（3.0-B.2）：第三方数据在 JSON 里也要有——否则 CI 读到的世界与 MD 不同。

    结构：``{"source", "entries", "equivalents", "unmapped", "note"}``；
    **不受 --min-severity 影响**（它是数据不是发现，过滤会让人误以为没接进来）。
    """
    payload = meta.get("third_party")
    if not payload:
        return {}
    entries = list(payload.get("entries") or [])
    return {
        "source": payload.get("source", "humble"),
        "entries": [entry for entry in entries if entry.get("rule_id")],
        "equivalents": list(payload.get("equivalent_entries") or []),
        "unmapped": [entry for entry in entries if not entry.get("rule_id")],
        "note": ("这批条目来自第三方工具、未在本工具复核：不进 summary/findings/top_actions，"
                 "不参与 --fail-on 与退出码"),
    }


def render_third_party(meta) -> list[str]:
    """3.0-B（B2/C7）：第三方建议独立成节。

    四约束：独立分组 / 标 evidence_source 与 verified_in_input / 不进任何计数 /
    不参与 --fail-on 与 exit_code。措辞上不说"已复现"（那只意味着我们也报了同一 rule_id）。
    """
    payload = meta.get("third_party")
    if not payload:
        return []
    # B2：未映射条目（rule_id=None）也必须在第三方节里出现——静默丢弃会让读者
    # 以为 humble 什么都没报（3.0-A 已裁：这批必须保留）
    entries = list(payload.get("entries") or [])
    unmapped_n = sum(1 for entry in entries if not entry.get("rule_id"))
    equivalents = list(payload.get("equivalent_entries") or [])
    if not entries and not equivalents:
        return []

    # C7-3：`--min-severity` 只管我们自己的条目，**不适用于第三方分组**。
    # 之前这里按 severity 过滤，结果标题写 8 条、提示"另有 8 条被隐藏"、表里 0 行——
    # 一个自相矛盾的"空壳节"，比不显示更让人困惑。
    visible = entries
    hidden = 0

    verified = sum(1 for entry in entries if entry.get("verified_in_input") is True)
    mapped_n = sum(1 for entry in entries if entry.get("rule_id"))
    eq_n = len(equivalents)
    lines = [f"## 第三方建议（humble，未在本工具复核）（{len(entries)} 条）", ""]
    # 节首引用块最多两行：一行构成、一行约束（三行会让人以为有三批）
    lines.append(
        f"> humble 输出 {len(entries)} 条 → 纳入对账 {mapped_n}"
        f"（其中 {verified} 条本工具也在同一份输入里报了同一规则）"
        f" / 本工具无对应规则 {unmapped_n}"
        + (f" / 另有 {eq_n} 条同义异节单列" if eq_n else "")
        + "。"
    )
    constraint = ("> 这批条目不进结论计数、不进「现在就要动手」、不参与 --fail-on 与退出码；"
                  "其 severity 由来源工具给出，同样不参与 --min-severity 过滤；"
                  "「本工具无对应规则」不是漏报，是我们没有这条判据")
    if hidden:
        constraint += f"；另有 {hidden} 条被 min-severity 隐藏"
    lines.append(constraint + "。")
    lines.append("")
    lines.append("| 第三方条目 | 本工具对应规则 | 复核状态 |")
    lines.append("| --- | --- | --- |")
    for entry in visible:
        flag = entry.get("verified_in_input")
        if not entry.get("rule_id"):
            status = "来源建议，本工具未覆盖"
        elif flag is True:
            status = "本工具同一规则也报了（不等于已核实为真）"
        elif flag is False:
            status = "本工具在提供的抓包中未复现"
        else:
            status = "来源建议，本工具未覆盖" if not entry.get("rule_id") else "未与输入对账"
        if not entry.get("rule_id"):
            key = (entry.get("evidence_normalized") or "").lower()
            if "x-permitted" in key:
                same = "语义不同（我们判值≠none）"
            elif "nel" in key:
                same = "无（不在规则集内）"
            elif "integrity-policy" in key:
                same = "无（实验性标准，未建规则）"
            else:
                same = "无（本工具不判该头）"
        else:
            same = f"`{entry['rule_id']}`"
        # 3.0-B.1：条目列放来源工具的原文头名（含 (*) 前缀），
        # 未映射时也不能把 "（未映射）" 塞进名字位——读者得能一眼分清名字与状态
        name = markdown_cell(entry.get("evidence", ""))
        lines.append(f"| `{name}` | {same} | {status} |")
    lines.append("")
    if equivalents:
        lines += ["### 同义异节（不套 rule_id，不参与 both 计数）", ""]
        for item in equivalents:
            lines.append(
                f"- `{item['evidence']}` ≈ 我们的 `{item['equivalent_of']}`"
                "（humble 判「有但配错」，我们判「缺失/弱来源」，因此不套 rule_id）"
            )
        lines.append("")
    return lines


TOP_LIMIT = 10   # 「现在就要动手」表最多列多少条规则（其余用一行明示）


def _verdict_text(row) -> str:
    """3.0-B.5：混档必须列全（含条数），单档保持简洁一个词。"""
    counts = row.get("verdicts") or {}
    if len(counts) <= 1:
        representative = row.get("verdict_representative") or next(iter(counts), "")
        return ac.VERDICT_DISPLAY.get(representative, representative or "—")
    # 混档排序：条数降序，同条数按档位强弱升序（must-fix 在前）。
    # 这里用的 `VERDICT_RANK` 是本模块 :596 定义的那一份。
    # 2026-11-06 修：原先写 `ac.VERDICT_RANK`（`actions` 里并没有这个符号：它只有
    # `VERDICT_WEIGHT`），`hasattr` 恒为假 → 永远走字面量分支 → 实际按档位名字母序
    # （ignore < must-fix < optional < should-fix）排，与强弱无关。程序不崩、测试全绿，
    # 所以一直没人发现；Pyright 早就报过 `'VERDICT_RANK' is not a known attribute`。
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], VERDICT_RANK.get(kv[0], 9)))
    return " / ".join(f"{v} {n} 条" for v, n in ordered)


def _mixed_suffix(row) -> str:
    """命中列后补档位构成，避免"12 条 must-fix"把 2 条 should-fix 吞掉。"""
    counts = row.get("verdicts") or {}
    if len(counts) <= 1:
        return ""
    parts = " / ".join(f"{v} {n} 条"
                       for v, n in sorted(counts.items(), key=lambda kv: -kv[1]))
    return f"（{parts}）"


def _rule_mixed_suffix(counts) -> str:
    """分节表（可以忽略 / 有空再修 / 可选加固）里同一规则的跨档说明。

    这些表每行只数本节的条数，单看一行会以为整条规则就这么多。
    """
    counts = counts or {}
    if len(counts) <= 1:
        return ""
    parts = " / ".join(f"{v} {n} 条"
                       for v, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
    return f"（该规则共 {sum(counts.values())} 条：{parts}）"


def section_split(results, visible_ids=None) -> dict:
    """四节的**唯一**划分口径（Markdown 与 HTML 共用）。

    `visible_ids`：可见集合的对象身份集（`_visible_id_set()` 产出）。
    给了就只划分可见的那部分 —— 否则 `--min-severity` 下「可选加固（3 条）」
    会继续列出已被 json 隐藏的 info 条目（2-bot 6：同档位两节待遇不同）。

    3BOT：HTML 原来把 `optional`（52 条）和 `ignore`（17 条）合成一个「可以忽略 69 条」，
    等于**劝客户少改 52 条**——Markdown 侧 2.4.8 早就拆开了，HTML 从未同步。
    两份输出各自内部自洽（相加都等于总数），**只有把它们对齐才会露馅**。
    """
    gathered = [finding for item in results if item.ok for finding in item.findings]
    if visible_ids is not None:
        gathered = [f for f in gathered if id(f) in visible_ids]
    hardening_rules = {finding.rule_id for finding in gathered
                       if ac.is_optional_hardening(finding)}
    split = {"actionable": [], "ignore": [], "optional_fine": [], "hardening": []}
    for finding in gathered:
        action = ac.effective_action(finding)
        verdict = action.verdict if action is not None else "optional"
        if finding.rule_id in hardening_rules:
            split["hardening"].append(finding)
        elif verdict in ("must-fix", "should-fix"):
            split["actionable"].append(finding)
        elif verdict == "ignore":
            split["ignore"].append(finding)
        else:
            split["optional_fine"].append(finding)
    return split


def render_markdown(results, *, meta) -> str:
    lines = [f"# {meta['title']}", ""]
    lines.append(f"- 生成时间：{meta['time']}")
    lines.append(f"- 工具版本：{meta['version']}（规则集 {meta.get('ruleset_version', 'unknown')}，"
                 f"提交 {meta.get('commit', 'unknown')}）")
    if meta.get("confirm"):
        lines.append(f"- 人工确认：{meta['confirm']['count']} 条（来源 {meta['confirm']['source']}；"
                     f"未列入的一律为工具发现）")
    digests = [(item.label, input_digest(item.path)) for item in results if item.ok]
    if digests:
        lines.append("- 输入指纹（sha256 前 16 位）：" +
                     "；".join(f"{label}={digest}" for label, digest in digests))
    unknown_scheme = meta["summary"].get("scheme_unknown", 0)
    if unknown_scheme:
        lines.append(f"- 通道未判定：{unknown_scheme} 项（HSTS 类规则对这些输入**未检查**——"
                     f"没报不代表没问题；用 `--https-hint yes/no` 可指定）"
                     + _clue_sentence(results))
    lines.append(f"- https_hint：{meta['https_hint']}")
    lines.append(f"- 输入：{meta['summary']['inputs']} 项"
                 f"（成功 {meta['summary']['ok']} / 失败 {meta['summary']['failed']}）")
    if meta.get("third_party"):
        third = meta["third_party"].get("summary", {})
        entries_n = len([e for e in meta["third_party"].get("entries", []) if e.get("rule_id")])
        verified_n = sum(1 for e in meta["third_party"].get("entries", [])
                          if e.get("verified_in_input") is True)
        # 表头只留一句短的；完整解释与约束只放在「第三方建议」分组内（避免同一句话出现两次）
        lines.append(f"- 第三方建议：{entries_n} 条（humble，未在本工具复核）")
    if meta["summary"]["inputs"] == 0:
        lines.append("- 未找到任何可分析文件（检查路径与后缀）")
    lines.append("")

    # 3.0-B（B1）：分组是**划分**不是叠加——命中可选加固的规则必须从其他节移出
    gathered_all = [finding for item in results if item.ok for finding in item.findings]
    # 3.0-B.5：同一规则可能跨节（逐条档位不同）。任何一节的行都必须能被读者看出
    # "这条规则在别处还有 N 条、属于哪个档"——否则行内单值会被当成整组结论。
    rule_verdicts = {}
    for finding in gathered_all:
        action = ac.effective_action(finding)
        verdict = action.verdict if action is not None else "optional"
        rule_verdicts.setdefault(finding.rule_id, {})
        rule_verdicts[finding.rule_id][verdict] = rule_verdicts[finding.rule_id].get(verdict, 0) + 1
    optional_rules = {finding.rule_id for finding in gathered_all
                      if ac.is_optional_hardening(finding)}
    blocks = decision_blocks(results, meta)
    # 3.0-B（B1）：结论句按 verdict 算（四个数仍相加=总数），但要说明其中多少条挪到「可选加固」
    # 结论句要给出**挪走的全部条数**（48），不是只数 should-fix 的那部分
    optional_total = sum(1 for finding in gathered_all
                         if finding.rule_id in optional_rules)
    if optional_total:
        # 3.0-B.7-C：五个数必须是 verdict 的一次完整切分
        #   must-fix ｜ should-fix ｜ optional 拆成「可选加固」（名单内）+「有空再修」｜ ignore
        # 旧式 `should_all - optional_total` 是空转：那 optional_total 条本来就属 optional 档，
        # 不在 should-fix 里，减了又加等于把同一批说了两次（13/83/25/52/17 → 13/108/25/27/17）。
        must_n = sum(1 for f in gathered_all
                     if ac.effective_action(f) and ac.effective_action(f).verdict == "must-fix")
        should_all = sum(1 for f in gathered_all
                         if ac.effective_action(f) and ac.effective_action(f).verdict == "should-fix")
        optional_n = sum(1 for f in gathered_all
                         if ac.effective_action(f) and ac.effective_action(f).verdict == "optional")
        ignore_n = sum(1 for f in gathered_all
                       if ac.effective_action(f) and ac.effective_action(f).verdict == "ignore")
        # C（3.0-B.7）：五段必须互不重叠且相加等于总数。
        # optional 总数是 52，拆成「有空再修 27 + 可选加固 25」——两者都在 optional 里，
        # 所以再拿 should-fix 去减 25 是空转（那 25 条本来就不在 108 里）。
        optional_fine = optional_n - optional_total
        # 4 BOT：负数曾真的印进结论句——"1 条可选加固、-1 条加固建议"，而求和照样成立
        # （1 + (-1) = 0）。任何一项为负都说明分组口径互相打架，必须当场炸，不许印。
        for _name, _value in (("must", must_n), ("should", should_all),
                              ("optional", optional_n), ("ignore", ignore_n),
                              ("hard", optional_total), ("fine", optional_fine)):
            assert _value >= 0, f"结论句分项 {_name} 为负（{_value}）：分组口径不一致"
        total_n = len(gathered_all)
        inputs_n = meta["summary"]["ok"]
        assert (must_n + should_all + optional_fine + optional_total + ignore_n) == total_n,             "结论句五段必须相加等于总数"
        # 这里**不再重算** headline：原来这段会把 decision 里那句覆盖掉，于是
        # `summary_line` 后来加的「另有 N 份读取失败」在 MD/HTML 里永远看不见
        # （2 BOT 黑盒：1 好 + 1 坏 → 结论句只写成功那份）。
        # 数字仍然逐个算，作用只剩"五段是否守恒"的断言。
        # G5：结论句描述的是**可见集合**，所以这条守门也必须按可见数比对。
        # 它原来写死全量，于是 --min-severity 一过滤，守卫自己就炸（口径分叉被它抓到了）。
        _vis = meta.get("min_severity")
        headline_n = total_n if _vis is None else sum(
            len(_visible_findings(item, _vis)) for item in results if item.ok)
        # 有失败份数时 summary_line 说的是「1 份**可判定的**报文共 N 条信号」，
        # 所以两种措辞都要认（2-bot P1：部分失败 + 可见归零时 md 直接崩、产物 0 字节）。
        assert re.search(
            rf"{inputs_n} 份(?:可判定的)?报文共 {headline_n} 条信号", blocks["headline"]
        ), "结论句的成功份数/总数与分组计数不一致：两处口径已经分叉"
    lines.append("## 结论")
    lines.append("")
    lines.append(blocks["headline"])
    lines.append("")
    for scope_line in SCOPE_LINES:
        lines.append(f"> {scope_line}")
    decl = _redact_declaration(meta)
    if decl:
        lines.append(f"> {decl}")
    lines.append("")
    # 动手清单：按**该节 verdict 口径**逐条统计（表内条数必须是动手档的条数，
    # 不能是规则总命中——否则 optional 那几条会被算进"现在就要动手"）
    _vis_ids = _visible_id_set(results, meta.get("min_severity"))
    _scope = gathered_all if _vis_ids is None else [
        f for f in gathered_all if id(f) in _vis_ids]
    actionable = [finding for finding in _scope
                  if ac.effective_action(finding) is not None
                  and ac.effective_action(finding).verdict in ("must-fix", "should-fix")
                  and not ac.is_optional_hardening(finding)]
    per_rule = {}
    for finding in actionable:
        per_rule[finding.rule_id] = per_rule.get(finding.rule_id, 0) + 1
    meta_by_rule = {entry["rule_id"]: entry for entry in blocks["top"]}
    ordered = [entry["rule_id"] for entry in blocks["top"] if entry["rule_id"] in per_rule]
    ordered += [rule_id for rule_id in per_rule if rule_id not in set(ordered)]
    visible_top = []
    for rule_id in ordered[:TOP_LIMIT]:
        count = per_rule[rule_id]
        entry = dict(meta_by_rule.get(rule_id) or {})
        if not entry:
            # 该规则不在 blocks["top"]（被截断或只有 should-fix 的个别命中）→ 直接取 Action 字段
            # 4 BOT：`ac.ACTION_BY_RULE` 这个属性不存在，`hasattr` 让整个分支
            # 静默降级成空壳行（who 落兜底"开发"、how/verify/impact 全空串）。
            # 兜底默认值越多，静默退化越深 —— 这里必须取真的 Action。
            action = ac.ACTIONS.get(rule_id)
            if action is None:
                raise AssertionError(f"规则 {rule_id} 没有 Action 元数据（动手表不许出现空壳行）")
            entry = {
                "rule_id": rule_id,
                "who": action.who,
                "how": action.how,
                "verify": action.verify,
                "impact": action.impact,
            }
        entry["rule_id"] = rule_id
        entry["count"] = count
        # 表内条数是"动手档"口径，故 verdicts 也必须同口径——
        # 否则 3（should-fix 3 / optional 1）里会出现 sum(verdicts)=4 ≠ count=3
        entry["verdicts"] = {}
        for finding in actionable:
            if finding.rule_id != rule_id:
                continue
            action_now = ac.effective_action(finding)
            verdict_now = action_now.verdict if action_now else "optional"
            entry["verdicts"][verdict_now] = entry["verdicts"].get(verdict_now, 0) + 1
        # 4 BOT：行内只写 18，读者会以为整条规则只要修 18 条了事。
        # 落在其它节的条数点出来，读者才知道「另有 N 条是例外」。
        extra = {v: n for v, n in (rule_verdicts.get(rule_id) or {}).items()
                 if v in ("ignore", "optional")}
        if extra:
            _label = {"ignore": "可忽略", "optional": "非必须"}
            where = "「可以忽略」" if "ignore" in extra else "「有空再修」"
            entry["other_note"] = (f"（另有 {sum(extra.values())} 条"
                                   f"{' / '.join(_label[v] for v in sorted(extra))}，见{where}）")
        visible_top.append(entry)
    # 4 BOT：动手表不许出现空壳行（who 落兜底、how/verify/impact 全空）——
    # 那会让"照做"这件事从"具体指引"退化成"一句话"。当场炸，不静默降级。
    for _entry in visible_top:
        missing = [k for k in ("how", "verify", "impact") if not str(_entry.get(k) or "").strip()]
        assert not missing, (f"动手表 {_entry['rule_id']} 缺 {missing}："
                             "空壳行会让读者无从下手")
        assert _entry.get("who") in ac.WHO_ORDER, (
            f"动手表 {_entry['rule_id']} 的 who={_entry.get('who')!r} 不在责任方清单里")
    lines.append(f"## 现在就要动手（{len(actionable)} 条）")
    lines.append("")
    lines.append("> 同一规则可能同时出现在两节：档位按条判定（CSRF / 分析类 cookie 等例外），"
                 "各节只数属于该节档位的条数——所以同一条 finding 不会在两节里重复计数。")
    lines.append("")
    if not blocks["top"]:
        lines.append("（没有必须立刻处理的项）")
    else:
        lines.append("> 排序口径：按**实际后果**排（must-fix 先于 should-fix，同级按责任方），"
                     "不按 severity 字母序，也不按命中数。"
                     "标记「配置矛盾（功能问题）」的条目属于配置自相矛盾、后果是功能失效。")
        lines.append("> 排序：按处置等级 → 风险类别 → 命中数（非按严重度）。")
        lines.append("")
        lines.append("| # | 问题 | 谁改 | 改什么 | 怎么验证 | 不改会怎样 | 命中 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        if not visible_top:
            lines.append("（没有必须立刻处理的项；下方「可选加固」另列）")
            lines.append("")
        for index, entry in enumerate(visible_top, start=1):
            lines.append(
                f"| {index} | {markdown_code(entry['rule_id'])}"
                f" | {entry['who']} | {markdown_cell(entry['how'])}"
                f" | {markdown_code(entry['verify'])}"
                f" | {markdown_cell(entry['impact'])}{_mixed_suffix(entry)} | "
                f"{entry['count']}{entry.get('human_suffix', '')}{entry.get('other_note', '')} |"
            )
    lines.append("")
    # 动手表只列前 N 条规则：截断量必须**算出来**，且口径与表内一致
    # （表里的 count 是该规则全部命中数，可能含 optional 的那部分；
    #   这里的 shown/rest 只在 must/should 的逐条 finding 上算，才与结论句的 13+83 对得上）
    shown_actionable, rest_counts, rest_total = actionable_truncation(actionable, visible_top)
    actionable_rules = {finding.rule_id for finding in actionable}
    if len(visible_top) < len(actionable_rules):
        lines.append(
            f"<details><summary>其余 {rest_total} 条分属以下 {len(rest_counts)} 条规则"
            f"（本表只列前 {len(visible_top)} 条；逐条见 `--json`）</summary>")
        lines.append("")
        lines.append("| 规则 | 动手档命中 |")
        lines.append("| --- | --- |")
        for rule, count in sorted(rest_counts.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"| {markdown_code(rule)} | {count} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    by_verdict = {"ignore": [], "optional": []}
    for finding in blocks["ignorable"]:
        action = ac.effective_action(finding)
        verdict = action.verdict if action is not None else "optional"
        by_verdict.setdefault(verdict, []).append(finding)

    for verdict, heading, prompt in (
        ("ignore", "## 可以忽略", "为什么不必做"),
        ("optional", "## 有空再修", "为什么改了更好但非必须"),
    ):
        group = [finding for finding in by_verdict.get(verdict, [])
                 if finding.rule_id not in optional_rules]
        lines.append(f"{heading}（{len(group)} 条）")
        lines.append("")
        if not group:
            lines.append("（没有这一类）")
            lines.append("")
            continue
        lines.append(f"共 {len(group)} 条，按规则分行说明{prompt}：")
        lines.append("")
        lines.append(f"| 规则 | 条数 | {prompt} |")
        lines.append("| --- | --- | --- |")
        grouped = {}
        for finding in group:
            grouped.setdefault(finding.rule_id, []).append(finding)
        for rule_id in sorted(grouped):
            sample = grouped[rule_id][0]
            reason = ac.ignore_reason(sample)
            # 条数格必须是纯数字（4 BOT 的独立探针按"最后一格是数字"识别明细行）
            lines.append(f"| {markdown_code(rule_id)} | {len(grouped[rule_id])}"
                         f" | {markdown_cell(reason)}"
                         f"{_rule_mixed_suffix(rule_verdicts.get(rule_id))} |")
        lines.append("")

    # 3.0-B（B1）：可选加固分组——只看展示，不动 verdict/severity
    # 注意：report.py 里已有同名函数 all_findings()，这里不抢它的名字
    # 2-bot 6：这里原来用 gathered_all（全量），于是 --min-severity high 下
    # 「可选加固（3 条）」仍列出已被 json 隐藏的 info 条目，而结论句写着「已隐藏 8 条」。
    optional_items = [finding for finding in _scope
                      if finding.rule_id in optional_rules]
    lines.append(f"## 可选加固（{len(optional_items)} 条）")
    lines.append("")
    if not optional_items:
        lines.append("（没有这一类）")
        lines.append("")
    else:
        lines.append("这一组按「是否需要独立的整改排期」划分：它们通常是加固建议，"
                     "不构成立即被攻破的路径。若你的业务在这些点上暴露"
                     "（例如 URL 里带 token、页面依赖 window.opener），"
                     "请以每条明细的 impact 为准优先处理——分档不替你判断后果。")
        lines.append("")
        lines.append("| 规则 | 条数 | severity |")
        lines.append("| --- | --- | --- |")
        grouped_optional = {}
        for finding in optional_items:
            grouped_optional.setdefault(finding.rule_id, []).append(finding)
        for rule_id in sorted(grouped_optional):
            items = grouped_optional[rule_id]
            lines.append(f"| {markdown_code(rule_id)} | {len(items)}"
                         f" | {markdown_cell(items[0].severity)}"
                         f"{_rule_mixed_suffix(rule_verdicts.get(rule_id))} |")
        lines.append("")

    summary = meta["summary"]
    lines.append("## 摘要")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("| --- | --- |")
    lines.append(f"| 输入文件数 | {summary['inputs']} |")
    lines.append(f"| 成功 / 失败 | {summary['ok']} / {summary['failed']} |")
    lines.append(f"| 信号总数 | {summary['findings']} |")
    for severity in SEVERITY_DISPLAY:
        lines.append(f"| severity：{severity} | {summary['severity'][severity]} |")
    for category in CATEGORY_DISPLAY:
        lines.append(f"| category：{category} | {summary['category'].get(category, 0)} |")
    for name in FORMATS:
        lines.append(f"| 格式：{name} | {summary['formats'][name]} |")
    lines.append("")
    lines.append("severity 口径：" + "；".join(
        f"{name} = {SEVERITY_MEANING[name]}" for name in SEVERITY_DISPLAY))
    lines.append("")
    lines.append(
        "severity 与 verdict 是两套坐标：severity 说这条信号有多要紧，"
        "verdict 说该不该动手、由谁动手——同一条规则在不同目标上 verdict 可以不同"
        "（例如 CSRF token cookie 的 HttpOnly 建议会被改成「不要加」）。"
    )
    conflicts = [f for f in all_findings(results)
                 if f.rule_id in CONFIG_CONFLICT_RULES]
    if conflicts:
        kinds = sorted({CONFIG_CONFLICT_RULES[f.rule_id] for f in conflicts})
        lines.append("")
        lines.append(
            f"配置矛盾（功能问题）：{len(conflicts)} 条——"
            + "；".join(kinds)
            + "。这类是「配置自相矛盾导致功能失效」，不是数据泄露。"
        )
    lines.append("")

    if meta.get("aggregate", True):
        lines.append("## 聚合视图")
        lines.append("")
        rows = aggregate_rows(results)
        if not rows:
            lines.append("（没有可聚合的信号）")
        else:
            lines.append("| 规则 | 目标 | 命中 | 涉及文件 | 最高 severity | 处置 | 谁改 | 改什么 |")
            lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
            for row in rows:
                lines.append(
                    f"| {markdown_code(row['rule_id'])} | "
                    f"{markdown_cell(row['target'] + ('（共 %d 条，逐条见 --json）' % row['count'] if row['count'] > 1 else ''))}"
                    f" | {row['count']} | {row['files']} | {row['severity']}"
                    f" | {_verdict_text(row)} | {row['who']}"
                    f" | {markdown_cell(row['how'])} |"
                )
            lines.append("")
            lines.append(
                f"> 聚合只是索引：下面「输入明细」保留全部 "
                f"{len(all_findings(results))} 条 finding 与逐条证据，未删除任何一条。"
            )
        lines.append("")

    lines.append("## 输入明细")
    lines.append("")
    for index, item in enumerate(results, start=1):
        lines.append(f"### {index}. {markdown_code(item.label)}")
        lines.append("")
        if not item.ok:
            lines.append(f"- 状态：解析失败（{markdown_text(item.error or '')}）")
            lines.append("")
            continue
        lines.append(f"- 格式：{item.source_format}")
        lines.append(f"- 通道：{_scheme_text(item.scheme)}")
        lines.append(f"- 事务数：{item.transactions}")
        # 3BOT：适配器**改写过输入**（版本串归一 / 正文不承载 / queryString 忽略）时必须说出来。
        # 证据行保留原文（`h2 200`），但"我们对它做了什么"不能只留在 notes 变量里。
        for note in (item.notes or []):
            lines.append(f"- 输入注记：{markdown_text(note)}")
        shown = _visible_findings(item, meta["min_severity"])
        # 2.4.7-X1：只做**渲染层**合并——同规则同类别（分析类 cookie）收成一行，
        # findings / aggregates / 不变量一律不动，逐条证据仍可用 --json 查到。
        merged_analytics = 0
        if meta.get("aggregate", True):
            # 只统计、不从 shown 里剔除：剔除会让下面的分组拿不到 N，块标题就丢了条数
            merged_analytics = sum(1 for finding in shown if is_analytics_cookie_noise(finding))
        lines.append(f"- 信号：{len(shown)} 条（本文件全部 {len(item.findings)} 条，"
                     f"high {item.counters.get('high', 0)} / medium {item.counters.get('medium', 0)}"
                     f" / low {item.counters.get('low', 0)} / info {item.counters.get('info', 0)}）")
        lines.append("")
        if merged_analytics > 1:
            lines.append(
                f"- 说明：分析类 cookie 的 `cookie.expires-too-long` 已收成一行，"
                f"共 {merged_analytics} 条，逐条见 `--json`（findings 未合并）"
            )
            lines.append("")
        if not shown:
            lines.append("（无可展示信号）")
            lines.append("")
            continue
        detail_groups = []
        for finding in shown:
            if finding.rule_id == "cookie.expires-too-long" and meta.get("aggregate", True):
                category = ac.aggregate_target(finding)
                for group in detail_groups:
                    if group["category"] == category:
                        group["items"].append(finding)
                        break
                else:
                    detail_groups.append({"category": category, "items": [finding]})
            else:
                detail_groups.append({"category": None, "items": [finding]})
        for group in detail_groups:
            finding = group["items"][0]
            category_note = f" · {group['category']}" if group["category"] else ""
            count_note = (f"（共 {len(group['items'])} 条，逐条见 --json）"
                          if len(group["items"]) > 1 else "")
            lines.append(
                f"#### {markdown_code(finding.rule_id)}{category_note}"
                f"（{finding.severity}）{count_note}"
            )
            lines.append("")
            lines.append(f"- where：{finding.where}")
            lines.append(f"- transaction：{finding.transaction}")
            header_text = finding.header if finding.header is not None else "—"
            lines.append(f"- header：{markdown_code(header_text)}")
            if is_long_evidence(finding.evidence):
                lines.append(f"- 证据：{len(finding.evidence)} 字符，已折叠（原文完整保留）")
                lines.append("")
                lines.append("<details><summary>证据（点击展开）</summary>")
                lines.append("")
                lines.append(markdown_code(wrap_long_text(finding.evidence)))
                lines.append("")
                lines.append("</details>")
            else:
                lines.append(f"- 证据：{markdown_code(finding.evidence)}")
            action = ac.effective_action(finding)
            if action is not None:
                lines.append(f"- 处置（verdict）：{action.verdict}"
                             f"（{ac.VERDICT_DISPLAY[action.verdict]}）")
                lines.append(f"- 谁改（who）：{action.who}")
                lines.append(f"- 改什么（how）：{markdown_text(action.how)}")
                lines.append(f"- 怎么验证（verify）：{markdown_text(action.verify)}")
                lines.append(f"- 不改会怎样：{markdown_text(action.impact)}")
            lines.append(f"- 依据：{markdown_text(finding.rationale)}")
            if finding.refs:
                lines.append(f"- 参考：{', '.join(markdown_code(ref) for ref in finding.refs)}")
            lines.append("")

    lines.extend(render_third_party(meta))     # 3.0-B（B2）：第三方建议独立成节
    lines.append("## 证据完整性")
    lines.append("")
    rows = integrity_rows(results)
    if not rows:
        lines.append("无证据完整性告警")
    else:
        lines.append("| 输入 | 事务 | 侧 | 类型 | 内容 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in rows:
            kind = INTEGRITY_KIND_LABEL.get(row["kind"], row["kind"])
            lines.append(
                f"| {markdown_code(row['input'])} | {row['transaction']}"
                f" | {row['where']} | {kind} | {markdown_cell(row['detail'])} |"
            )
        if any(row["kind"] == "invalid-header-line" for row in rows):
            lines.append("")
            lines.append(
                "> 标为「头行不符合语法」的行不符合头部语法，已被排除在解析之外，"
                "相关属性判定可能不完整——请回到抓包原文复核。"
            )
    lines.append("")

    if meta["include_coverage"]:
        lines.append("## 规则覆盖")
        lines.append("")
        stats = _coverage_stats(results)
        lines.append("| 状态 | 条数 |")
        lines.append("| --- | --- |")
        for state in COVERAGE_STATES:
            lines.append(f"| {state} | {stats.get(state, 0)} |")
        lines.append("")
        never = _premise_never_met(results)
        lines.append(
            "> **0 命中要分四种读法**：`clean` 是「判据前提成立、检查后未命中」（确实看过、确实没中）；"
            "`not-applicable` 是「看过前提，判定这条规则对这份输入没意义」（不是没看）；"
            "`not-triggered` 是「规则已启用，但本次输入没触发它的判据」（不是没问题，是没机会判）；"
            "`skipped` 是「证据不足，想看看不了」，**也包含判据前提不可知**"
            "（例如传输方式未知，具体原因见下方 skip 原因表）。四者混着读会把「没测」当成「没问题」。"
        )
        lines.append("")
        if not any(item.ok for item in results):
            # 1 BOT：0 份可用输入时，原实现会把 34 条规则全列成 0/0，
            # 读起来像「这些规则都没被测过」——真实原因是「一份能用的输入都没有」。
            lines.append("（0 份输入可用：没有任何规则被评估，先确认抓包能被解析再谈覆盖）")
            lines.append("")
        elif never:
            lines.append(f"#### 既无命中也无 clean 的规则（{len(never)} 条）")
            lines.append("")
            lines.append("这些规则既没有命中、也没有「看过但没中」；说明它们的判据前提在这批抓包里没成立。"
                         "**这不等于「没有问题」，也不等于「工具没看」**——"
                         "原因要么是不适用（例如没有明文 HTTP 响应、没有 CORS 相关头），"
                         "要么是证据不足（例如通道未知）。要确认风险状态，得补上能让前提成立的样本。")
            lines.append("")
            lines.append("| 规则 | 不适用 | 证据不足 |")
            lines.append("| --- | --- | --- |")
            for rule_id, counter in never:
                lines.append(f"| {markdown_code(rule_id)} | {counter.get('not-applicable', 0)} "
                             f"| {counter.get('skipped', 0)} |")
            lines.append("")
        else:
            lines.append(f"（{len(az.RULE_IDS)} 条规则在这批输入里都至少给出过一次判断）")
            lines.append("")
        skipped = _skipped_rows(results)
        if skipped:
            lines.append("#### skipped 原因（逐条）")
            lines.append("")
            lines.append("| 输入 | 规则 | 原因 |")
            lines.append("| --- | --- | --- |")
            for label, rule_id, reason in skipped:
                lines.append(f"| {markdown_code(label)} | {markdown_code(rule_id)} "
                             f"| {markdown_code(reason)} |")
            lines.append("")
        else:
            lines.append("（没有规则因证据不足被跳过）")
            lines.append("")

    lines.append("## 附录")
    lines.append("")
    lines.append("#### 规则清单")
    lines.append("")
    lines.append("| rule_id | 标题 | 依据 |")
    lines.append("| --- | --- | --- |")
    for rule_id in az.RULE_IDS:
        spec = az.RULE_SPECS[rule_id]
        refs = ", ".join(spec.refs) if spec.refs else "—"
        lines.append(f"| {markdown_code(spec.rule_id)} | {markdown_text(spec.title)} "
                     f"| {markdown_code(refs)} |")
    lines.append("")
    lines.append("#### 已知局限")
    lines.append("")
    for index, limitation in enumerate(KNOWN_LIMITATIONS, start=1):
        lines.append(f"{index}. {markdown_text(limitation)}")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# HTML 渲染（单文件、无外部依赖）
# ---------------------------------------------------------------------------
HTML_STYLE = """
:root { color-scheme: light dark; }
body { font-family: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial,
       "PingFang SC", "Microsoft YaHei", sans-serif; margin: 2rem auto; max-width: 64rem;
       padding: 0 1rem; line-height: 1.6; }
h1 { font-size: 1.6rem; margin-bottom: .25rem; }
h2 { font-size: 1.25rem; margin-top: 2.5rem; border-bottom: 1px solid #8884; padding-bottom: .25rem; }
h3 { font-size: 1.05rem; margin-top: 1.75rem; }
table { border-collapse: collapse; width: 100%; margin: .75rem 0; font-size: .92rem; }
th, td { border: 1px solid #8886; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #8881; white-space: nowrap; }   /* 表头别被挤成竖排（"问/题"）*/
td:first-child { white-space: nowrap; }            /* 序号列 */
td:nth-child(2) code { white-space: nowrap; }      /* 规则 ID 不许断开：客户要按它去搜/去核对 */
code, mark { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .9em; }
code { background: #8882; padding: 0 .2rem; border-radius: 3px;
       overflow-wrap: break-word; word-break: normal; }   /* 不许 break-all：会把 `cookie.missing-secure` 和 URL 逐字拆断，客户复制命令直接跑错 */
mark { background: #ffd76e; color: #111; padding: 0 .15rem; border-radius: 3px;
       white-space: pre-wrap; overflow-wrap: break-word; word-break: normal; }
.meta { color: #888; font-size: .9rem; }
.sev-high { color: #b3261e; font-weight: 600; }
.sev-medium { color: #a15c00; font-weight: 600; }
.sev-low { color: #1b5e20; font-weight: 600; }
.sev-info { color: #1a4f8a; font-weight: 600; }
.err { color: #b3261e; }
"""


def _scheme_text(scheme) -> str:
    """通道的人话写法。判不出来时**写出后果**，不只写"未知"。"""
    if scheme == "https":
        return "https"
    if scheme == "http":
        return "http（明文）"
    return "未判定——HSTS 类规则对本输入未检查"


def _inline_markdown(text: str) -> str:
    """把 `**粗体**` 转成 `<strong>`，其余一律转义。

    只支持这一种行内标记：报告里用到的也只有它。多支持一种标记，就多一条
    "HTML 与 Markdown 各自解释、结果不一致"的路。
    """
    escaped = escape_html(text)
    return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)


def _html_table(headers, rows) -> str:
    parts = ["<table>", "<thead><tr>"]
    parts.extend(f"<th>{escape_html(item)}</th>" for item in headers)
    parts.append("</tr></thead><tbody>")
    for row in rows:
        parts.append("<tr>")
        for cell in row:
            parts.append(f"<td>{cell}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")
    return "".join(parts)


def actionable_truncation(actionable, visible_top):
    """『动手表只列前 N 条』的剩余量，MD/HTML 必须用同一个算法。

    单位必须是 finding 条数：表内 count 是该规则全部命中数（可能含 optional 部分），
    而 actionable 只含 must/should；用 len(actionable) - len(visible_top) 会把
    规则行数当 finding 数相减（data/real 实测：真值 24 条，错算法给 91 条）。
    """
    shown_ids = {entry["rule_id"] for entry in visible_top}
    shown_actionable = sum(1 for finding in actionable if finding.rule_id in shown_ids)
    rest_counts = {}
    for finding in actionable:
        if finding.rule_id in shown_ids:
            continue
        rest_counts[finding.rule_id] = rest_counts.get(finding.rule_id, 0) + 1
    rest_total = sum(rest_counts.values())
    assert shown_actionable + rest_total == len(actionable), "截断说明的两个数必须覆盖全部动手档"
    return shown_actionable, rest_counts, rest_total


def render_html(results, *, meta) -> str:
    summary = meta["summary"]
    head = [
        "<!DOCTYPE html>",
        "<html lang=\"zh-CN\">",
        "<head>",
        "<meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>{escape_html(meta['title'])}</title>",
        f"<style>{HTML_STYLE}</style>",
        "</head>",
        "<body>",
        f"<h1>{escape_html(meta['title'])}</h1>",
        "<p class=\"meta\">"
        f"生成时间：{escape_html(meta['time'])} ｜ "
        f"工具版本：{escape_html(meta['version'])}（规则集 {escape_html(meta.get('ruleset_version', 'unknown'))}，提交 {escape_html(meta.get('commit', 'unknown'))}） ｜ "
        f"https_hint：{escape_html(meta['https_hint'])} ｜ "
        f"输入：{summary['inputs']} 项（成功 {summary['ok']} / 失败 {summary['failed']}）"
        + ("<br>未找到任何可分析文件（检查路径与后缀）" if summary["inputs"] == 0 else "")
        + (f"<br><strong>通道未判定：{summary.get('scheme_unknown', 0)} 项</strong>"
           f"（HSTS 类规则对这些输入未检查——没报不代表没问题；"
           f"用 <code>--https-hint yes/no</code> 可指定"
           + (f"；其中 {_clueful_unknown(results)} 项响应头含 "
              f"<code>Strict-Transport-Security</code> 或 <code>Alt-Svc</code>（含 :443），"
              f"可作为你判断通道的线索，但不是传输层证据"
              if _clueful_unknown(results) else "")
           + "）"
           if summary.get("scheme_unknown") else "")
        + "</p>",
    ]

    blocks = decision_blocks(results, meta)
    body = ["<h2>结论</h2>", f"<p>{escape_html(blocks['headline'])}</p>"]
    decl = _redact_declaration(meta)
    body.append("<blockquote>" + "".join(
        f"<p>{_inline_markdown(scope_line)}</p>" for scope_line in SCOPE_LINES
    ) + (f"<p>{_inline_markdown(decl)}</p>" if decl else "") + "</blockquote>")
    _html_ids = _visible_id_set(results, meta.get("min_severity"))
    split = section_split(results, visible_ids=_html_ids)
    # 节头必须给**该节总数**（121），表格只列前 10 条——两者不是同一个数，
    # 混用会让"节头 10 条"和 Markdown 的"121 条"对不上（3BOT 的跨源等式就是抓这个）。
    # split 已经按 visible_ids 划分过了，这里直接用它的长度。
    _act_n = len(split["actionable"])
    body.append(f"<h2>现在就要动手（{_act_n} 条）</h2>")
    if not blocks["top"]:
        body.append("<p>（没有必须立刻处理的项）</p>")
    else:
        body.append(
            "<p>排序口径：按实际后果排（must-fix 先于 should-fix，同级按责任方），"
            "不按 severity 字母序，也不按命中数。"
            "标记「配置矛盾（功能问题）」的条目属于配置自相矛盾、后果是功能失效。</p>"
        )
        body.append(_html_table(
            ("#", "问题", "谁改", "改什么", "怎么验证", "不改会怎样", "命中"),
            [
                (str(index), f"<code>{escape_html(entry['rule_id'])}</code>",
                 escape_html(entry["who"]), escape_html(entry["how"]),
                 f"<code>{escape_html(entry['verify'])}</code>",
                 escape_html(entry["impact"]),
                 str(entry["count"]) + (f"（人工确认 {entry['human_n']}）"
                                        if entry.get("human_n") else ""))
                for index, entry in enumerate(blocks["top"], start=1)
            ],
        ))
        _, rest_counts_html, rest_total_html = actionable_truncation(split["actionable"], blocks["top"])
        # 1 BOT：这里的触发条件原来还是 len(actionable) > len(top)（finding 数比规则行数），
        # 一条规则命中多条时会印出「其余 0 条」。改成按真正的剩余量判断；
        # 并且 HTML 也要像 Markdown 一样把「其余按规则」列出来——HTML 是交给客户的单文件形态，
        # 只说一句「见下方各输入小节」等于让客户自己去数（2 BOT 指出两个渲染器内容分叉）。
        if rest_total_html:
            body.append(
                f"<details><summary>其余 {rest_total_html} 条分属以下 {len(rest_counts_html)} 条规则"
                f"（本表只列前 {len(blocks['top'])} 条；逐条见 --json）</summary>"
            )
            body.append(_html_table(
                ("规则", "动手档命中"),
                [(f"<code>{escape_html(rule)}</code>", str(count))
                 for rule, count in sorted(rest_counts_html.items(), key=lambda item: (-item[1], item[0]))],
            ))
            body.append("</details>")
    body.append(f"<h2>可以忽略（{len(split['ignore'])} 条）</h2>")
    if split["ignore"]:
        body.append(
            f"<p>共 {len(split['ignore'])} 条，属于加固建议或统计类 cookie 的正常配置，"
            f"不影响可用性；明细见下方各输入小节。其中 "
            f"{blocks['suppressed_analytics']} 条来自分析类 cookie"
            f"（_ga / _gid / _fbp / _hjid / _clck）的过期时间，不计入风险。</p>"
        )
    else:
        body.append("<p>（没有这一类）</p>")
    body.append(f"<h2>有空再修（{len(split['optional_fine'])} 条）</h2>")
    body.append("<p>（没有这一类）</p>" if not split["optional_fine"] else
                "<p>共 %d 条，按规则分行说明为什么改了更好但非必须；明细见下方各输入小节。</p>"
                % len(split["optional_fine"]))
    body.append(f"<h2>可选加固（{len(split['hardening'])} 条）</h2>")
    body.append("<p>（没有这一类）</p>" if not split["hardening"] else
                "<p>这一组按「是否需要独立的整改排期」划分：通常是加固建议，"
                "不构成立即被攻破的路径；明细见下方各输入小节。</p>")

    body.append("<h2>摘要</h2>")
    rows = [
        ("输入文件数", str(summary["inputs"])),
        ("成功 / 失败", f"{summary['ok']} / {summary['failed']}"),
        ("信号总数", str(summary["findings"])),
    ]
    for severity in SEVERITY_DISPLAY:
        rows.append((f"severity：{severity}", str(summary["severity"][severity])))
    for category in CATEGORY_DISPLAY:
        rows.append((f"category：{category}", str(summary["category"].get(category, 0))))
    for name in FORMATS:
        rows.append((f"格式：{name}", str(summary["formats"][name])))
    rows.append(("severity 口径", "；".join(
        f"{name} = {SEVERITY_MEANING[name]}" for name in SEVERITY_DISPLAY)))
    conflicts = [f for f in all_findings(results)
                 if f.rule_id in CONFIG_CONFLICT_RULES]
    if conflicts:
        kinds = sorted({CONFIG_CONFLICT_RULES[f.rule_id] for f in conflicts})
        rows.append(("配置矛盾（功能问题）",
                     f"{len(conflicts)} 条：" + "；".join(kinds)))
    body.append(_html_table(
        ("指标", "值"),
        [(escape_html(name), escape_html(value)) for name, value in rows],
    ))

    if meta.get("aggregate", True):
        body.append("<h2>聚合视图</h2>")
        rows = aggregate_rows(results)
        if not rows:
            body.append("<p>（没有可聚合的信号）</p>")
        else:
            body.append(_html_table(
                ("规则", "目标", "命中", "涉及文件", "最高 severity", "处置", "谁改", "改什么"),
                [
                    (f"<code>{escape_html(row['rule_id'])}</code>",
                     escape_html(row["target"]), str(row["count"]), str(row["files"]),
                     escape_html(row["severity"]),
                     escape_html(ac.VERDICT_DISPLAY[row["verdict_representative"]]),
                     escape_html(row["who"]), escape_html(row["how"]))
                    for row in rows
                ],
            ))
            body.append(
                f"<p>聚合只是索引：下面「输入明细」保留全部 "
                f"{len(all_findings(results))} 条 finding 与逐条证据，未删除任何一条。</p>"
            )

    body.append("<h2>输入明细</h2>")
    for index, item in enumerate(results, start=1):
        body.append(f"<h3>{index}. <code>{escape_html(item.label)}</code></h3>")
        if not item.ok:
            body.append(
                "<p class=\"err\">解析失败："
                f"<code>{escape_html(item.error or '')}</code></p>"
            )
            continue
        for note in (item.notes or []):
            # 3BOT：改写输入必须出现在报告里（版本串归一 / 正文不承载 / queryString 忽略）
            body.append(f"<p class=\"meta\">输入注记：{escape_html(note)}</p>")
        body.append(
            "<p class=\"meta\">"
            f"格式：{escape_html(item.source_format)} ｜ "
            f"通道：{escape_html(_scheme_text(item.scheme))} ｜ "
            f"事务数：{item.transactions} ｜ "
            f"本文件全部信号 {len(item.findings)} 条"
            "（high {h} / medium {m} / low {l} / info {i}）</p>".format(
                h=item.counters.get("high", 0), m=item.counters.get("medium", 0),
                l=item.counters.get("low", 0), i=item.counters.get("info", 0),
            )
        )
        shown = _visible_findings(item, meta["min_severity"])
        if not shown:
            body.append("<p>（无可展示信号）</p>")
            continue
        for finding in shown:
            severity_class = f"sev-{escape_html(finding.severity)}"
            body.append(
                f"<h4><code>{escape_html(finding.rule_id)}</code> "
                f"<span class=\"{severity_class}\">{escape_html(finding.severity)}</span></h4>"
            )
            header_text = finding.header if finding.header is not None else "—"
            action = ac.effective_action(finding)
            # 证据：先转义，再用 <mark> 高亮；绝不进 href/src/事件属性
            if is_long_evidence(finding.evidence):
                evidence = (
                    "<details><summary>证据（"
                    + str(len(finding.evidence))
                    + " 字符，点击展开）</summary><pre>"
                    + escape_html(wrap_long_text(finding.evidence))
                    + "</pre></details>"
                )
            else:
                evidence = f"<mark>{escape_html(finding.evidence)}</mark>"
            body.append(_html_table(
                ("字段", "值"),
                [
                    ("where", escape_html(finding.where)),
                    ("transaction", str(finding.transaction)),
                    ("header", f"<code>{escape_html(header_text)}</code>"),
                    ("证据", evidence),
                    ("处置", escape_html(
                        f"{action.verdict}（{ac.VERDICT_DISPLAY[action.verdict]}）"
                    ) if action is not None else "—"),
                    ("谁改", escape_html(action.who) if action is not None else "—"),
                    ("改什么", escape_html(action.how) if action is not None else "—"),
                    ("怎么验证", f"<code>{escape_html(action.verify)}</code>"
                                if action is not None else "—"),
                    ("不改会怎样", escape_html(action.impact) if action is not None else "—"),
                    ("依据", escape_html(finding.rationale)),
                    ("参考", escape_html(", ".join(finding.refs)) if finding.refs else "—"),
                ],
            ))

    body.append("<h2>证据完整性</h2>")
    rows = integrity_rows(results)
    if not rows:
        body.append("<p>无证据完整性告警</p>")
    else:
        body.append(_html_table(
            ("输入", "事务", "侧", "类型", "内容"),
            [
                (f"<code>{escape_html(row['input'])}</code>", str(row["transaction"]),
                 escape_html(row["where"]),
                 escape_html(INTEGRITY_KIND_LABEL.get(row["kind"], row["kind"])),
                 f"<code>{escape_html(row['detail'])}</code>")
                for row in rows
            ],
        ))
        if any(row["kind"] == "invalid-header-line" for row in rows):
            body.append(
                "<p>标为「头行不符合语法」的行不符合头部语法，已被排除在解析之外，"
                "相关属性判定可能不完整——请回到抓包原文复核。</p>"
            )

    if meta["include_coverage"]:
        body.append("<h2>规则覆盖</h2>")
        stats = _coverage_stats(results)
        body.append(_html_table(
            ("状态", "条数"),
            [(escape_html(state), str(stats.get(state, 0))) for state in COVERAGE_STATES],
        ))
        never = _premise_never_met(results)
        body.append(
            "<blockquote><p><strong>0 命中要分四种读法</strong>：<code>clean</code> 是"
            "「判据前提成立、检查后未命中」（确实看过、确实没中）；<code>not-applicable</code> 是"
            "「看过前提，判定这条规则对这份输入没意义」（不是没看）；<code>not-triggered</code> 是"
            "「规则已启用，但本次输入没触发它的判据」（不是没问题，是没机会判）；<code>skipped</code> 是"
            "「证据不足，想看看不了」，<strong>也包含判据前提不可知</strong>"
            "（例如传输方式未知，具体原因见下方 skip 原因表）。四者混着读会把「没测」当成「没问题」。</p></blockquote>"
        )
        if not any(item.ok for item in results):
            body.append("<p>（0 份输入可用：没有任何规则被评估，先确认抓包能被解析再谈覆盖）</p>")
        elif never:
            body.append(f"<h3>既无命中也无 clean 的规则（{len(never)} 条）</h3>")
            body.append("<p>这些规则既没有命中、也没有「看过但没中」；说明它们的判据前提在这批抓包里没成立。"
                        "<b>这不等于「没有问题」，也不等于「工具没看」</b>——原因要么是不适用"
                        "（例如没有明文 HTTP 响应、没有 CORS 相关头），要么是证据不足（例如通道未知）。"
                        "要确认风险状态，得补上能让前提成立的样本。</p>")
            body.append(_html_table(
                ("规则", "不适用", "证据不足"),
                [(f"<code>{escape_html(rule_id)}</code>",
                  str(counter.get("not-applicable", 0)), str(counter.get("skipped", 0)))
                 for rule_id, counter in never],
            ))
        else:
            body.append(f"<p>（{len(az.RULE_IDS)} 条规则在这批输入里都至少给出过一次判断）</p>")
        skipped = _skipped_rows(results)
        if skipped:
            body.append("<h3>skipped 原因（逐条）</h3>")
            body.append(_html_table(
                ("输入", "规则", "原因"),
                [
                    (f"<code>{escape_html(label)}</code>",
                     f"<code>{escape_html(rule_id)}</code>",
                     f"<code>{escape_html(reason)}</code>")
                    for label, rule_id, reason in skipped
                ],
            ))
        else:
            body.append("<p>（没有规则因证据不足被跳过）</p>")

    body.append("<h2>附录</h2>")
    body.append("<h3>规则清单</h3>")
    body.append(_html_table(
        ("rule_id", "标题", "依据"),
        [
            (f"<code>{escape_html(rule_id)}</code>",
             escape_html(az.RULE_SPECS[rule_id].title),
             escape_html(", ".join(az.RULE_SPECS[rule_id].refs)
                         if az.RULE_SPECS[rule_id].refs else "—"))
            for rule_id in az.RULE_IDS
        ],
    ))
    body.append("<h3>已知局限</h3>")
    body.append("<ol>")
    for limitation in KNOWN_LIMITATIONS:
        body.append(f"<li>{escape_html(limitation)}</li>")
    body.append("</ol>")

    tail = ["</body>", "</html>", ""]
    return "\n".join(head + body + tail)


# ---------------------------------------------------------------------------
# 公共入口
# ---------------------------------------------------------------------------
CONFIRM_KEY_RE = re.compile(r"^([a-z][a-z0-9.\-]+)@([^@]+)@(.+)$")


class ConfirmError(Exception):
    """人工确认清单本身有问题（格式错 / 有匹配不到的键）。"""


def confirm_key(item, finding) -> str:
    """比对键：``规则 @ 输入标签 @ 位置``。

    `where` 是解析器给的位置串（请求行 / 响应状态行 / 头名），比事务序号稳：
    同一事务里同一规则可能命中多处，只用序号会把它们一并标成"人工确认"——
    实测一次确认被记成 2 条。**确认到哪一条，必须精确到哪一条。**
    """
    where = (finding.where or "-").replace("@", "＠")
    # 同一事务、同一位置仍可能命中多条（例：一个响应里三个 cookie 都缺 Secure）。
    # 再带 8 位证据指纹，确认才精确到"这一条"，不会一确认就标一片。
    digest = hashlib.sha1((finding.evidence or "").encode("utf-8")).hexdigest()[:8]
    return f"{finding.rule_id}@{item.label}@{where}#{digest}"


def apply_confirm(results, path) -> dict:
    """把人工确认清单打到 findings 上。

    设计取舍：
    * 只标 ``verified_by``，**不改证据、不改档位**——人工确认是"我们看过这条"，
      不是"这条更重要"；
    * 清单里有、树上没有的键 → 抛 :class:`ConfirmError`（写错规则名或输入被换掉
      时必须红，否则客户会以为"已经确认过");
    * 不传 ``--confirm`` 时，任何 finding 都不得出现 ``verified_by=human``。
    """
    raw = Path(path).read_text(encoding="utf-8")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfirmError(f"确认清单不是合法 JSON：{exc}") from exc
    keys = payload.get("confirmed") if isinstance(payload, dict) else payload
    if not isinstance(keys, list) or not keys:
        raise ConfirmError("确认清单里没有 confirmed 数组（或为空）")
    wanted = set()
    for key in keys:
        if not isinstance(key, str) or not CONFIRM_KEY_RE.match(key):
            raise ConfirmError(f"确认键格式不对：{key!r}（应为 rule_id@输入标签@位置）")
        wanted.add(key)
    seen = set()
    for item in results:
        tagged = []
        for finding in item.findings:
            key = confirm_key(item, finding)
            if key in wanted:
                seen.add(key)
                tagged.append(dataclasses.replace(finding, verified_by="human"))
            else:
                tagged.append(finding)
        item.findings = tagged
    missing = sorted(wanted - seen)
    if missing:
        raise ConfirmError("确认清单里有 {} 个键匹配不到任何 finding：{}".format(
            len(missing), ", ".join(missing[:5])))
    return {"count": len(seen), "source": Path(path).name}


def collect_results(inputs, *, https_hint="auto"):
    """批量分析：返回 ``(results, roots)``。目录展开规则见 :func:`collect_inputs`。"""
    roots = [Path(item) for item in inputs]
    results = []
    _SKIPPED_DIRS.clear()
    for path in collect_inputs(inputs, skipped=_SKIPPED_DIRS):
        results.append(
            analyze_input(path, _relative_label(path, roots), https_hint=https_hint)
        )
    return results, roots


def build_report(inputs, *, https_hint="auto", min_severity=None, fmt="markdown",
                 title=None, include_coverage=True, timestamp=None,
                 aggregate=True, confirm_info=None, fail_on=None) -> str:
    """渲染一份报告（Markdown 或 HTML），返回文本；不做任何 I/O 之外的副作用。"""
    if fmt not in ("markdown", "html"):
        raise ValueError(f"未知输出格式 {fmt!r}；支持 markdown / html")
    if min_severity is not None and min_severity not in SEVERITY_ORDER:
        raise ValueError(f"未知严重度 {min_severity!r}")

    results, _roots = collect_results(inputs, https_hint=https_hint)

    meta = {
        "title": title or "CyberMate 分析报告",
        "time": _now_text(timestamp),
        "version": tool_version(),
        "ruleset_version": ruleset_version(),
        "commit": git_commit(),
        "https_hint": https_hint,
        "min_severity": min_severity,
        "fail_on": fail_on,
        "include_coverage": include_coverage,
        "aggregate": aggregate,
        "summary": summarize(results),
    }
    if confirm_info is not None:
        meta["confirm"] = confirm_info
        meta["summary"]["human_confirmed"] = confirm_info["count"]
    if fmt == "html":
        return bound_line_lengths(render_html(results, meta=meta))
    return bound_line_lengths(render_markdown(results, meta=meta))


# ── 遮罩（3.0-C）────────────────────────────────────────────────────────────
# 报告是要发给客户的。原样带出 `Set-Cookie: sess=TOPSECRET` 等于把凭据散出去
# （实测一份 3 输入的报告里，会话值在 md 出现 5 次、json 13 次）。
# 本项目判的是 Cookie 的**名字与属性**（HttpOnly / Secure / SameSite / 前缀），
# 从不判值，所以遮值对任何规则都没有影响。
_REDACT_HEADERS = ("set-cookie:", "cookie:", "authorization:", "proxy-authorization:")
# 值边界只按**协议**判，不按容器判（1.7 遮罩契约 §1）。
# 边界只有两个：`;`（属性分隔符）与空白；`"…"` 走引号分支（RFC 6265 §4.1.1 允许）。
# `|` `}` `]` 反引号 `<` `>` `,` `\` 全部**允许出现在值里**——把它们排除出字符类会让值在
# 第一个同形字符处被截断，遮成 `REDACTED|<尾>`：既泄露值尾，又破坏 Markdown 表格
# （md 把值里的 `|` 转义成 `\|`，在已渲染文本上做替换会把反斜杠一起吃掉、留下裸 `|`）。
# `,` 与 `\` 严格说不合规，但**宁多遮不漏遮**：合规值里不该出现它们，出现了就说明
# 我们在看一条畸形报文，此时把它当边界等于把尾巴当"另一个东西"放过去。
# 只保留空白作边界：空白后没有 `name=` 的残片不是值（`Set-Cookie: a=1 b=2` 这类畸形头
# 的尾巴仍会留下）——这是已知残留，记在批次报告的"已知局限"里，不在这里悄悄扩大射程。
# 容器定界交给渲染器（它本来就在做转义），遮罩只处理**数据层**字符串，见 `redact_results()`。
_COOKIE_TOKEN_RE = re.compile(
    r'(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64})=("[^"]*"|[^;\s"]+)')
# Cookie 的**属性**不是值：Path=/、Domain=.x.com、Max-Age=3600 必须原样保留，
# 否则报告里的"属性是否设置"就没法复核了（而本项目判的正是属性）。
_COOKIE_ATTRIBUTES = frozenset({
    "path", "domain", "expires", "max-age", "samesite", "secure", "httponly",
    "priority", "partitioned", "version", "comment", "samesite=lax",
})


_REDACT_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(set-cookie|cookie|proxy-authorization|authorization)\s*:\s*([^\x0a\x0d]+)")


def _mask_token(m, *, allow_attribute: bool = False) -> str:
    """遮掉一个 `name=value` 的值；`allow_attribute` 为真时名字命中属性表的放行。"""
    name = m.group(1)
    value = m.group(2)
    if allow_attribute and name.lower() in _COOKIE_ATTRIBUTES:
        return m.group(0)                     # 属性不是值，保留
    # 带引号的值是 RFC 6265 §4.1.1 允许的形态（`cookie-value = DQUOTE *cookie-octet DQUOTE`），
    # 必须整串（含引号）一起替换；否则引号被当成非法字符，值一条都不遮。
    bare = value[1:-1] if len(value) >= 2 and value[0] == '"' and value[-1] == '"' else value
    # 模板里的占位值（`sid=...` / `sid=<值>`）不是真凭据：遮了会把
    # 「例如 Set-Cookie: sid=...; Secure」这种可以照抄的示例也毁掉。
    if set(bare) <= {".", "<", ">", "*", "x", "X", "…"}:
        return m.group(0)
    # `<值>` / `<TOKEN>` / `<your-token>` 这类尖括号占位也是模板，不是凭据：
    # 保护集合只认得 `<>` 两个字符，`<值>` 里的汉字不在里面，会漏护（2-bot 实测）。
    if len(bare) >= 2 and bare[0] == "<" and bare[-1] == ">":
        return m.group(0)
    return name + "=REDACTED"


def _split_cookie_segments(text: str):
    """按 `;` 分段，但**引号内的 `;` 不算分隔符**（`a="x;y"; Path=/` 是一段值 + 一段属性）。"""
    segments, buf, in_quote = [], [], False
    for ch in text:
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch == ";" and not in_quote:
            segments.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    segments.append("".join(buf))
    return segments


def _redact_pairs(text: str, *, attribute_whitelist: bool) -> str:
    """按**位置**遮值——属性白名单只对 `;` 之后的段生效。

    `Set-Cookie: path=SECRET; Path=/` 里出现两个 `path/Path`：第一个是**cookie 名**，
    第二个才是属性。1.6 按名字放行，于是第一个也被跳过，**值一个字符都没遮**。
    `path` `domain` `secure` `max-age` `version` `priority` `comment` 全是合法 cookie 名，
    所以"按名字判"根本不成立；只有"排在非首位"才是属性的判据。

    请求头 `Cookie:` 没有属性段（`a=1; b=2` 里两个都是 cookie），传 `attribute_whitelist=False`。
    """
    segments = _split_cookie_segments(text)
    masked = []
    for idx, seg in enumerate(segments):
        # idx==0 一律当值；只有 ; 之后的段才允许走属性白名单
        allow = bool(attribute_whitelist) and idx > 0
        masked.append(_COOKIE_TOKEN_RE.sub(
            lambda m, a=allow: _mask_token(m, allow_attribute=a), seg))
    return ";".join(masked)


def _redact_match(m) -> str:
    name = m.group(1)
    body = m.group(2)
    low = name.lower()
    if low.endswith("authorization"):
        # `Scheme credential [其余文字]`：只换掉凭据这一个 token，**其余原样保留**。
        # 旧实现 `body.split()` 后只拼回前两段，会把紧跟的说明文字一起吃掉
        # （实测 `Authorization: Bearer *** 只保留业务参数` 的后半句被删）。
        parts = body.split(None, 2)
        if len(parts) >= 2:
            rest = f" {parts[2]}" if len(parts) > 2 else ""
            # 同一行可能还有第二个 `Authorization:`（畸形但确实会出现）：
            # 外层 `re.sub` 已越过该位置，不对 rest 再扫一遍，第二段凭据会原样留下。
            if rest and _REDACT_HEADER_RE.search(rest):
                rest = _REDACT_HEADER_RE.sub(_redact_match, rest)
            return f"{name}: {parts[0]} REDACTED{rest}"
        return f"{name}: REDACTED"
    # 只有 Set-Cookie 有属性段；`Cookie:` 请求头里每个 name=value 都是 cookie。
    return f"{name}: " + _redact_pairs(body, attribute_whitelist=(low == "set-cookie"))


# 1.7 决策 ①-②：URL 查询参数的值**不遮**，所以这里不再有 URL 参数遮罩层。
# 删掉的三个符号（`_URL_SENSITIVE_PARAMS` / `_URL_PARAM_RE` / `_redact_url_params`）
# 只服务于遮罩，删后无引用。检测"会话参数出现在 URL 里"是 analyzer 的规则
# （`request.sensitive-param-in-url`），与遮罩无关，仍照常工作。


def redact_text(text: str) -> str:
    """遮掉 Cookie / `Authorization` 凭据的**值**，保留名字与属性。

    **必须全篇搜，不能只看行首**：报告里的证据长这样——
    `| 3 | cookie.missing-httponly | 后端 | … Set-Cookie: sess=TOPSECRET … |`，
    行首是表格序号，按行首判会一条都遮不到（第一版就是这么错的）。

    **URL 查询参数的值不遮**（1.7 决策 ①-②，见 `SCOPE_LINES`）：
    规则判的就是「哪个参数带了会话」，值本身是证据主体；遮掉会让证据不可复核，
    与"证据必须是输入子串、可逐字核对"这条铁律直接冲突。
    代价是 URL 里若真有凭据，`--redact` 不会替你遮——报告里对此有明文告警。
    """
    return _REDACT_HEADER_RE.sub(_redact_match, text)


def count_sensitive_values(results) -> int:
    """统计 `--redact` **会替换多少处值**——口径就是真跑一遍遮罩，不另立判据。

    旧实现用 `_COOKIE_TOKEN_RE.findall` 数 `name=value`，把**属性**也算进来
    （`Set-Cookie: sid=X; Path=/; Max-Age=3600` 数成 3 处），告警因此虚高；
    而属性根本不会被遮。同一份逻辑出数才可能对得上——所以这里直接复用 `_redact_str`。
    """
    total = 0
    for item in results:
        if not item.ok:
            continue
        for finding in item.findings:
            for text in (finding.evidence or "", finding.title or "",
                         finding.rationale or ""):
                total += _redact_str(text)[1]
        for pair in (getattr(item, "skipped", None) or []):
            if isinstance(pair, (tuple, list)) and len(pair) == 2:
                total += _redact_str(pair[1])[1]
        for note in (getattr(item, "notes", None) or []):
            total += _redact_str(note)[1]
    return total


def _redact_str(text) -> tuple:
    """数据层遮罩单串；返回 ``(新文本, 新增替换处数)``。

    替换处数用 ``REDACTED`` 出现次数的差值度量——**已经在语料里被预遮过的值**
    （`sid=REDACTED`）不会产生新替换，差值为 0，不会被算成"遮了一处"。
    """
    if not text or not isinstance(text, str):
        return text, 0
    new = redact_text(text)
    if new == text:
        return text, 0
    return new, max(0, new.count("REDACTED") - text.count("REDACTED"))


def _redact_deep(value, counter):
    """递归遮罩 list / tuple / dict 里的字符串（保持容器形状）。"""
    if isinstance(value, str):
        new, n = _redact_str(value)
        counter[0] += n
        return new
    if isinstance(value, list):
        return [_redact_deep(v, counter) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact_deep(v, counter) for v in value)
    if isinstance(value, dict):
        return {k: _redact_deep(v, counter) for k, v in value.items()}
    return value


def redact_results(results) -> tuple:
    """**数据层**遮罩：在渲染之前把结果对象里的敏感值换掉。

    为什么必须在数据层（1.7 遮罩契约 §1）
    ------------------------------------
    容器定界与值定界是两件事。md 会把值里的 ``|`` 转义成 ``\\|``，html / json 各自转义——
    在**已渲染文本**上做正则替换，无法区分"容器分隔符"与"值里的同形字符"：
    实测值含 ``|`` 时，文本层正则吃掉反斜杠、留下裸 ``|``，**既泄露值尾又破坏表格**。

    分两步之后：①渲染器负责按容器转义（它本来就在做）；②遮罩只处理容器无关的
    **数据字符串**，值边界按协议判（Cookie 见 RFC 6265 §4.1.1）。

    返回 ``(替换总处数, 证据被改写的 finding 条数)``。
    第二个数是**对外声明**要用的：证据被改写后不再与输入逐字相同，读者必须知道。
    """
    counter = [0]
    rewritten = 0
    for item in results:
        findings = getattr(item, "findings", None) or []
        if findings:
            # Finding 是 frozen dataclass：用 dataclasses.replace 造新对象，
            # 不原地改（原地改会抛 FrozenInstanceError）。
            new_findings = []
            for finding in findings:
                before = finding.evidence
                evidence = _redact_deep(before, counter)
                title = _redact_deep(finding.title, counter)
                rationale = _redact_deep(finding.rationale, counter)
                if evidence != before:
                    rewritten += 1
                new_findings.append(dataclasses.replace(
                    finding, evidence=evidence, title=title, rationale=rationale))
            item.findings = new_findings
        skipped = getattr(item, "skipped", None) or []
        if skipped:
            item.skipped = [_redact_deep(pair, counter) for pair in skipped]
        if getattr(item, "notes", None):
            item.notes = _redact_deep(item.notes, counter)
        if getattr(item, "integrity", None):
            item.integrity = _redact_deep(item.integrity, counter)
        if getattr(item, "message_warnings", None):
            item.message_warnings = _redact_deep(item.message_warnings, counter)
    return counter[0], rewritten


def _redact_declaration(meta) -> str:
    """``--redact`` 改写证据时的**对外声明**（单一来源，md / html 共用）。

    没有改写就返回空串——**没改写不声明**，否则每份对外件都挂一句无关的话，
    读者会开始忽略这一段。
    """
    red = (meta or {}).get("redacted") or {}
    if not red.get("evidence_rewritten"):
        return ""
    return (f"**证据改写**：{red['evidence_rewritten']} 条 finding 的 evidence 已把凭据值"
            f"替换为 `REDACTED`（本次共替换 {red['count']} 处值；名字与属性保留）——"
            "这些条目的证据**不再是输入原文的子串**，逐字复核会失败；"
            "核对方法：把 `REDACTED` 换回原值后与输入比对。"
            "注意 `REDACTED` 在产物里出现的次数会**多于**替换处数（同一证据在多处重复呈现）。")


def _exit_gate_block(results, meta) -> dict:
    """4BOT-4：`--fail-on` 判的是**过滤前**集合，这件事必须在产物里写明，
    否则 CI 看到 rc=1、翻遍报告找不到那条 medium，只会以为报告坏了。

    hits = 触发门禁的条数（全量口径，即 exit_code 用的那个数）；
    visible_hits = 其中**报告里能看到**的条数（再叠加 --min-severity）。
    """
    fail_on = meta["fail_on"]
    threshold = SEVERITY_ORDER[fail_on]
    evaluated = sum(1 for item in results if item.ok)
    hits = 0
    visible_hits = 0
    for item in results:
        if not item.ok:
            continue
        for finding in item.findings:
            if SEVERITY_ORDER[finding.severity] >= threshold:
                hits += 1
        for finding in _visible_findings(item, meta.get("min_severity")):
            if SEVERITY_ORDER[finding.severity] >= threshold:
                visible_hits += 1
    return {
        "fail_on": fail_on,
        "basis": "pre-filter",
        # 4-bot：空输入 / 全失败时 rc=2 表示"没有结论"，但 hits=0 会被读成
        # "评估过、没触发"。判不出就说判不出 —— 用 applicable 标出来。
        "applicable": evaluated > 0,
        "hits": hits,
        "visible_hits": visible_hits,
        "note": ("门禁按过滤前集合判定：hits 是触发门禁的总条数，"
                 "visible_hits 是报告里实际能看到的条数；两者不等说明"
                 "--min-severity 隐藏了触发项") if evaluated else
                "没有可判定的输入，门禁未评估（rc=2 的含义是没有结论，不是通过）",
    }


def build_json_text(results, meta, *, redact: bool = False,
                    aggregate: bool = True) -> str:
    """``--format json``：findings 与 aggregates 都必须有，聚合不得替代明细。

    ``aggregate=False``（``--no-aggregate``）时键保留但置空（``aggregates: []``），
    并在 ``meta.aggregate`` 显式写 ``False``：
    - 键恒在 ⇒ 「findings 与 aggregates 都必须有」的契约对机器消费者仍然成立；
    - 置空 + 显式标记 ⇒ flag 有出口，下游能区分「按你要的关掉了」与「没算出聚合」。
    （此前 JSON 完全无视该 flag，三格式里只有 md/html 生效，属 4BOT-1 同族的死参数。）

    **JSON 必须逐字段遮罩，不能对序列化后的文本做正则替换**：
    实测证据里带一个引号（`Set-Cookie: s="onerror=...`）时，文本级遮罩会把
    外层字符串的闭合引号一起吃掉，产出非法 JSON（下游直接解析失败）。
    结构化输出只能在数据层改写。
    """
    def _r(value):
        return redact_text(value) if (redact and isinstance(value, str)) else value
    # 3BOT：`notes` 曾经是"只写字段"——loader 写了、report 复制了、**没有任何地方读它**，
    # 而附录还写着"记进 notes"。处理过程不显示，等于只回溯了一半。
    include_cov = bool(meta.get("include_coverage", True))
    if _SKIPPED_DIRS:
        # P4-5：not analyzed 的条目必须留痕，否则调用方只看 JSON 会以为整棵树都分析过了。
        # total 是数出来的，items 只列前 50 —— 封顶不能变成新的静默。
        _entries = sorted(_SKIPPED_DIRS, key=lambda item: item["path"])
        meta["skipped_files"] = {
            "total": len(_entries),
            "shown": min(50, len(_entries)),
            "items": _entries[:50],
        }
    inputs = [{
        "label": item.label,
        "format": item.source_format,
        "ok": bool(item.ok),
        # 2BOT-3：ok=false 却不给原因，调用方无从追溯。对象上早就有 error 字段，
        # 只是没导出——属于出口缺失，不是判定错误。
        "error": getattr(item, "error", None),
        "transactions": item.transactions,
        "notes": list(item.notes or []),
        "sha256": input_digest(item.path),
        "scheme": getattr(item, "scheme", None) or "unknown",
        "body_truncated": getattr(item, "body_truncated", None),
        "body_declared_bytes": getattr(item, "body_declared_bytes", None),
        "body_available_bytes": getattr(item, "body_available_bytes", None),
    } for item in results]
    if include_cov:
        # v1.5：逐规则覆盖状态。字段放在这里、**受 --no-coverage 控制**——
        # 否则开关只对 MD/HTML 生效，JSON 消费者拿不到同一个承诺（4 BOT 实测两次输出字节数相同）。
        for entry, item in zip(inputs, results):
            if item.ok:
                entry["coverage"] = dict(item.coverage)
    findings = []
    for item in results:
        if not item.ok:
            continue
        for finding in _visible_findings(item, meta.get("min_severity")):
            # 2.4.4-P0：必须用 effective_action（target-aware），否则明细里还是通用模板值
            action = ac.effective_action(finding)
            findings.append({
                "input": item.label,
                "rule_id": finding.rule_id,
                "verified_by": getattr(finding, "verified_by", "tool"),
                # 写进 JSON 是为了让客户能**复制这一串**去做人工确认清单，
                # 否则只能读源码猜格式（`--confirm` 的输入契约就该是输出给的）。
                "confirm_key": confirm_key(item, finding),
                "severity": finding.severity,
                "category": finding.category,
                # 标题按 finding 走，不按 spec：`missing-hsts` 有"未声明/无效/被关闭"
                # 三种形态，用一句静态标题覆盖三态就会在 JSON 里说谎。
                "title": _r(finding.title),
                "where": finding.where,
                "transaction": finding.transaction,
                "header": _r(finding.header),
                "evidence": _r(finding.evidence),
                "rationale": _r(finding.rationale),
                "refs": list(finding.refs),
                "verdict": action.verdict if action else "optional",
                "who": action.who if action else "—",
                "how": _r(action.how) if action else "—",
                "verify": _r(action.verify) if action else "—",
                "impact": _r(action.impact) if action else "—",
            })
    def _redact_deep(obj):
        """递归遮罩结构里的所有字符串（top_actions / decision 的 evidence 走的是另一条路径，
        逐字段白名单会漏——实测 `--redact` 后 `top_actions[].evidence` 仍是明文）。"""
        if isinstance(obj, dict):
            return {k: _redact_deep(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_redact_deep(v) for v in obj]
        return redact_text(obj) if (redact and isinstance(obj, str)) else obj

    decision = decision_blocks(results, meta)
    decision_payload = {
        "headline": decision["headline"],
        "top_actions": decision["top"],
        "ignorable_count": len(decision["ignorable"]),
        "suppressed_analytics": decision["suppressed_analytics"],
    }
    payload = {
        "third_party": _third_party_payload(meta),
        "meta": {key: meta[key] for key in
                 ("title", "time", "version", "ruleset_version", "commit",
                  "confirm", "https_hint", "min_severity", "redacted",
                  "redact_scope", "aggregate")
                 if key in meta},

        "summary": meta["summary"],
        # 4.1：格式清单从 error 文案挪到这里（一次），error 只留一句。
        "supported_formats": ld.describe_formats(),
        # P4-5：展开器跳过的条目必须出现在产物顶层，否则只有 JSON 的下游会以为整棵树都分析了。
        **({"skipped_files": meta["skipped_files"]}
           if meta.get("skipped_files") else {}),
        # 4 BOT：`coverage` 里的裸字符串 clean 会被下游读成「已确认无风险」。
        # 语义必须机器可读地跟数据一起走，不能指望客户去翻文档。
        **({"coverage_legend": {
            "hit": "判据成立且命中，见 findings[]",
            "clean": "判据前提成立、检查后未命中（确实看过、确实没中）",
            "not-applicable": "看过前提，判定该规则对本输入没意义（不是没看，也不是没问题）",
            "not-triggered": "规则已启用，但本次输入没有触发它的判据（不是没问题，是没机会判）",
            "skipped": "证据不足，想看看不了；也包含判据前提不可知（如传输方式未知）。逐条原因见 skip_reasons[]",
        }} if include_cov else {}),
        # 4 BOT 第七件：`skipped` 的理由原来只进 Markdown/HTML 的「skipped 原因」节，
        # JSON 的 coverage 只有一个裸字符串 "skipped" —— 下游（CI、看板、客户脚本）
        # 问「为什么这条没查」答不出。**答案在渲染层、不在数据层**，属出口缺失，不是判定错误。
        # 数据源与 md/html 同一处 `_skipped_rows()`，保证三份产物同源、不各造一份。
        **({"skip_reasons": [
            {"input": label, "rule_id": rule_id, "reason": _r(reason)}
            for label, rule_id, reason in _skipped_rows(results)
        ]} if include_cov else {}),
        "decision": _redact_deep(decision_payload),
        "top_actions": _redact_deep(decision_payload["top_actions"]),
        # 4 BOT：`verdict_default` 与 `findings[].verdict` 平级躺着，任何 `grep verdict`
        # 的下游都会抓错字段——实测危害是把 CSRF token cookie 的 HttpOnly 建议当必修执行，
        # 前端读不到 token、防护直接失效。**文档约束人，约束不了 grep。**
        # 所以键名里不要出现 verdict：默认档叫 default_level，判定只叫 findings[].verdict。
        "rule_catalog": {
            rule_id: {
                "default_level": action.verdict,
                "default_level_note": ("该规则在默认前提下的档位（**不是判定**）；"
                                       "实际处置以 findings[].verdict 为准"
                                       "（RO 降档、COEP+COOP 升档等按条变化）"),
                "who": action.who,
                "how": action.how,
                "verify": action.verify,
                "impact": action.impact,
            }
            for rule_id, action in ac.ACTIONS.items()
        },
        "aggregates": aggregate_rows(results) if aggregate else [],
        "inputs": inputs,
        "findings": findings,
        **({"exit_gate": _exit_gate_block(results, meta)} if meta.get("fail_on") else {}),
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def write_report(text: str, path, *, inputs=()) -> None:
    """把报告写到文件（UTF-8、LF 换行，便于跨平台 diff）。

    两个安全约束（实测出来的）：
    * **不许覆盖输入**：`report 抓包.raw -o 抓包.raw` 会把客户原始抓包换成报告，
      等于毁证据；发现同路径直接拒绝。
    * **目标不可写要干净报错**：`-o 指向目录` 原来抛 PermissionError traceback。
    """
    target = Path(path)
    try:
        target_resolved = target.resolve()
    except OSError:
        target_resolved = target.absolute()
    for item in inputs:
        try:
            source = Path(item).resolve()
        except OSError:
            continue
        if source == target_resolved and source.is_file():
            raise ReportWriteError(
                f"拒绝写入：输出路径与输入文件的同一个文件（{target}）。"
                "这会用报告覆盖原始抓包，等于毁掉证据；请换一个 -o。")
    if target.exists() and target.is_dir():
        raise ReportWriteError(f"拒绝写入：{target} 是一个目录，-o 需要文件路径。")
    if target.parent and str(target.parent) not in ("", "."):
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ReportWriteError(f"无法创建输出目录 {target.parent}：{exc}") from exc
    try:
        target.write_bytes(text.encode("utf-8"))
    except OSError as exc:
        raise ReportWriteError(f"写入 {target} 失败：{exc}") from exc


def exit_code(results, *, fail_on=None) -> int:
    """0 全成功且未触发门禁；1 部分失败或触发门禁；2 全部失败。"""
    total = len(results)
    failed = sum(1 for item in results if not item.ok)
    if total == 0:
        return 2                      # N3：零输入 = 什么都没检查，CI 里不能算通过
    if failed == total:
        return 2                      # N4：全坏优先于门禁结论
    if failed:
        return 1
    if fail_on is not None:
        threshold = SEVERITY_ORDER[fail_on]
        for item in results:
            for finding in item.findings:
                if SEVERITY_ORDER[finding.severity] >= threshold:
                    return 1
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class ReportWriteError(RuntimeError):
    """输出路径不可用（与输入同路径 / 是目录 / 不可写）。"""


class _Parser(argparse.ArgumentParser):
    """参数错退出 3（与 2.5 的 CLI 约定一致）。"""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(3)


def main(argv=None) -> int:
    parser = _Parser(
        prog="python -m src.report",
        description="CyberMate 报告层：批量分析并输出 Markdown / 单文件 HTML",
    )
    # 版本号要能被"问"出来，而不是只能翻 src/version.py。
    # 2026-11-06：被问"我们目前版本号是？"时，工具本身没有这个入口——只有报告出处行里才有，
    # 而且项目同时存在两套编号（工具 1.6.0 / 阶段文档 2.2–3.1），没有 --version
    # 就等于把"哪个才是版本号"留给每个人自己猜。
    parser.add_argument("--version", action="version",
                        version=f"CyberMate {tool_version()}"
                                f"（规则集 {ruleset_version()}；阶段文档编号 2.2–3.1 不是版本号）",
                        help="打印工具版本与规则集版本后退出（不需要输入文件）")
    parser.add_argument("inputs", nargs="+", help="文件或目录（目录递归取报文类文件）")
    parser.add_argument("--format", default=None,
                        choices=("markdown", "html", "json"),
                        help="输出格式（缺省按 -o 扩展名推断，推断不出用 markdown）")
    parser.add_argument("-o", "--output", default=None, help="输出文件路径（缺省写 stdout）")
    parser.add_argument("--min-severity", default=None,
                        choices=("high", "medium", "low", "info"),
                        help="只展示不低于该严重度的信号（不改 counters；"
                             "JSON/md/html 三格式同一份视图）")
    parser.add_argument("--fail-on", default=None,
                        choices=("high", "medium", "low", "info"),
                        help="CI 门禁：存在 >= 该严重度的信号时退出码 1")
    parser.add_argument("--https-hint", default="auto", choices=("auto", "yes", "no"),
                        help="auto：按适配层识别出的 scheme 透传")
    parser.add_argument("--title", default=None, help="报告标题")
    parser.add_argument("--no-timestamp", action="store_true",
                        help="不写生成时间（报告可字节级 diff）")
    parser.add_argument("--no-coverage", action="store_true", help="不输出规则覆盖一节")
    parser.add_argument("--third-party", default=None,
                        help="并入第三方对账结果（src.ingest 输出的 agree.json）")
    parser.add_argument("--no-aggregate", action="store_true",
                        help="关闭聚合视图（明细始终保留）。三格式一致：md/html 去掉聚合节，"
                             "JSON 的 aggregates 置为 [] 并在 meta.aggregate 写 false")
    parser.add_argument("--redact", action="store_true",
                        help="把 Set-Cookie / Cookie / Authorization 的**值**替换为 "
                             "REDACTED（保留 cookie 名与属性）；不加会在含原文时告警")
    parser.add_argument("--confirm", metavar="FILE",
                        help="人工确认清单（JSON）：{\"confirmed\": [\"rule_id@输入标签@位置\", ...]}。"
                             "命中的 finding 在 JSON 里标 verified_by=human；未命中的一律 tool。"
                             "清单里出现匹配不到任何 finding 的键 → 报错退出（不许静默忽略）")
    parser.add_argument("--json", action="store_true",
                        help="输出 JSON（含 actions 映射、top_actions、aggregates、findings）")
    args = parser.parse_args(argv)

    if args.json:
        args.format = "json"
    results, _roots = collect_results(args.inputs, https_hint=args.https_hint)
    confirm_info = None
    if getattr(args, "confirm", None):
        try:
            confirm_info = apply_confirm(results, args.confirm)
        except (ConfirmError, OSError) as exc:
            print(f"确认清单有问题：{exc}", file=sys.stderr)
            return 2
    aggregate = not args.no_aggregate
    meta = {
        "title": args.title or "CyberMate 分析报告",
        "time": _now_text(NO_TIMESTAMP if args.no_timestamp else None),
        "version": tool_version(),
        "ruleset_version": ruleset_version(),
        "commit": git_commit(),
        "https_hint": args.https_hint,
        "min_severity": args.min_severity,
        # 4BOT-4 / R1：CLI 路径的 meta 原先没有这个键，于是 build_json_text 与
        # 结论句里的 `if meta.get("fail_on")` 永假 —— `--fail-on` 在产物里
        # 一个字都不留（库 API 那侧有，CLI 这侧漏了 = 两条路径不同源）。
        "fail_on": args.fail_on,
        "include_coverage": not args.no_coverage,
        "aggregate": aggregate,
        "summary": summarize(results),
    }
    if confirm_info is not None:
        meta["confirm"] = confirm_info
        meta["summary"]["human_confirmed"] = confirm_info["count"]
    if args.third_party:
        try:
            meta["third_party"] = json.loads(
                Path(args.third_party).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"错误：读取第三方结果失败：{exc}", file=sys.stderr)
            return 2
        # D5（3.0-B.3）：文件格式不对不许静默成「0 条」——那看起来像「对账结果为空」
        _tp = meta["third_party"]
        if not isinstance(_tp, dict) or "entries" not in _tp:
            looks_raw = isinstance(_tp, dict) and ({"alerts", "site", "@version"} & set(_tp))
            print("错误：--third-party 需要 src.ingest 的输出（含 entries / sections 键）。",
                  file=sys.stderr)
            if looks_raw:
                print("你给的文件看起来是第三方工具的原始报告（含 alerts / site 等键）。",
                      file=sys.stderr)
            print("先跑：python -m src.ingest humble <原始文件> --input <抓包目录> -o agree.json",
                  file=sys.stderr)
            return 2
    # E1（3.0-B.6）：扩展名 → 格式；显式 --format 优先，冲突时提示一次
    # 3 BOT：原来只认 .json，`-o report.html` 会**静默写出 Markdown**——
    # 客户按扩展名打开拿到的是源码文本（实测 PDF 转出来 48 页全是 `#` 和 `|`）。
    # 扩展名与内容必须一致，三种都认。
    _out = str(args.output or "").lower()
    if _out.endswith(".json"):
        inferred = "json"
    elif _out.endswith((".html", ".htm")):
        inferred = "html"
    elif _out.endswith((".md", ".markdown")):
        inferred = "markdown"
    else:
        inferred = None
    if args.format is None and inferred:
        args.format = inferred
    elif args.format and inferred and args.format != inferred:
        print(f"提示：--format {args.format} 与输出扩展名不一致，按 {args.format} 写",
              file=sys.stderr)
    # 1.7 遮罩契约 §1：遮罩在**数据层**、渲染**之前**做。
    # 容器定界交给渲染器（md 把 `|` 转义成 `\|`、html/json 各自转义），遮罩只管值边界。
    # 先算 sensitive：它表示"若不遮会有多少处原文"，必须在改写之前取。
    sensitive = count_sensitive_values(results)
    # 射程声明必须**同时**进机器可读产物：只拿 JSON 做下游的客户看不到 md/html
    # 里那几句，于是看不到决策 ①-② 的代价条款（2-bot 实测：json 里值为 True、
    # 声明为 False）。所以这条常驻 meta，与 `--redact` 开关无关。
    meta["redact_scope"] = {
        "cookie_value": "masked" if getattr(args, "redact", False) else "verbatim",
        "authorization_value": "masked" if getattr(args, "redact", False) else "verbatim",
        "url_query_param_value": "not-masked",
        "site_anonymization": "not-done",
        "note": ("URL 查询参数的值不专门遮（规则判的就是哪个参数带了会话，"
                 "值本身是证据）；若它出现在 Cookie / Authorization 行里会随该段被替换；"
                 "URL 里确有真凭据时请自行处理。不做站点匿名化。"),
    }
    redacted_count = 0
    redacted_evidence = 0
    if getattr(args, "redact", False):
        redacted_count, redacted_evidence = redact_results(results)
        meta["redacted"] = {"count": redacted_count,
                            "evidence_rewritten": redacted_evidence}

    if args.format == "json":
        # 数据层（`redact_results`）已经是**唯一**遮罩来源；
        # 这里再传 `redact=True` 会让 `build_json_text` 对每个字符串再过一次正则——
        # 于是 `actions[].how` 这种**静态文案**也被改（`Authorization: Bearer <token>` 被吞成
        # `Bearer REDACTED`），而那一道**不进 redacted_count**：实测 count=0 却有 3 处差异
        # （3bot BUG-3bot-07，P1）。所以这里恒传 False。
        text = build_json_text(results, meta, redact=False, aggregate=aggregate)
    elif args.format == "html":
        text = bound_line_lengths(render_html(results, meta=meta))
    else:
        text = bound_line_lengths(render_markdown(results, meta=meta))

    # 3.0-C：报告是要发出去的，原样带 Cookie 值等于散凭据。
    # 不默认改写（会破坏"证据是输入原样子串"这条铁律），但**默认必须告警**——
    # 静默带出去才是问题，"我知道并选择了"不是。
    if getattr(args, "redact", False):
        # 数报**实际替换处数**（旧口径报的是"结果集里有多少敏感值"，与产物对不上）
        print(f"已遮罩 Cookie/凭据值（{redacted_count} 处；名字与属性保留）", file=sys.stderr)
        if redacted_evidence:
            print(f"证据改写：{redacted_evidence} 条 finding 的 evidence 已替换为 REDACTED，"
                  f"逐字复核会失败（原值属凭据）", file=sys.stderr)
    elif sensitive:
        print(f"提示：本报告含 {sensitive} 处 Cookie/凭据原文。"
              f"对外发送请加 --redact（只遮值，保留名字与属性）", file=sys.stderr)

    if args.output:
        try:
            write_report(text, args.output, inputs=args.inputs)
        except ReportWriteError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        print(f"已写入 {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)

    rc = exit_code(results, fail_on=args.fail_on)
    # 2 BOT 黑盒：全部输入读取失败时退出码是 2，但 stderr 一行都没有 ——
    # 调用方（CI/脚本）只看到"静默失败"，分不清"没读到"和"没问题"。
    failed_n = sum(1 for item in results if not item.ok)
    if rc == 2:
        if not results:
            print("错误：没有可判定的输入（0 份报文），这不是「通过」", file=sys.stderr)
        else:
            print(f"错误：{len(results)} 份输入全部读取失败，本次报告没有任何结论",
                  file=sys.stderr)
    return rc


if __name__ == "__main__":                       # pragma: no cover - CLI 入口
    raise SystemExit(main())
