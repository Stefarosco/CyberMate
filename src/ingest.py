"""3.0-A：接入第三方扫描器输出（本阶段只接 humble）。

设计要点（规格 §三）：第三方结果进入我们的 finding 模型时，多带三个字段——
``evidence_source`` / ``verified_in_input`` / ``agreement``。

为什么需要 ``evidence_source``：2.3 起的铁律是「evidence 必须是输入原文子串」，
但第三方工具的 evidence 是**它自己抓的**，我们无法保证是本工具输入的原文子串。
硬套那条铁律只能二选一：丢掉第三方（接入没意义）或假装它是子串（造假）。
所以显式标注来源：``input`` = 我们自己从输入里取的；``third-party`` = 对方给的原文。

本模块**不改** ``src/analyzer.py`` / ``src/report.py`` / ``src/actions.py``，
输出是独立文件（默认 ``agree.json``），不是 ``src.report`` 的 JSON 契约。

边界声明：
- 只读 humble JSON 的「Missing HTTP Security Headers」节；Deprecated/Insecure 节留到 3.0-B
- 不联网、不发请求；纯标准库
- 第三方 evidence 原样保留，不改写、不补全
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import analyzer as az

SOURCE_NAME = "humble"

# §四 映射表：humble Header → 我们的 rule_id（匹配前去 (*) 前缀、去空白、大小写不敏感）
HUMBLE_HEADER_MAP = {
    "strict-transport-security": "header.missing-hsts",
    "x-frame-options": "header.missing-frame-options",
    "x-content-type-options": "header.missing-nosniff",
    "referrer-policy": "header.missing-referrer-policy",
    "permissions-policy": "header.missing-permissions-policy",
    "content-security-policy": "header.csp-missing",
    "cross-origin-opener-policy": "header.missing-coop",
    "cross-origin-embedder-policy": "header.missing-coep",
    "cross-origin-resource-policy": "header.missing-corp",
}

# §四 明确不映射（保留条目，标「来源建议，本工具未覆盖」）
# B2：这些条目**当前不映射，但将来会**——不许一律写"本工具未覆盖"
KNOWN_UNMAPPED = {
    "content-security-policy (unsafe inline)": (
        "将来映射到 header.weak-csp：本工具有这条规则，但 humble 的这条来自"
        " Deprecated 节（「有 CSP 但含 unsafe-inline」），与 Missing 节的语义不同"
    ),
    "content-security-policy (too permissive sources)": (
        "将来映射到 header.csp-wildcard-allowlist：同上，来自 Deprecated 节"
    ),
    "trusted types": "本工具不查 Trusted Types（未建规则）",
    "require-trusted-types-for": "本工具不查 Trusted Types（未建规则）",
}

UNMAPPED_NOTE = {
    "clear-site-data": (
        "本工具不判定该头：Clear-Site-Data 是代理信号且不唯一（浏览器支持度与作用范围都受限），"
        "而误加会清掉用户整站数据，代价远大于漏报"
    ),
    "integrity-policy": "本工具不判定该头（实验性标准，未建规则）",
    "nel": "本工具不判定该头（Network Error Logging 不在规则集内）",
    "x-permitted-cross-domain-policies": (
        "语义不同：humble 判「缺失」，我们判「值不是 none」，硬映射会产生假一致"
    ),
    "cache-control": (
        "本工具的敏感数据缓存判定已覆盖**未压缩**响应（cookie.cache-on-sensitive）；"
        "压缩正文时只有「正文含敏感字面量」这一触发点记 skipped，"
        "「会话 Cookie 名字」「带 Cookie 的 GET」两个触发点不受压缩影响，照常判定"
    ),
}

MISSING_SECTION = "Missing HTTP Security Headers"

# V3（裁决原文，逐字）：未对账时「仅第三方」节顶部的提示。note 与 Markdown 共用这一份
NO_INPUT_NOTE = "本次 0 份输入被读取，本节不代表我们漏报。"


# ---------------------------------------------------------------------------
# 读取 humble 输出
# ---------------------------------------------------------------------------
@dataclass
class HumbleEntry:
    """humble 的一条建议（只保留我们需要的字段 + 原始条目）。"""

    header: str                  # 原始 Header 字符串（可能带 (*) 前缀）
    details: str
    refs: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)


def normalize_header(value: str) -> str:
    """去掉 ``(*)`` 前缀与首尾空白并转小写（规格 §四 的匹配规则）。"""
    text = (value or "").strip()
    if text.startswith("(*)"):
        text = text[3:]
    return text.strip().lower()


def _find_section(payload: dict, needle: str):
    for key, value in payload.items():
        if needle.lower() in key.lower() and isinstance(value, list):
            return value
    return []


def load_humble_info(path: str | Path) -> dict:
    """读 ``[0. Info]`` 节（含被分析的文件名与 URL）。"""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    for key, value in payload.items():
        if key.lower().startswith("[0.") and isinstance(value, dict):
            return value
    return {}


DEPRECATED_SECTION = "Deprecated HTTP Response Headers"

FUTURE_MAPPING = (
    ("content-security-policy (unsafe inline)", "header.weak-csp"),
    ("content-security-policy (too permissive sources)", "header.csp-wildcard-allowlist"),
    ("content-security-policy ('require-trusted-types-for' directive missing)", None),
    ("content-security-policy ('trusted-types' directive missing)", None),
)


def load_deprecated_known(path: str | Path) -> list[dict]:
    """Deprecated 节里与 CSP / Trusted Types 相关的条目：现在不映射，但要列出将来可映射到哪。"""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    known = []
    for item in _find_section(payload, DEPRECATED_SECTION):
        if not isinstance(item, dict):
            continue
        label = str(item.get("Header") or item.get("Issue") or "")
        key = normalize_header(label)
        future = None
        for known_key, target in FUTURE_MAPPING:
            if key == known_key:
                future = target
                break
        if future is None and "content-security-policy" not in key and "trusted" not in key:
            continue
        known.append({"entry": label, "future_rule_id": future})
    return known


def load_humble(path: str | Path) -> list[HumbleEntry]:
    """读 humble JSON 的 Missing 节；结构不认识就抛 ValueError（不许假装成功）。"""
    text = Path(path).read_text(encoding="utf-8")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("humble 输出应是 JSON 对象")
    items = _find_section(payload, MISSING_SECTION)
    entries = []
    for item in items:
        if not isinstance(item, dict) or "Header" not in item:
            continue
        details = item.get("Details", "")
        if isinstance(details, list):
            details = " ".join(str(part) for part in details)
        refs = item.get("References") or []
        if isinstance(refs, str):
            refs = [refs]
        entries.append(HumbleEntry(
            header=str(item["Header"]),
            details=str(details),
            refs=[str(ref) for ref in refs],
            raw=item,
        ))
    return entries


# ---------------------------------------------------------------------------
# 映射与建模
# ---------------------------------------------------------------------------
def map_header(header: str) -> str | None:
    return HUMBLE_HEADER_MAP.get(normalize_header(header))


def severity_for(rule_id: str | None) -> str:
    """§三：用**我们自己规则表**的定级；未映射一律 info（humble 没有逐条 severity）。"""
    if not rule_id:
        return "info"
    spec = az.RULE_SPECS.get(rule_id)
    return spec.severity if spec else "info"


def unmapped_note(header: str) -> str:
    key = normalize_header(header)
    if key in UNMAPPED_NOTE:
        return UNMAPPED_NOTE[key]
    if key in KNOWN_UNMAPPED:
        return KNOWN_UNMAPPED[key]
    # Z1（B2 明令禁止前缀/子串匹配）：只做精确查表，查不到给显式默认
    return "本工具没有对应规则"


def build_entry(entry: HumbleEntry) -> dict:
    """一条 humble 建议 → 我们的条目（不做对账，对账在 reconcile 里）。"""
    rule_id = map_header(entry.header)
    return {
        "source": SOURCE_NAME,
        "rule_id": rule_id,
        "title": (f"缺少 {entry.header}（来自 humble）" if rule_id
                  else f"{entry.header}（来源建议，本工具未覆盖）"),
        "severity": severity_for(rule_id),
        "evidence": entry.header,        # N3：来源原文整串，保留 (*) 前缀
        "evidence_normalized": normalize_header(entry.header),  # 匹配键
        "transaction": None,             # W1：humble 按文件计，不区分事务
        "transaction_note": "humble 按文件计，不区分事务",
        "evidence_source": "third-party",
        "verified_in_input": None,
        "agreement": None,
        "refs": entry.refs,
        "raw": entry.raw,
        "note": "" if rule_id else unmapped_note(entry.header),
    }


# ---------------------------------------------------------------------------
# 与输入对账
# ---------------------------------------------------------------------------
def analyze_inputs(inputs: list[str]) -> tuple[dict, list[dict]]:
    """跑我们自己的分析（只读调用 src.report.collect_results，不改其行为）。

    返回 ``(summary, findings)``；``summary["failed"]`` 是**没读进来**的输入数。
    """
    from . import report as report_mod

    results, _roots = report_mod.collect_results(inputs, https_hint="auto")
    findings = []
    for item in results:
        if not item.ok:
            continue
        for finding in item.findings:
            findings.append({
                "input": item.label,
                "transaction": finding.transaction,   # W1：事务定位（humble 不区分事务）
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "evidence": finding.evidence,
            })
    summary = {
        "inputs": len(results),
        "ok": sum(1 for item in results if item.ok),
        "failed": sum(1 for item in results if not item.ok),
        "findings": len(findings),
    }
    # Z2：把"我们知道的事实"（每条规则在这份输入上的 coverage）带出去
    coverage: dict[str, dict[str, str]] = {}
    for item in results:
        if item.ok:
            coverage[item.label] = dict(item.coverage)
    return summary, findings, coverage


def pick_reconciled_input(info: dict, ours: list[dict]):
    """返回 ``(name, matched, reason)``；**找不到就返回 None，绝不回退到全部输入**。"""
    """humble 的 ``Input`` 指向它实际分析的那份抓包；只在那一份上对账。

    否则用 25 份语料去对一份文件的结论，会把"别的文件里有这条规则"算成互证（假一致）。
    """
    raw = str(info.get("Input", "")).replace("\\", "/")
    name = raw.split("/")[-1]
    if not name:
        # 没有 Input 字段时，只有"本次恰好一份输入"才无歧义地按它对账
        labels = {str(item.get("input", "")) for item in ours}
        if len(labels) == 1:
            only = next(iter(labels))
            return only.split("/")[-1], ours, "humble 输出缺 [0. Info].Input，按唯一输入对账"
        return None, [], "humble 输出里没有 [0. Info].Input 字段，无法确定对账范围"
    matched = [item for item in ours if str(item.get("input", "")).endswith(name)]
    if not matched:
        return None, [], (f"humble 分析的输入 {name!r} 不在本次 --input 里，"
                          "无法对账（不回退到全部输入）")
    return name, matched, ""


def reconcile(entries: list[dict], ours: list[dict],
              ours_all: list[dict] | None = None) -> dict:
    """三节分开（规格 §五）：both / third-party-only / ours-only，绝不合并成一个总条数。

    - ``both`` / ``third_party_only``：只在 humble 实际分析的那份输入上判（避免假一致）
    - ``ours_only``：按全部输入统计（"我们还有哪些信号"是全局问题）
    """
    ours_by_rule: dict[str, list[dict]] = {}
    for finding in ours:
        ours_by_rule.setdefault(finding["rule_id"], []).append(finding)

    both, third_only = [], []
    for entry in entries:
        rule_id = entry["rule_id"]
        if rule_id is None:
            continue                     # 未映射的条目只计数，不参与对账
        if rule_id in ours_by_rule:
            entry["verified_in_input"] = True
            entry["agreement"] = "both"
            entry["ours_evidence"] = sorted({item["evidence"] for item in ours_by_rule[rule_id]})
            both.append(entry)
        else:
            entry["verified_in_input"] = False
            entry["agreement"] = "third-party-only"
            # N1：只给一个原因等于替人下结论，至少给两个候选
            entry["unverified_causes"] = [
                "ours-did-not-report",
                "maybe-precondition-differs",
                "maybe-third-party-false-positive",
            ]
            third_only.append(entry)

    matched_rules = {entry["rule_id"] for entry in both}
    matched_scoped = {entry["rule_id"] for entry in both}
    # B1：三节只装**范围内**的；范围外的单独一块
    ours_only = [finding for finding in ours
                 if finding["rule_id"] not in matched_scoped]
    in_scope_ids = {id(finding) for finding in ours}
    out_of_scope = [finding for finding in (ours_all if ours_all is not None else [])
                    if id(finding) not in in_scope_ids]
    return {"both": both, "third_party_only": third_only,
            "ours_only": ours_only, "out_of_scope": out_of_scope}


def load_enabled_headers(path: str | Path) -> list[str]:
    """读 ``[1. Enabled HTTP Security Headers]`` 的头名（W2 反向核对用）。"""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    names = []
    for item in _find_section(payload, "Enabled HTTP Security Headers"):
        if isinstance(item, dict) and "Header" in item:
            names.append(str(item["Header"]))
    return names


def find_contradictions(humble_path: str | Path, scoped: list[dict]) -> list[dict]:
    """W2：humble 说这个头「存在」，我们却在同一文件的某个事务上判它「缺失」。

    只提示，不自动判定谁对——两边可能说的是不同事务（humble 按文件计）。
    """
    contradictions = []
    for header in load_enabled_headers(humble_path):
        rule_id = map_header(header)
        if rule_id is None:
            continue
        hits = [finding for finding in scoped if finding["rule_id"] == rule_id]
        if not hits:
            continue
        transactions = sorted({finding.get("transaction") for finding in hits
                              if finding.get("transaction") is not None})
        contradictions.append({
            "rule_id": rule_id,
            "ours": {"input": hits[0]["input"], "transaction": hits[0].get("transaction")},
            "theirs": {"section": "1. Enabled", "header": header,
                       "note": "humble 的 Enabled 节列了该头（按文件计，不区分事务）"},
            "explain": ("两边说的可能是不同事务：humble 按文件聚合，"
                        f"我们在这份文件的事务 {transactions} 上判该头缺失"),
        })
    return contradictions


EQUIVALENT_MAP = {
    "content-security-policy (unsafe inline)": "header.weak-csp",
    "content-security-policy (too permissive sources)": "header.csp-wildcard-allowlist",
}


def load_equivalent_entries(path: str | Path) -> list[dict]:
    """3.0-A.3-W3：Deprecated 节里"同义异节"的条目。

    **不套 rule_id**（语义同、判定条件不同），因此不计入 both，
    但必须出现在输出里，否则读者会以为这些是我们没发现的。
    """
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = []
    for item in _find_section(payload, DEPRECATED_SECTION):
        if not isinstance(item, dict):
            continue
        label = str(item.get("Header") or item.get("Issue") or "")
        target = EQUIVALENT_MAP.get(normalize_header(label))
        if target is None:
            continue
        entries.append({
            "source": SOURCE_NAME,
            "section": "4. Deprecated",
            "evidence": label,
            "evidence_source": "third-party",
            "equivalent_of": target,
            "rule_id": None,
            "note": ("同义异节：语义等同我们的规则，但 humble 判的是「有但配错」，"
                     "我们判的是「缺失/弱来源」，因此不套 rule_id、不计入 both"),
        })
    return entries


SOURCE_ZAP = "zap"

# 按**真实 pluginid** 映射（ce5d057 校准；不要按旧规格猜）
ZAP_RULES = {
    "10038": "header.csp-missing",
    "10020": "header.missing-frame-options",
    "10021": "header.missing-nosniff",
    "10010": "cookie.missing-httponly",
    "10054": "cookie.missing-samesite",
}

ZAP_UNMAPPED_REASON = {
    "10036": "本工具无对应规则（Server 版本泄露）",
    "10049": "本工具无对应规则（我们有 cache-on-sensitive，但判据不是「可缓存」）",
}

# 判据差异必须在条目上写明，否则读者会以为两边在说同一件事
ZAP_CRITERION_NOTE = {
    "header.missing-frame-options": "ZAP 判头有无，我们判生效策略（CSP frame-ancestors 优先）",
    "header.missing-nosniff": "我们额外按值判：nosniff=0/off 也算无效",
    "cookie.missing-httponly": "CSRF token cookie 我们判 ignore（加了会打断前端读取）",
}


def load_zap(path: str | Path) -> tuple[list[dict], list[dict]]:
    """解析 ZAP 报告：一个 ``instance`` = 一条 entry（按 uri 区分）。

    - 稳定键 = ``alertRef or pluginid``（实测 10010 / 10021 没有 alertRef）
    - ``riskdesc`` 是拼接串，**禁止解析**；两轴分别取 ``riskcode`` / ``confidence``
    - ``count`` 是"多少个 URL 命中同一 alert"，不是条数
    """
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    entries, unmapped = [], []
    for site in payload.get("site") or []:
        for alert in site.get("alerts") or []:
            pluginid = str(alert.get("pluginid", ""))
            rule_id = ZAP_RULES.get(pluginid)
            risk = int(str(alert.get("riskcode", 0)) or 0)
            confidence = int(str(alert.get("confidence", 0)) or 0)
            for instance in alert.get("instances") or []:
                base = {
                    "source": SOURCE_ZAP,
                    "zap_alertRef": alert.get("alertRef"),
                    "zap_pluginid": int(pluginid) if pluginid.isdigit() else None,
                    "zap_alert": alert.get("alert"),
                    "zap_key": alert.get("alertRef") or pluginid,
                    "evidence": instance.get("evidence", ""),
                    "evidence_source": "third-party",
                    "riskcode": risk,
                    "confidence": confidence,
                    "count": int(str(alert.get("count", 0)) or 0),
                    "uri": instance.get("uri"),
                    "transaction": None,
                }
                if rule_id:
                    entry = dict(base)
                    entry["rule_id"] = rule_id
                    entry["severity"] = severity_for(rule_id)
                    note = ZAP_CRITERION_NOTE.get(rule_id)
                    if note:
                        entry["criterion_note"] = note
                    entries.append(entry)
                else:
                    entry = dict(base)
                    entry["rule_id"] = None
                    entry["note"] = ZAP_UNMAPPED_REASON.get(pluginid, "本工具无对应规则")
                    unmapped.append(entry)
    return entries, unmapped


def ingest(humble_path: str, inputs: list[str] | None = None) -> dict:
    humble_entries = [build_entry(entry) for entry in load_humble(humble_path)]
    mapped = [entry for entry in humble_entries if entry["rule_id"]]
    payload = {
        "source": SOURCE_NAME,
        "humble_file": str(humble_path).replace("\\", "/"),
        "entries": humble_entries,
        "deprecated_known": load_deprecated_known(humble_path),
        "contradictions": [],
        "equivalent_entries": load_equivalent_entries(humble_path),
    }
    summary = {
        "source": SOURCE_NAME,
        "entries": len(humble_entries),
        "mapped": len(mapped),
        "unmapped": len(humble_entries) - len(mapped),
        "both": 0,
        "third_party_only": 0,
        "ours_only": 0,
        "verified": 0,
        "unverified": 0,
        "reconciled": bool(inputs),
    }
    if not inputs:
        # 未对账：两个字段保持 null，并写清原因
        payload["note"] = "未提供 --input，未与输入对账（verified_in_input / agreement 均为 null）"
        payload["sections"] = {
            "both": {"unit": "humble-entry", "items": []},
            "third_party_only": {"unit": "humble-entry", "items": []},
            "ours_only": {"unit": "our-finding", "items": []},
        }
        payload["out_of_scope_section"] = {"unit": "our-finding", "items": []}
        payload.setdefault("reconciled_input", None)
        payload["summary"] = summary
        return payload

    input_summary, ours, coverage_by_input = analyze_inputs(inputs)
    if input_summary["ok"] == 0:
        # 一份都没读进来 → 不能声称"已对账"（failed 是没读进来，不是对不上）
        payload["note"] = (
            f"提供了 --input，但没有任何输入被读取（0 份输入可用，"
            f"{input_summary['failed']} 份全部读取失败），未做对账："
            "verified_in_input / agreement 保持 null；"
            "这不是「没有差异」，是「根本没检查成」"
        )
        summary.update({
            "reconciled": False,
            "inputs": input_summary["inputs"],
            "inputs_ok": 0,
            "inputs_failed": input_summary["failed"],
            "failed": input_summary["failed"],
            "ours_findings": 0,
        })
        payload["sections"] = {
            "both": {"unit": "humble-entry", "items": []},
            "third_party_only": {"unit": "humble-entry", "items": []},
            "ours_only": {"unit": "our-finding", "items": []},
        }
        payload["out_of_scope_section"] = {"unit": "our-finding", "items": []}
        payload.setdefault("reconciled_input", None)
        payload["summary"] = summary
        return payload
    info = load_humble_info(humble_path)
    scope_name, scoped, scope_reason = pick_reconciled_input(info, ours)
    _scope_label = None
    for label in coverage_by_input:
        if scope_name and str(label).endswith(scope_name):
            _scope_label = label
            break
    if scope_name is None:
        summary.update({"reconciled": False, "scope_missing": scope_reason,
                        "inputs": input_summary["inputs"],
                        "inputs_ok": input_summary["ok"],
                        "inputs_failed": input_summary["failed"],
                        "ours_findings": input_summary["findings"]})
        payload["summary"] = summary
        payload["note"] = ("未对账：" + scope_reason
                           + "。verified_in_input / agreement 保持 null")
        payload["sections"] = {
            "both": {"unit": "humble-entry", "items": []},
            "third_party_only": {"unit": "humble-entry", "items": []},
            "ours_only": {"unit": "our-finding", "items": []},
        }
        payload["out_of_scope_section"] = {"unit": "our-finding", "items": []}
        return payload
    payload["reconciled_input"] = scope_name or "（未定位到 humble 分析的那份输入，按全部输入对账）"
    payload["contradictions"] = find_contradictions(humble_path, scoped)
    payload.setdefault("note", "")
    sections = reconcile(mapped, scoped, ours)
    # Z2：把该规则在这份输入上的 coverage（事实）贴到 third-party-only 条目上，
    # 读者一眼可排除「我们漏报」，剩下的才需要人判
    scope_cov = {}
    for label, cov in coverage_by_input.items():
        if scope_name and str(label).endswith(scope_name):
            scope_cov = cov
            break
    for entry in sections["third_party_only"]:
        entry["our_coverage"] = scope_cov.get(entry["rule_id"], "not-checked")
    # 未映射条目（rule_id=None）也算"只有 humble 报"——不静默丢弃，进同一节并标出来
    for entry in mapped:
        pass
    for entry in payload["entries"]:
        if entry.get("rule_id"):
            continue
        entry["verified_in_input"] = False
        entry["agreement"] = "third-party-only"
        entry["our_coverage"] = "not-applicable"
        entry["unverified_causes"] = [
            "ours-did-not-report",
            "maybe-third-party-false-positive",
        ]
        sections["third_party_only"].append(entry)
    sections["third_party_only"].sort(key=lambda item: str(item.get("rule_id") or ""))
    # 单位不同不可相加：humble 的条目 vs 我们的 finding（规格 §五 的三节必须分开）
    payload["sections"] = {
        "both": {"unit": "humble-entry", "items": sections["both"]},
        "third_party_only": {"unit": "humble-entry", "items": sections["third_party_only"]},
        "ours_only": {"unit": "our-finding", "items": sections["ours_only"]},
    }
    payload["out_of_scope_section"] = {
        "unit": "our-finding",
        "items": sections.get("out_of_scope", []),
    }
    matched_rule_ids = {entry["rule_id"] for entry in sections["both"]}
    ours_matched = sum(1 for finding in ours
                       if finding["rule_id"] in matched_rule_ids)
    in_scope_findings = len(scoped)
    in_scope_matched = sum(1 for finding in scoped
                           if finding["rule_id"] in matched_rule_ids)
    in_scope_ours_only = in_scope_findings - in_scope_matched
    summary.update({
        "both": len(sections["both"]),
        "third_party_only": len(sections["third_party_only"]),
        "ours_only": in_scope_ours_only,   # B1：同分母（= in_scope.ours_only）
        "verified": len(sections["both"]),
        "unverified": len(sections["third_party_only"]),
        "inputs": input_summary["inputs"],
        "inputs_ok": input_summary["ok"],
        "inputs_failed": input_summary["failed"],
        "ours_findings": input_summary["findings"],
        "ours_matched_by_rule": in_scope_matched,
        # B1：同一分母。in_scope 只算 humble 实际分析的那份输入
        "scope": {
            "input": scope_name,
            "found": scope_name is not None,
            "reason": scope_reason,
        },
        "in_scope": {
            "unit": "humble-entry / our-finding（各自标注）",
            "entries": len(mapped),
            "both": len(sections["both"]),
            "third_party_only": len(sections["third_party_only"]),
            "ours_findings": in_scope_findings,
            "ours_matched_by_rule": in_scope_matched,
            "ours_only": in_scope_ours_only,
        },
        "out_of_scope": {
            "files": max(0, input_summary["ok"] - 1) if scope_name else input_summary["ok"],
            "findings": max(0, input_summary["findings"] - in_scope_findings),
            "note": ("这些文件未被 humble 分析，任何与 humble 的比较都不成立"
                     "（既不算漏报，也不算误报）"),
        },
        # N2：两个数不能相比
        "not_a_rate": {
            "both_over_mapped": None,
            "note": ("both / mapped 不是一致率：humble 条目是「建议」、我们的 finding 是「信号」，"
                     "口径与分母都不同；要看一致与否请逐条读 sections"),
        },
        "units": {
            "both": "humble-entry",
            "third_party_only": "humble-entry",
            "ours_only": "our-finding",
            "note": "三节单位不同（来源条目 vs 我们的 finding），不可相加、不可互相除",
        },
    })
    payload["summary"] = summary
    return payload


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------
LOOPBACK_ALIASES = {"127.0.0.1", "localhost", "host.docker.internal", "::1", "[::1]"}


def normalize_host(host: str | None) -> str | None:
    """主机归一化：去端口、小写、回环别名合并。

    Z1（3.1-Z.1）：不做这层归一化，`host.docker.internal:18080` 与 `127.0.0.1` 会被当成两台机器，
    同一受控服务的抓包就对不上账。
    """
    if not host:
        return None
    value = str(host).strip().lower()
    if value.startswith("["):                      # [::1]:8080
        value = value.split("]", 1)[0] + "]"
    elif ":" in value:
        value = value.rsplit(":", 1)[0]            # 去端口
    if value in LOOPBACK_ALIASES:
        return "loopback"
    return value


def host_of_canonical(text: str) -> str | None:
    """从规范文本里取 Host 头（只扫头部块）。"""
    for line in (text or "").splitlines()[1:]:
        if not line.strip():
            break
        name, _, value = line.partition(":")
        if name.strip().lower() == "host":
            return normalize_host(value)
    return None


def analyze_inputs_with_hosts(inputs: list[str]) -> tuple[dict, list[dict], dict[str, dict]]:
    """同 analyze_inputs，但额外返回 ``{host: {"rules": set(), "inputs": [...]}}``。

    Z1/Z2/Z3 的判据都挂在主机维度上——只按 rule_id 比对会把"另一台主机上报过同一规则"
    当成"我们也看到了同一个问题"（假互证）。
    """
    from . import report as report_mod

    results, _roots = report_mod.collect_results(inputs, https_hint="auto")
    findings, coverage = [], {}
    by_host: dict[str, dict] = {}
    for item in results:
        if not item.ok:
            continue
        coverage[item.label] = dict(item.coverage)
        host = host_of_canonical(getattr(item, "canonical_text", "") or "")
        bucket = by_host.setdefault(host, {"rules": set(), "inputs": []})
        bucket["inputs"].append(item.label)
        for finding in item.findings:
            bucket["rules"].add(finding.rule_id)
            findings.append({
                "input": item.label,
                "transaction": finding.transaction,
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "evidence": finding.evidence,
                "host": host,
            })
    summary = {
        "inputs": len(results),
        "ok": sum(1 for item in results if item.ok),
        "failed": sum(1 for item in results if not item.ok),
        "findings": len(findings),
    }
    return summary, findings, by_host


def ingest_zap(zap_path: str, inputs: list[str] | None = None) -> dict:
    """ZAP 分支：沿用 3.0-B.2 的第三方契约（source=zap）。"""
    entries, unmapped = load_zap(zap_path)
    payload = {
        "source": SOURCE_ZAP,
        "humble_file": str(zap_path).replace("\\", "/"),   # 沿用同字段名，消费方不必改
        "entries": entries + unmapped,
        "deprecated_known": [],
        "contradictions": [],
        "equivalent_entries": [],
        "reconciled_input": None,
        "note": "",
    }
    summary = {
        "source": SOURCE_ZAP,
        "entries": len(entries) + len(unmapped),
        "mapped": len(entries),
        "unmapped": len(unmapped),
        "both": 0,
        "third_party_only": 0,
        "ours_only": 0,
        "verified": 0,
        "unverified": 0,
        "reconciled": False,
    }
    if inputs:
        from urllib.parse import urlsplit

        input_summary, ours, by_host = analyze_inputs_with_hosts(inputs)
        aliased = any(host == "loopback" for host in by_host)
        payload["host_normalization"] = ("已按回环别名归一化（127.0.0.1 / localhost / "
                                         "host.docker.internal 视为同一主机）") if aliased else ""
        entry_hosts = {}
        for entry in entries + unmapped:
            entry_hosts[id(entry)] = normalize_host(urlsplit(entry.get("uri") or "").hostname)
        # Z1/Z2：verified 必须「同一主机 + 同一规则」两个维度同时成立
        overlap = {host for host in entry_hosts.values() if host and host in by_host}
        for entry in entries:
            host = entry_hosts[id(entry)]
            covered = bool(host and host in by_host and entry["rule_id"] in by_host[host]["rules"])
            entry["verified_in_input"] = covered
            entry["entry_host"] = host
            entry["agreement"] = "both" if covered else "third-party-only"
            entry["our_coverage"] = "not-checked" if not covered else "hit"
            if not covered:
                entry["unverified_causes"] = (
                    ["our-inputs-do-not-cover-this-host"] if host not in by_host
                    else ["ours-did-not-report", "maybe-precondition-differs",
                          "maybe-third-party-false-positive"])
        for entry in unmapped:
            entry["verified_in_input"] = False
            entry["agreement"] = "third-party-only"
            entry["entry_host"] = entry_hosts[id(entry)]
        summary.update({
            "both": sum(1 for entry in entries if entry.get("verified_in_input")),
            "third_party_only": sum(1 for entry in entries if not entry.get("verified_in_input")),
            "verified": sum(1 for entry in entries if entry.get("verified_in_input")),
            "unverified": sum(1 for entry in entries if not entry.get("verified_in_input")),
            "reconciled": bool(overlap),     # Z4：完全没有主机交集就不给数字
            "hosts_in_inputs": sorted(host for host in by_host if host),
            "hosts_in_third_party": sorted({h for h in entry_hosts.values() if h}),
            "inputs": input_summary["inputs"],
            "inputs_ok": input_summary["ok"],
            "inputs_failed": input_summary["failed"],
            "ours_findings": input_summary["findings"],
        })
        if not overlap:
            # Z4：给错数字比不给数字危险——无主机交集时只给说明，不给三个数
            summary["both"] = summary["third_party_only"] = summary["ours_only"] = None
            summary["note"] = ("我们的输入与第三方条目的主机没有交集，"
                               "无法核对——不给 both / third_party_only 的数字。"
                               "请用同一台主机（同一服务）的抓包再跑一次。")
            payload["reconciled_input"] = None
        else:
            payload["reconciled_input"] = "（按全部输入对账，主机 + 规则两维匹配）"
    payload["sections"] = {
        "both": {"unit": "third-party-entry",
                 "items": [e for e in entries if e.get("verified_in_input")]},
        "third_party_only": {"unit": "third-party-entry",
                             "items": [e for e in entries if not e.get("verified_in_input")]},
        "ours_only": {"unit": "our-finding", "items": []},
    }
    payload["out_of_scope_section"] = {"unit": "our-finding", "items": []}
    payload["summary"] = summary
    return payload


def build_markdown(payload: dict) -> str:
    """人读摘要。**四节标题永远在**——结构不随情形变形（V3）。"""
    summary = payload["summary"]
    reconciled = bool(summary.get("reconciled"))
    in_scope = summary.get("in_scope") or {}
    out_scope = summary.get("out_of_scope") or {}
    sections = payload.get("sections") or {}
    inputs_ok = summary.get("inputs_ok") or 0
    inputs_failed = summary.get("inputs_failed") or 0
    inputs_total = summary.get("inputs") or 0

    lines = [
        "# CyberMate 3.0-A 第三方结果对账（humble）",
        "",
        f"- 来源文件：`{payload['humble_file']}`",
        f"- humble 条目：{summary['entries']}"
        f"（可映射 {summary['mapped']} / 未映射 {summary['unmapped']}）",
    ]
    if inputs_total or inputs_failed:
        # V3：表头写**读进来**的份数（ok 数），failed 单列
        lines.append(f"- 我们的输入：{inputs_ok} 份（ok {inputs_ok} / failed {inputs_failed}）")
    else:
        lines.append("- 未与输入对账（未提供 --input）")
    lines.append("")

    def items(name):
        return (sections.get(name) or {}).get("items") or []

    # ① 双方一致
    both = items("both")
    lines += [f"## 双方一致（{len(both)} 条 humble 条目）", ""]
    for entry in both:
        ours = entry.get("ours_evidence") or []
        tail = f"（我们也报：{ours[0]}）" if ours else ""
        lines.append(f"- `{entry['rule_id']}`（{entry['severity']}）：{entry['evidence']}{tail}")
    lines.append("")

    # ② 仅第三方
    third = items("third_party_only")
    lines += [f"## 仅第三方（{len(third)} 条 humble 条目）", ""]
    if not reconciled or (inputs_ok == 0 and payload_inputs_given(payload)):
        lines += [f"> {NO_INPUT_NOTE}", ""]
    for entry in third:
        if entry.get("rule_id"):
            lines.append(f"- `{entry['rule_id']}`（{entry['evidence']}）"
                         "—— 需判断：我们漏报，还是 humble 误报")
        else:
            # E2（3.0-B.6）：不许把 Python 的 None 印进报告；
            # 用与 3.0-B.2-E3 同一套说法（未映射 ≠ 漏报）
            lines.append(f"- 未映射（`{entry['evidence']}`）—— 本工具无对应规则；"
                         "不是漏报，是没有这条判据")
    lines.append("")

    # ③ 仅我们自己
    ours_only = items("ours_only")
    scope_input = (summary.get("scope") or {}).get("input")
    heading_tail = f"，仅限 {scope_input}" if (reconciled and scope_input) else ""
    lines += [f"## 仅我们自己（{len(ours_only)} 条我们的 finding{heading_tail}）", ""]
    if reconciled:
        lines += [
            f"> 前三节同分母：仅含 humble 分析过的 `{scope_input}`"
            f"（我们在此文件 {in_scope.get('ours_findings', 0)} 条，其中 "
            f"{in_scope.get('ours_matched_by_rule', 0)} 条与 humble 的 rule_id 相同、"
            f"余下 {in_scope.get('ours_only', 0)} 条为我们独有）。",
            "> 第四节是范围外的，**不可与前三节相加或相除**。",
            "",
        ]
    rule_counts = {}
    for finding in ours_only:
        rule_counts[finding["rule_id"]] = rule_counts.get(finding["rule_id"], 0) + 1
    for rule_id in sorted(rule_counts):
        txns = sorted({finding.get("transaction") for finding in ours_only
                       if finding["rule_id"] == rule_id and finding.get("transaction") is not None})
        mark = f"（t{',t'.join(str(item) for item in txns)}）" if txns else ""
        lines.append(f"- `{rule_id}`：{rule_counts[rule_id]} 条{mark}")
    lines.append("")

    # ④ 范围外
    outside = (payload.get("out_of_scope_section") or {}).get("items") or []
    outer_counts = {}
    for finding in outside:
        outer_counts[finding["rule_id"]] = outer_counts.get(finding["rule_id"], 0) + 1
    lines += [
        f"## 范围外：{out_scope.get('files', 0)} 份输入 / "
        f"{out_scope.get('findings', 0)} 条信号"
        "（humble 未分析这些文件，不参与任何比较）",
        "",
    ]
    for rule_id in sorted(outer_counts):
        lines.append(f"- `{rule_id}`：{outer_counts[rule_id]} 条")
    lines.append("")

    # ④.5 contradictions（只提示）
    contradictions = payload.get("contradictions") or []
    if contradictions:
        lines += ["", f"## 口径提示：humble 说「有」、我们在别的事务上说「缺」（{len(contradictions)} 条）", ""]
        for item in contradictions:
            lines.append(
                f"- `{item['rule_id']}`：{item['explain']}（只提示，不判定谁对）"
            )
        lines.append("")

    # ⑤ 未映射（两类）
    lines += ["## 未映射条目（分两类：我们确实不做 / 节不对但将来可映射）", ""]
    lines.append("### 第一类：Missing 节的建议，我们没有对应规则")
    lines.append("")
    for entry in payload["entries"]:
        if entry["rule_id"] is None:
            lines.append(f"- {entry['evidence']}：{entry['note']}")
    known = payload.get("deprecated_known") or []
    if known:
        lines += ["", "### 第二类：Deprecated 节的同名不同义条目（本阶段不映射）", ""]
        lines.append("| humble 条目（Deprecated 节） | 将来可映射 | 本阶段 |")
        lines.append("| --- | --- | --- |")
        for item in known:
            future = (f"`{item['future_rule_id']}`" if item["future_rule_id"] else "我们不查")
            lines.append(f"| `{item['entry']}` | {future} | 不映射（节不对） |")
        lines.append("")
        lines.append("> 这些条目不进对账：`(Unsafe Inline)` 的意思是「有 CSP 但含 unsafe-inline」，"
                     "与我们的 `csp-missing`（完全没有 CSP）语义相反；硬映射会产生假互证。")
    return "\n".join(lines).rstrip() + "\n"


def payload_inputs_given(payload: dict) -> bool:
    """本次是否给了 --input（未给时不该出现「0 份输入被读取」这类提示）。"""
    return bool((payload.get("summary") or {}).get("inputs"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.ingest",
        description="接入第三方扫描器输出（3.0-A 只接 humble）",
    )
    parser.add_argument("source", choices=[SOURCE_NAME, SOURCE_ZAP], help="来源工具名")
    parser.add_argument("path", help="第三方输出文件（humble JSON）")
    parser.add_argument("--input", action="append", default=None,
                        help="同一批抓包（文件或目录），给了才做一致性对账")
    parser.add_argument("--format", choices=["markdown", "json"], default=None, help="缺省按 -o 扩展名推断")
    parser.add_argument("-o", "--output", default=None, help="输出文件；缺省打印到 stdout")
    args = parser.parse_args(argv)

    try:
        payload = (ingest_zap(args.path, args.input) if args.source == SOURCE_ZAP
                   else ingest(args.path, args.input))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"错误：读取第三方输出失败：{exc}", file=sys.stderr)
        return 2

    summary = payload.get("summary", {})
    inputs_ok = summary.get("inputs_ok") or 0
    inputs_failed = summary.get("inputs_failed") or summary.get("failed") or 0
    # rc 是 CLI 唯一能被脚本依赖的契约，所以每个分支都显式赋值（不留"默认 0"的隐式路径）
    if args.input and inputs_ok == 0:
        code = 2                      # 一份都没读进来：不算"检查过"
    elif args.input and inputs_failed:
        code = 1                      # 部分失败
    else:
        code = 0                      # 全成功，或本来就没对账
    if args.format is None:
        # 3.0-B.6-E1：扩展名写 .json 却出 Markdown = 骗人（下游必然解析失败，却怪下游）
        low = str(args.output or "").lower()
        args.format = "json" if low.endswith(".json") else "markdown"
    if args.format == "json" and str(args.output or "") and not str(args.output).lower().endswith(".json"):
        print(f"提示：--format json 与输出文件 {args.output} 的扩展名不一致，以 --format 为准",
              file=sys.stderr)
    text = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
            if args.format == "json" else build_markdown(payload))
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"已写入 {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return code


if __name__ == "__main__":                       # pragma: no cover - CLI 入口
    raise SystemExit(main())
