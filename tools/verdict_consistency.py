"""Y2（2.7.8）：逐条 verdict 与默认档位的一致性检查。

权威来源只有 ``findings[].verdict``；``actions[rule].verdict_default`` 只是"默认前提下"的登记值。
本脚本列出两者不一致的规则，并要求每一条都能归入裁决里**已知的例外**——归不进的视为新缺口。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 已知例外（每加一条都要有裁决号，否则就是新缺口）
KNOWN_EXCEPTIONS = {
    "header.weak-csp": "2.7.5-T1：Report-Only 命中 → 降 optional",
    "header.csp-wildcard-allowlist": "2.7.5-T1：Report-Only 命中 → 降 optional",
    "header.missing-coop": "2.7.2-D6：COEP 存在而 COOP 缺失 → 升 medium（verdict 不变，仅 severity）",
    # 2.4.6-W1：CSRF token cookie 按规则分档（httponly 豁免、secure 保持、samesite 降档）
    "cookie.missing-httponly": "2.4.6-W1：CSRF token cookie → ignore（加了会打断前端读取）",
    "cookie.missing-secure": "2.4.6-W1：默认 must-fix；HTTPS 前提未满足等场景按目标降档",
    "cookie.missing-samesite": "2.4.6-W1：CSRF token cookie → optional",
    # 2.4.8-Y2：过期时间按目标分档（统计/分析类 → ignore）
    "cookie.expires-too-long": "2.4.8-Y2：统计/分析类 cookie 的长期有效期属常态 → ignore",
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python tools/verdict_consistency.py")
    parser.add_argument("report_json", help="src.report --format json 的输出")
    args = parser.parse_args(argv)
    payload = json.loads(Path(args.report_json).read_text(encoding="utf-8"))

    defaults = {rule_id: item.get("verdict_default")
                for rule_id, item in payload.get("actions", {}).items()}
    seen: dict[str, set] = {}
    for finding in payload.get("findings", []):
        rule_id = finding["rule_id"]
        seen.setdefault(rule_id, set()).add(finding.get("verdict"))

    drifted, unexplained = [], []
    for rule_id, values in sorted(seen.items()):
        default = defaults.get(rule_id)
        if default is None:
            continue
        others = {value for value in values if value != default}
        if not others:
            continue
        drifted.append((rule_id, default, sorted(others)))
        if rule_id not in KNOWN_EXCEPTIONS:
            unexplained.append((rule_id, default, sorted(others)))

    print(f"逐条 verdict 与默认档位不一致的规则：{len(drifted)} 条")
    for rule_id, default, others in drifted:
        note = KNOWN_EXCEPTIONS.get(rule_id, "⚠ 未登记（新缺口）")
        print(f"  - {rule_id}: default={default} 实判={others} ← {note}")
    if unexplained:
        print(f"\n❌ {len(unexplained)} 条无法归入已知例外：")
        for rule_id, default, others in unexplained:
            print(f"  - {rule_id}: default={default} 实判={others}")
        return 1
    print("\n✅ 全部可归入已知例外")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
