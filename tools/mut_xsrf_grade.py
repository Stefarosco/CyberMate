"""变异剧本 4／4：同一目标上跨规则的档位落差（`xsrf 3` 那一族）。

## 判据：同一枚 Cookie 上，语义同族的规则档位差 ≤ 1 档

```
族内规则（只比这三条）：cookie.missing-secure / cookie.missing-httponly / cookie.missing-samesite
档位秩：ignore 0 ｜ optional 1 ｜ should-fix 2 ｜ must-fix 3
规则：同一 target（同一枚 cookie）上，max(秩) − min(秩) ≤ 1
```

**为什么必须限定语义族、并明确排除「有效期多长」那一维**：
`cookie.expires-too-long`（有效期过长）说的是**另一件事**——它描述的是"这枚 cookie 活得
比预期久"，后果是"哪天泄漏了影响窗口更长"，与"这枚 cookie 传不加密/能不能被脚本读/
能不能被跨站带上"不是同一条防线。把有效期混进来，会造出大量**假红**：一枚会话 cookie
完全可能同时是"缺 Secure（该修）＋ 有效期 400 天（正常配置，可忽略）"，这两条并存是对的，
不是矛盾。所以本判据只比"同一条防线上的三件套"，并且**先把排除理由写在这里**，
而不是等出现假红再补一句解释。

## 变异

把 `cookie.missing-secure` 的档位从 `should-fix` 改成 `ignore`（模拟"顺手降档"）。
判据必须红：同一枚 cookie 上 httponly 仍是 should-fix、secure 成了 ignore → 差 2 档。

**为什么这条重要**：`xsrf 3` 红里有一条正是"同一枚 `_xsrf`，missing-httponly 被整枚豁免
成 ignore，而 missing-secure 仍是 should-fix" —— 单看任一条都觉得合理，放在一起才看得出
"这枚 cookie 到底要不要管"被回答了两个口径。

用法：`python tools/mut_xsrf_grade.py`；变异后必须红，exit 0 表示有牙。
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mut_lib as L

ACTIONS = "src/actions.py"
FAMILY = ("cookie.missing-secure", "cookie.missing-httponly", "cookie.missing-samesite")
RANK = {"ignore": 0, "optional": 1, "should-fix": 2, "must-fix": 3}
CORPORA = ("data/real", "data/wire", "data/wire-tls")


def grade_judge():
    """返回 (red 列表, 检查的目标数)。同一 cookie 上族内档位差 > 1 即红。"""
    reds, targets = [], 0
    for dataset in CORPORA:
        rc, out, err = L.run_cmd([L.PY, "-m", "src.report", dataset,
                                  "--format", "json", "--no-timestamp"], timeout=300)
        if rc != 0:
            raise AssertionError(f"{dataset} 报告失败 rc={rc}: {(out + err)[-200:]}")
        by_target = {}
        for f in json.loads(out).get("findings") or []:
            if f.get("rule_id") not in FAMILY:
                continue
            by_target.setdefault(f.get("target") or "", {})[f["rule_id"]] = f["verdict"]
        for target, grades in by_target.items():
            if len(grades) < 2:
                continue
            targets += 1
            ranks = {r: RANK.get(v, -1) for r, v in grades.items()}
            spread = max(ranks.values()) - min(ranks.values())
            if spread > 1:
                detail = "／".join(f"{r.split('.')[-1]}={v}" for r, v in sorted(grades.items()))
                reds.append(f"{dataset} · {target[:40]} 档位差 {spread} 档：{detail}")
    return reds, targets


def show(tag):
    reds, targets = grade_judge()
    print(f"    {tag} · 族内档位差判据：检查目标 {targets} 个 → 红 {len(reds)} 条")
    for r in reds[:5]:
        print(f"        · {r[:120]}")
    return set(reds)


def main():
    print("=== 变异剧本 4／4：同目标跨规则档位差（语义族内 ≤1 档）===")
    print("    锚 =", L.run_cmd([L.git_bin(), "rev-parse", "--short", "HEAD"])[1])
    print("    族 =", " ／ ".join(FAMILY))
    print("    排除：cookie.expires-too-long（另一条防线：有效期长短；混进来必假红）")
    base = show("基线")

    print("\n  §A 变异：cookie.missing-secure 的档位 should-fix → ignore（顺手降档）")
    backup = None
    try:
        # `verdict="should-fix", who="后端",` 在文件里有 15 处；本族的顺序是
        # 1=missing-httponly(:104) 2=missing-secure(:117) 3=missing-samesite(:127)，
        # 所以要**指定第 2 处**，否则改到 `missing-httponly` 上（第一次跑就改错了，
        # 靠输出里的 `missing-httponly=ignore` 才发现 —— 变异点必须点名，不能只给字符串）。
        backup = L.apply_patch(
            ACTIONS, 'verdict="should-fix", who="后端",',
            'verdict="ignore", who="后端",', "降档 missing-secure", occurrence=2)
        after = show("变异后")
        ok = L.verdict("A", base, after, ["档位差", "missing-secure"])
    finally:
        if backup is not None:
            L.restore(ACTIONS, backup, "复原")

    print("\n  结论口径")
    print("    · 判据只比同一条防线上的三件套；有效期那一维**显式排除**，理由见 docstring")
    print("    · 变异后应看到「同一枚 cookie 上 secure=ignore、httponly=should-fix」→ 差 2 档")
    print("    · 若基线本来就红，说明这族已经有真实落差（`xsrf 3` 里就有一条）")

    print()
    if not ok:
        print("未达预期：变异后没有新增红")
        print("rc=1")
        return 1
    print("OK：顺手降档会被抓住")
    print("rc=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
