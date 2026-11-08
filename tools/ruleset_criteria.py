"""规则集「判据指纹」：判定逻辑变了就必须 bump `RULESET_VERSION`。

## N3 的问题

现有守卫（`tests/ruleset_fingerprint.txt`）只钉 **`rule_id → default_level`** 这张表。
实测（2026-11-08）：`2026.13 → 2026.14` 那次 bump，指纹**一个字符都没变**：

    ① 畸形 Cookie 属性不再判 hit，改记 skipped 并抑制 finding
    ② 证据定位收紧到「本事务」，跨事务证据不再算通过

两条都改变了判定结果，但都发生在分派分支里，指纹看不见。当时只能靠人工判断 bump。

## 为什么用**行为**指纹，而不是代码指纹

代码指纹（对函数 AST 取哈希）有两个毛病：改一句文案、改个变量名都会红，
于是大家学会「红了就更新基线」，守卫就废了。行为指纹问的是真问题：

    **拿同一批固定语料跑一遍，每条规则给出的结论变了吗？**

变了 = 判据变了 → 必须 bump；没变 = 判据没变（哪怕代码重写了）。

## 两个指纹，各管一段

    behavior  跑 `data/real` 全量语料，取 [每个输入的 覆盖率状态 + 命中(rule,severity) 计数]
              能抓住：判据、分派、抑制、状态归类、severity 计算
              抓不住：语料里没覆盖到的路径（这是它的已知边界，见 §边界）

    spec      `_RULE_SPECS`（rule_id, severity, category）+ `ACTIONS`（rule_id, verdict）
              能抓住：规则增删、默认档位/分类调整 —— 即使语料没覆盖到也会变

两者任一变化 → `tests/test_ruleset_criteria.py` 红 → 逼你 bump 版本并更新基线。

## 用法

    python tools/ruleset_criteria.py                 # 打印两个指纹
    python tools/ruleset_criteria.py --check         # 与基线文件比对（CI/门禁用）
    python tools/ruleset_criteria.py --write         # bump 版本后更新基线（人工）
    python tools/ruleset_criteria.py --behavior data/real --json

退出码：0 一致；1 不一致；2 环境问题（拿不到语料或规则表）。
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "tests" / "ruleset_criteria.txt"
# 两批语料，缺一不可：
#   real     —— 真实站点的全量抓包，覆盖"正常路径"
#   criteria —— 针对已知判据边界造的合成夹具（畸形 Cookie 属性、折行、跨事务、
#               只有请求、gzip 正文…）。实测：只用 real 时，1.6.0 声明点
#               （87107f9）到现在的判据漂移里，`hit→skipped` 这类变化**一份都抓不到**，
#               因为真实语料里没有畸形属性。加上 criteria 后 8/8 全部显形。
DEFAULT_CORPORA = (ROOT / "data" / "real", ROOT / "data" / "criteria")

# 语料文件后缀（README.md / .gitattributes 之类不算）
CORPUS_SUFFIXES = {".raw", ".curl", ".har"}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def _corpus_files(corpus: Path) -> list[Path]:
    if not corpus.is_dir():
        print(f"错误：语料目录不存在：{corpus}", file=sys.stderr)
        raise SystemExit(2)
    # 只认真正的抓包文件：README.md 之类不是语料（混进来会让 load_exchange 直接失败）。
    files = [
        p for p in sorted(corpus.iterdir())
        if p.is_file() and p.suffix.lower() in CORPUS_SUFFIXES
    ]
    if not files:
        print(f"错误：语料目录是空的：{corpus}", file=sys.stderr)
        raise SystemExit(2)
    return files


def behavior_signature(corpora=DEFAULT_CORPORA) -> dict:
    """跑语料，取「每条规则的结论」——不含时间戳、路径、消息文本。"""
    sys.path.insert(0, str(ROOT))
    from src import analyzer, loader  # noqa: WPS433

    if isinstance(corpora, (str, Path)):
        corpora = (Path(corpora),)

    signature: dict[str, dict] = {}
    for corpus_index, corpus in enumerate(corpora):
        corpus = Path(corpus)
        for path in _corpus_files(corpus):
            loaded = loader.load_exchange(path)
            exchange = getattr(loaded, "exchange", None)      # LoadedExchange 是包装层
            if exchange is None:
                print(f"错误：{path.name} 没解析出交换对象", file=sys.stderr)
                raise SystemExit(2)
            hint = {None: None, "https": True, "http": False}.get(getattr(loaded, "scheme", None))
            report = analyzer.analyze(exchange, https_hint=hint)
            hits = collections.Counter((f.rule_id, f.severity) for f in report.findings)
            signature[f"{corpus_index}:{corpus.name}/{path.name}"] = {
                "coverage": dict(sorted(report.coverage.items())),
                "hits": sorted([list(key) + [count] for key, count in hits.items()]),
                "skipped": sorted([rule_id for rule_id, _reason in report.skipped]),
            }
    return signature


def behavior_digest(corpora=DEFAULT_CORPORA) -> str:
    canonical = json.dumps(behavior_signature(corpora), sort_keys=True, ensure_ascii=False)
    return _sha(canonical)


def spec_digest() -> str:
    """规则定义表：`_RULE_SPECS` + `ACTIONS` 的档位。"""
    sys.path.insert(0, str(ROOT))
    from src import actions, analyzer  # noqa: WPS433

    try:
        specs = sorted((s.rule_id, s.severity, s.category) for s in analyzer._RULE_SPECS)
    except AttributeError:
        print("错误：拿不到 analyzer._RULE_SPECS（规则表改名了？）", file=sys.stderr)
        raise SystemExit(2)
    verdicts = sorted((rule_id, getattr(action, "verdict", "")) for rule_id, action in actions.ACTIONS.items())
    return _sha(json.dumps([specs, verdicts], ensure_ascii=False))


def current(corpora=DEFAULT_CORPORA) -> dict:
    sys.path.insert(0, str(ROOT))
    from src import version  # noqa: WPS433

    return {
        "version": version.RULESET_VERSION,
        "behavior": behavior_digest(corpora),
        "spec": spec_digest(),
    }


def read_baseline(path: Path = BASELINE) -> dict:
    if not path.is_file():
        print(f"错误：基线文件不存在：{path}", file=sys.stderr)
        raise SystemExit(2)
    data = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition("\t")
        data[key.strip()] = value.strip()
    return data


def write_baseline(values: dict, path: Path = BASELINE) -> None:
    lines = [
        "# 规则集「判据指纹」基线（由 tools/ruleset_criteria.py --write 生成，别手改）",
        "#",
        "# behavior = 在 data/real 全量语料上跑一遍后取「每条规则的结论」的 sha256 前 32 位",
        "# spec     = _RULE_SPECS（rule_id/severity/category）+ ACTIONS（rule_id/verdict）",
        "#",
        "# 任何一项变了，说明判定结果可能变了 → 必须 bump src/version.py 的 RULESET_VERSION，",
        "# 然后重跑 --write。守卫见 tests/test_ruleset_criteria.py。",
        f"version\t{values['version']}",
        f"behavior\t{values['behavior']}",
        f"spec\t{values['spec']}",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ruleset_criteria", description=__doc__.splitlines()[0])
    parser.add_argument("--corpus", action="append", default=None,
                        help="行为指纹用哪批语料，可重复（默认 data/real + data/criteria）")
    parser.add_argument("--check", action="store_true", help="与基线文件比对，不一致返回 1")
    parser.add_argument("--write", action="store_true", help="把当前值写成基线（bump 版本后用）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)

    corpora = tuple(Path(c) for c in args.corpus) if args.corpus else DEFAULT_CORPORA
    values = current(corpora)

    if args.write:
        write_baseline(values)
        print(f"已写入基线：{BASELINE}")
        for key in ("version", "behavior", "spec"):
            print(f"  {key}\t{values[key]}")
        return 0

    if args.json:
        print(json.dumps(values, ensure_ascii=False, indent=2))
        return 0 if not args.check else _compare(values)

    print(f"规则集版本 = {values['version']}")
    print(f"行为指纹   = {values['behavior']}（语料 {', '.join(str(c.name) for c in corpora)}）")
    print(f"规则表指纹 = {values['spec']}")
    if args.check:
        return _compare(values)
    return 0


def _compare(values: dict) -> int:
    baseline = read_baseline()
    problems = []
    for key in ("version", "behavior", "spec"):
        if baseline.get(key) != values[key]:
            problems.append(f"  {key}: 基线 {baseline.get(key)} ≠ 现在 {values[key]}")
    if not problems:
        print("一致：判定结果与规则定义都没变（与基线对齐）")
        return 0
    print("不一致 —— 判定结果或规则定义变了：", file=sys.stderr)
    for line in problems:
        print(line, file=sys.stderr)
    print("处置：若确属判据变化 → bump src/version.py 的 RULESET_VERSION，然后 --write；"
          "若不是 → 说明这次改动不该影响判定，请查回退。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
