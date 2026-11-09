"""真实语料全覆盖门禁：`data/` 下每一个 `real*` 目录，每一份语料都必须能解析。

## 为什么需要这一项

原来的「真实语料 failed==0」只扫 `data/real`（25 份冻结基线）。2026-11-09 新增的
473 份真实抓包放在 `data/real-20261109*`，**一条门禁都不跑** —— 扩量了，门禁看不见。

实测后果：其中 4 份一直解析失败（N11：正文含 `<item` 被误判成 Burp XML），
是人工跑预览时才发现的。**扩量不进扫描范围，等于没扩。**

## 判据

1. 找到的 `data/real*` 目录数 ≥ 1（一个都没有 → 红，说明扫描根写错了）
2. 每个目录里语料文件数 > 0（空目录 → 红；语料被移走却没人知道，是最常见的静默失真）
3. 每份语料 `loader.load_exchange` 成功（失败 → 红，打印文件名与异常）
4. 磁盘上的文件数 == 实际尝试解析的文件数（防"循环提前 break / 过滤掉一批"造成假绿）
5. 解析成功数 == 文件数（与第 3 条互为第二意见，任一条被改坏另一条仍会红）

不做分析（`analyzer`）—— 那一步慢且输出会随规则集变；本项只回答
「语料本身能不能被工具读懂」。

用法：
    python -B tools/check_real_all.py            # 门禁模式
    python -B tools/check_real_all.py --list     # 只看会扫哪些目录
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CORPUS_SUFFIXES = {".raw", ".curl", ".har"}


def real_dirs() -> list[Path]:
    data = ROOT / "data"
    if not data.is_dir():
        return []
    return sorted(p for p in data.iterdir() if p.is_dir() and p.name.startswith("real"))


def corpus_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.iterdir()
                  if p.is_file() and p.suffix.lower() in CORPUS_SUFFIXES)


def main(argv=None) -> int:
    from src import loader  # 延迟 import：--list 不该触发 src 初始化

    argv = list(sys.argv[1:] if argv is None else argv)
    dirs = real_dirs()
    if "--list" in argv:
        for d in dirs:
            print(f"{d.name}: {len(corpus_files(d))} 份")
        return 0

    fails: list[str] = []
    if not dirs:
        print("✗ 没找到任何 data/real* 目录 —— 扫描根写错了？")
        return 1

    total_expected = total_ok = 0
    for d in dirs:
        files = corpus_files(d)
        if not files:
            fails.append(f"{d.name}：目录里没有任何语料文件（.raw/.curl/.har）")
            continue
        total_expected += len(files)
        checked = 0
        bad: list[str] = []
        for f in files:
            checked += 1
            try:
                loaded = loader.load_exchange(str(f))
                if not loaded.exchange.transactions:
                    bad.append(f"{f.name}: 解析成功但 0 个事务")
            except Exception as exc:  # noqa: BLE001 - 门禁要抓住一切异常
                bad.append(f"{f.name}: {type(exc).__name__}: {str(exc)[:80]}")
        if checked != len(files):
            fails.append(f"{d.name}：磁盘 {len(files)} 份，只检查了 {checked} 份（循环被截断）")
        if bad:
            fails.append(f"{d.name}：{len(bad)}/{len(files)} 份解析失败")
            for line in bad[:5]:
                fails.append(f"  - {line}")
            if len(bad) > 5:
                fails.append(f"  - … 另有 {len(bad) - 5} 份，用 --list 逐目录复核")
        else:
            total_ok += len(files)
            print(f"✓ {d.name}: {len(files)}/{len(files)} 可解析")

    if total_ok != total_expected:
        fails.append(f"合计可解析 {total_ok} != 应有 {total_expected}（两路计数不一致）")

    if fails:
        print(f"\n{len(fails)} 条失败：")
        for x in fails[:20]:
            print("  -", x)
        return 1

    print(f"\n全过：{len(dirs)} 个 real* 目录 / {total_ok} 份语料全部可解析")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# --- 门禁自注册：写在这里就等于接进 tools/check_all.py，不需要有人记得登记 ---
GATE_LABEL = "真实语料全覆盖（data/real*）"
GATE_ARGS = ()
GATE_ORDER = 7
