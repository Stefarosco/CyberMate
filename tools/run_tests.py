#!/usr/bin/env python
"""双轨跑测试：并行跑批次，串行定锚；并自动核对两种收集器是否同数。

## 为什么要这个脚本

项目原来只有一个跑法：`python -m unittest discover -s tests`，全量约 440–460 秒。
8 分钟的验证成本直接导致了"先提交再说""用局部用例代替全量"——本轮七个 BOT
里九个没跑门禁，与这个成本正相关。

装上 pytest-xdist 后实测（同一棵树、同一个提交 `7ed7dbb`，背靠背）：

    并行  pytest -n 6      2156 passed / 0 error / 134.60s
    串行  unittest         Ran 2156 / OK            / 441.780s
    加速  441.780 / 134.60 = 3.28 倍

但并行有一个致命的安静失败方式：**两个收集器对"什么算一个测试"说法不同**。
本轮实测 pytest 收 2155 条、unittest 收 2152 条，差 3 条全是模块级 helper
以 `test` 开头——pytest 把它们当用例（2 个直接 ERROR），unittest 静默不收。

所以本脚本把三件事绑在一起，不让任何一件单独被执行：

    --parallel N   跑并行（快，用于迭代）
    --serial       跑串行（慢，唯一权威口径，冻结锚/交付必须用这个）
    --agree        只核对两种收集器条数与 id 差集，不执行用例（1 秒级）

## 用法

    python tools/run_tests.py --agree          # 提交前 1 秒自检
    python tools/run_tests.py --parallel 6     # 迭代
    python tools/run_tests.py --serial         # 定锚
    python tools/run_tests.py --both           # 背靠背对照（约 10 分钟）

`--both` 会先清掉并行可能留下的写盘残留，再跑串行，避免"并行的脏"污染串行结论。

## 铁律

* **同一时间只跑一个全量**。本脚本不检测并发，跑之前自己确认。
* **全量跑批期间不要改被它加载的文件**。要改就等，或者换 worktree。
* 报耗时必须带：哪个入口 + `-n` 几 + 当时树里有没有别的动作。
"""

import argparse
import pathlib
import re
import shutil
import os
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
PY = sys.executable


def _run(cmd, label):
    """跑一条命令，返回 (rc, 墙钟秒, 输出文本)。

    带超时（台账 E1）：全量套件实测约 540s，死循环守卫不设上限会永远挂着。
    超时按失败处理（rc=-9），并在输出里写明，避免"没结果 = 没问题"的误读。
    """
    start = time.time()
    print(f"\n=== {label} ===\n  $ {' '.join(cmd)}", flush=True)
    limit = int(os.environ.get("CM_GATE_ITEM_TIMEOUT") or 1800)
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=limit)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        out = (f"[SEC-TIMEOUT] 超过 {limit}s 未结束，已终止（CM_GATE_ITEM_TIMEOUT 可调）\n"
               f"{exc.stdout or ''}{exc.stderr or ''}")
        elapsed = time.time() - start
        print("  " + out.splitlines()[0], flush=True)
        print(f"  rc=-9 墙钟={elapsed:.2f}s", flush=True)
        return -9, elapsed, out
    elapsed = time.time() - start
    out = (proc.stdout or "") + (proc.stderr or "")
    tail = [line for line in out.splitlines() if line.strip()][-6:]
    for line in tail:
        print("  " + line[:160], flush=True)
    print(f"  rc={proc.returncode} 墙钟={elapsed:.2f}s", flush=True)
    return proc.returncode, elapsed, out


def collect_unittest_ids():
    """unittest 收集到的方法 id 集合（归一化成 pytest 风格后比较）。"""
    code = (
        "import unittest,sys;sys.path.insert(0,'.');"
        "s=unittest.TestLoader().discover('tests');"
        "w=lambda x:[i for t in x for i in (w(t) if isinstance(t,unittest.TestSuite) else [t.id()])];"
        "print('\\n'.join(sorted(w(s))))"
    )
    proc = subprocess.run([PY, "-c", code], cwd=str(ROOT), capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=300)
    ids = set()
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(".")
        ids.add(f"tests/{parts[0]}.py::{'::'.join(parts[1:])}")
    return ids


def collect_pytest_ids():
    """pytest 收集到的 item id 集合（需 pytest-xdist 环境里的 pytest）。"""
    try:
        proc = subprocess.run(
            ["uvx", "--with", "pytest-xdist", "python", "-m", "pytest", "tests/", "-q",
             "-p", "no:cacheprovider", "--collect-only", "-o", "addopts="],
            cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=600)
    except subprocess.TimeoutExpired:
        # uvx 首次运行要下载依赖，可能很慢；超时按"收集失败"处理，绝不静默当成空集
        print("  ! pytest 收集超时（600s）——收集结果不可用，不引用并行数字", flush=True)
        return set()
    return {line.strip() for line in (proc.stdout or "").splitlines() if "::" in line}


def check_agree():
    """两种收集器必须同数，且差集双向为 0。返回 True 表示可以引用并行结果。"""
    print("\n=== 收集器一致性检查 ===", flush=True)
    u = collect_unittest_ids()
    p = collect_pytest_ids()
    only_p = sorted(p - u)
    only_u = sorted(u - p)
    print(f"  unittest 收集 {len(u)} 条 ｜ pytest 收集 {len(p)} 条", flush=True)
    ok = len(u) == len(p) and not only_p and not only_u
    if ok:
        print("  ✓ 同数且差集双向为 0 —— 并行结果可引用", flush=True)
        return True
    print(f"  ✘ 不一致：pytest 独有 {len(only_p)} 条 / unittest 独有 {len(only_u)} 条", flush=True)
    for x in only_p[:10]:
        print(f"    pytest 独有: {x}", flush=True)
    for x in only_u[:10]:
        print(f"    unittest 独有: {x}", flush=True)
    print("  常见根因：tests/ 里有模块级、无下划线、以 test 开头的函数", flush=True)
    print("  （unittest 静默不收 → 断言白写；pytest 收成用例 → 常直接 ERROR）", flush=True)
    return False


def parallel(n):
    return _run(["uvx", "--with", "pytest-xdist", "python", "-m", "pytest", "tests/",
                 "-q", "-n", str(n), "-p", "no:cacheprovider", "--tb=short",
                 "-o", "addopts="], f"并行 pytest -n {n}")


def serial():
    return _run([PY, "-m", "unittest", "discover", "-s", "tests", "-q"], "串行 unittest（权威口径）")


def clean_writes():
    """并行与串行之间清掉写盘残留，避免互相污染（只在 git 工作树干净时安全）。

    E10：三处 git 调用加超时。**判不了就不清**——"查不到状态"必须按"可能脏"处理，
    否则清理会把未提交的改动删掉。
    """
    git = shutil.which("git") or "git"
    try:
        st = subprocess.run([git, "status", "--porcelain"], cwd=str(ROOT),
                            capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        print("\n  跳过清理：git status 超过 120s 未返回（判不了是否干净，按「可能脏」处理）")
        return False
    dirty = [line for line in st.stdout.splitlines() if line.strip()]
    if dirty:
        print(f"\n  跳过清理：工作树有 {len(dirty)} 处改动，清理会误删。请先提交或 stash。")
        return False
    try:
        subprocess.run([git, "checkout", "--", "."], cwd=str(ROOT), timeout=120)
        subprocess.run([git, "clean", "-fdq", "-e", ".serena"], cwd=str(ROOT), timeout=120)
    except subprocess.TimeoutExpired:
        print("\n  ✘ 清理超时（git checkout/clean 超过 120s）——工作树可能处于中间状态，请人工检查")
        return False
    print("\n  已清理并行写盘残留")
    return True


def main():
    ap = argparse.ArgumentParser(description="并行跑批次，串行定锚，并核对收集器一致性")
    ap.add_argument("--parallel", type=int, metavar="N", help="并行跑，N = 进程数（建议物理核数）")
    ap.add_argument("--serial", action="store_true", help="串行跑（唯一权威口径）")
    ap.add_argument("--both", action="store_true", help="并行 + 串行背靠背对照")
    ap.add_argument("--agree", action="store_true", help="只核对两种收集器是否同数（不执行用例）")
    ap.add_argument("--skip-agree", action="store_true",
                    help="跳过一致性检查（不给理由的话，别用它报并行结果）")
    args = ap.parse_args()

    if not any([args.parallel, args.serial, args.both, args.agree]):
        ap.print_help()
        return 2

    results = {}

    if args.agree:
        return 0 if check_agree() else 1

    if args.both:
        if not args.skip_agree and not check_agree():
            print("\n✘ 收集器不一致，并行结果不可引用。先修再跑。")
            return 1
        rc, t, _ = parallel(args.parallel or 6)
        results["parallel"] = (rc, t)
        clean_writes()
        rc, t, _ = serial()
        results["serial"] = (rc, t)
    else:
        if args.parallel:
            if not args.skip_agree and not check_agree():
                print("\n✘ 收集器不一致，并行结果不可引用。先修再跑。")
                return 1
            rc, t, _ = parallel(args.parallel)
            results["parallel"] = (rc, t)
        if args.serial:
            rc, t, _ = serial()
            results["serial"] = (rc, t)

    print("\n=== 汇总 ===")
    for k, (rc, t) in results.items():
        print(f"  {k:9s} rc={rc}  墙钟={t:.2f}s")
    if len(results) == 2:
        p = results["parallel"][1]
        s = results["serial"][1]
        print(f"  加速     {s:.2f} / {p:.2f} = {s / p:.2f} 倍")
    bad = [k for k, (rc, _) in results.items() if rc != 0]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
