#!/usr/bin/env python3
"""结项前总自检：一条命令跑完所有可自动化的验收。

顺序有意如此——**先跑会不会崩的，再跑对不对的**：

  1. 全量用例（含冻结面）
  2. 基线 --check（渲染不许漂移）
  3. 四节守恒探针（完备 / 互斥 / 闭合 / 节头==明细）
  4. 结论与聚合探针（verdicts 构成 / 混档渲染 / 结论句算式）
  5. 真实语料 `failed == 0`（这条救过一次：helper 缺失让 9/25 输入静默失败）
  6. ZAP 对账两个验收命令（主机口径）

用法：
  python tools/check_all.py                 # 全跑
  python tools/check_all.py --skip-slow     # 跳过全量用例（改文档时用）
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = []


def run(name, cmd, *, cwd=ROOT, ok_codes=(0,)):
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    ok = proc.returncode in ok_codes
    RESULTS.append((name, ok, proc))
    tail = (proc.stdout or proc.stderr or "").strip().splitlines()
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    for line in tail[-2:]:
        print(f"        {line}")
    return proc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-slow", action="store_true", help="跳过全量用例")
    args = ap.parse_args()

    print(f"=== CyberMate 结项自检（{ROOT}）===\n")

    if not args.skip_slow:
        run("全量用例", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"])

    run("渲染基线 --check", [sys.executable, "tools/gen_baseline.py", "--check"])
    run("四节守恒探针", [sys.executable, "tools/check_sections.py", "data/real"])
    run("结论与聚合探针", [sys.executable, "tools/check_totals.py", "data/real"])
    # 3BOT：publish_site 是"发布前检查"，但它自己也得进门禁——
    # 否则"发布前跑一下"仍然靠人记得，和"守卫只存在于本地"是同一个形态。
    run("发布件一致性", [sys.executable, "tools/publish_site.py"])

    # 5. 真实语料 failed == 0 —— 直接看 summary，不信退出码
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "real.json"
        proc = subprocess.run([sys.executable, "-m", "src.report", "data/real",
                               "--format", "json", "--no-timestamp", "-o", str(out)],
                              cwd=str(ROOT), capture_output=True, text=True)
        ok = False
        detail = "无法生成报告"
        if out.exists():
            payload = json.loads(out.read_text(encoding="utf-8"))
            summary = payload["summary"]
            ok = summary["failed"] == 0 and summary["ok"] == summary["inputs"]
            detail = (f"inputs {summary['inputs']} / ok {summary['ok']} / "
                      f"failed {summary['failed']} / findings {summary['findings']}")
        RESULTS.append(("真实语料 failed==0", ok, proc))
        print(f"[{'PASS' if ok else 'FAIL'}] 真实语料 failed==0\n        {detail}")

    # 6. ZAP：同一主机 → 对账；无交集 → 拒绝出数字
    zap = ROOT / "data" / "external" / "zap_example.json"
    if zap.exists():
        with tempfile.TemporaryDirectory() as td:
            # 4 BOT：ZAP 样本是容器视角（host.docker.internal），wire 是宿主机视角（127.0.0.1），
            # 同端口不同服务 → 跨视角一律不互证。所以两层都期望 reconciled=false，
            # 但 wire 那层必须给出 cross_viewpoint_ports 提示（而不是静默"没对上"）。
            for label, inputs, want in (
                ("ZAP 跨视角（data/wire）", "data/wire", False),
                ("ZAP 无交集（data/real）", "data/real", False),
            ):
                out = Path(td) / "zap.json"
                subprocess.run([sys.executable, "-m", "src.ingest", "zap", str(zap),
                                "--input", inputs, "--format", "json", "-o", str(out)],
                               cwd=str(ROOT), capture_output=True, text=True)
                summary = json.loads(out.read_text(encoding="utf-8"))["summary"]
                ok = bool(summary.get("reconciled")) is want
                if inputs == "data/wire":
                    ok = ok and bool(summary.get("cross_viewpoint_ports"))
                detail = (f"reconciled={summary.get('reconciled')} both={summary.get('both')} "
                          f"cross={summary.get('cross_viewpoint_ports')}")
                RESULTS.append((label, ok, None))
                print(f"[{'PASS' if ok else 'FAIL'}] {label}\n        {detail}")

    bad = [name for name, ok, _ in RESULTS if not ok]
    print()
    if bad:
        print(f"未通过 {len(bad)} 项：" + "、".join(bad))
        return 1
    print(f"全部通过（{len(RESULTS)} 项）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
