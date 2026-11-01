#!/usr/bin/env python3
"""Soak：连续跑 N 次全量用例，任一次非零即红。

为什么需要它：偶发红比常红难查。真出现过一次「4 次里 1 次 errors=3」，
之后就复现不出来——单跑一次永远证明不了"没有偶发"。

用法：
  python tools/soak.py            # 默认 5 次
  python tools/soak.py -n 10      # 跑 10 次
  python tools/soak.py --keep     # 保留每轮日志（默认只保留失败那几轮）

它**不进 check_all**：5 次要 4 分钟，门禁必须保持"改一行代码就能跑"。
偶发问题用 `tools/soak.py` 专项查。
"""

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUMMARY_RE = re.compile(r"^(Ran \d+ tests.*|OK|FAILED.*)$", re.M)


def run_once(index: int, log_dir: Path) -> tuple[int, str, Path]:
    log = log_dir / f"soak_{index}.log"
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                          cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    log.write_text(proc.stdout + proc.stderr, encoding="utf-8")
    summary = " / ".join(SUMMARY_RE.findall(proc.stdout + proc.stderr))
    return proc.returncode, summary, log


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--count", type=int, default=5)
    ap.add_argument("--keep", action="store_true", help="保留所有轮次日志")
    args = ap.parse_args()

    failures = []
    with tempfile.TemporaryDirectory() as td_name:
        log_dir = Path(td_name)
        for i in range(1, args.count + 1):
            rc, summary, log = run_once(i, log_dir)
            print(f"run{i}: rc={rc}  {summary}")
            if rc != 0:
                failures.append((i, summary, log.read_text(encoding="utf-8")))
                if args.keep:
                    kept = ROOT / f"soak_fail_{i}.log"
                    kept.write_text(log.read_text(encoding="utf-8"), encoding="utf-8")
                    print(f"        日志保留：{kept}")
            if args.keep:
                kept_all = ROOT / f"soak_run_{i}.log"
                kept_all.write_text(log.read_text(encoding="utf-8"), encoding="utf-8")

    print()
    if not failures:
        print(f"{args.count} 次全绿——但这只说明这 {args.count} 次没撞上，不证明不存在偶发")
        return 0
    print(f"{len(failures)}/{args.count} 次失败：")
    for i, summary, text in failures:
        print(f"\n--- run{i}: {summary}")
        for line in text.splitlines():
            if line.startswith(("FAIL:", "ERROR:", "Traceback", "  File", "AssertionError")):
                print(f"    {line}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
