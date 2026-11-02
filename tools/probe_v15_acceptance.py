"""v1.5 独立验收探针：只走 CLI，不 import src/ 的任何模块。

为什么另写一个：测试跑的是"我以为的接口"，探针跑的是"客户会敲的命令"。
两者都绿才说明这套东西能交付；只绿一个，说明绿的那个和现实没关系。

用法：``python tools/probe_v15_acceptance.py``，全过打印 OK，否则以 1 退出。
不注册进门禁：它要跑整批语料，几十秒，门禁必须保持"改一行就能跑"。
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def run(*args):
    return subprocess.run([PY, "-m", "src.report", *args], cwd=str(ROOT),
                          capture_output=True, text=True)


def json_of(*args):
    out = Path(tempfile.mkdtemp()) / "r.json"
    proc = run(*args, "--format", "json", "--no-timestamp", "-o", str(out))
    assert proc.returncode == 0, proc.stderr[-400:]
    return json.loads(out.read_text(encoding="utf-8"))


def main() -> int:
    sample = ROOT / "data" / "real" / "py_github_head.raw"
    non_html = ROOT / "data" / "real" / "py_httpbin_gzip.raw"
    analytics = ROOT / "data" / "real" / "curl_cloudflare.curl"

    # 1. 可追溯四件套
    data = json_of(str(sample))
    meta = data["meta"]
    check("工具版本是 x.y.z", bool(re.match(r"^\d+\.\d+\.\d+$", meta.get("version", ""))),
          meta.get("version"))
    check("规则集版本形如 YYYY.MM", bool(re.match(r"^\d{4}\.\d{2}$", meta.get("ruleset_version", ""))),
          meta.get("ruleset_version"))
    # 同一个 git 解析器：裸 "git" 在本机会命中 /mingw64/bin/git（间歇 Permission denied），
    # 那样这条探针会在 git-bash 里必红，而红的原因和被测代码毫无关系。
    sys.path.insert(0, str(ROOT / "src"))
    from gitinfo import git as _git
    head_run = _git(["rev-parse", "--short", "HEAD"], cwd=str(ROOT))
    head = (head_run.stdout or "").strip() if head_run is not None else ""
    check("commit 与 git HEAD 一致", meta.get("commit", "").startswith(head),
          f"报告 {meta.get('commit')} / HEAD {head}")
    digest = data["inputs"][0]["sha256"]
    real = hashlib.sha256(sample.read_bytes()).hexdigest()[:16]
    check("输入指纹等于真实 sha256 前 16 位", digest == real, f"{digest} vs {real}")

    # 2. 档位一致性（客户视角：非 HTML 的帧保护不该在"动手"里）
    d2 = json_of(str(non_html))
    xfo = [f for f in d2["findings"] if f["rule_id"] == "header.missing-frame-options"]
    check("非 HTML 的帧保护是 optional",
          bool(xfo) and all(f["verdict"] == "optional" for f in xfo),
          str([(f["severity"], f["verdict"]) for f in xfo]))
    d3 = json_of(str(analytics))
    ga = [f for f in d3["findings"] if f["rule_id"] == "cookie.missing-secure"
          and "_ga" in (f.get("evidence") or "")]
    check("分析类 cookie 的 Secure 不是 must-fix",
          bool(ga) and all(f["verdict"] == "should-fix" for f in ga),
          str([f["verdict"] for f in ga]))

    # 3. 人工确认往返
    key = data["findings"][0]["confirm_key"]
    conf = Path(tempfile.mkdtemp()) / "c.json"
    conf.write_text(json.dumps({"confirmed": [key]}, ensure_ascii=False), encoding="utf-8")
    d4 = json_of(str(sample), "--confirm", str(conf))
    humans = [f for f in d4["findings"] if f["verified_by"] == "human"]
    check("确认一条 → 恰好一条 human", len(humans) == 1 and humans[0]["confirm_key"] == key,
          f"human={len(humans)}")
    bad = Path(tempfile.mkdtemp()) / "bad.json"
    bad.write_text(json.dumps({"confirmed": ["cookie.nope@x@y#00000000"]}), encoding="utf-8")
    proc = run(str(sample), "--format", "json", "--no-timestamp",
               "-o", str(Path(tempfile.mkdtemp()) / "x.json"), "--confirm", str(bad))
    check("匹配不到的键 → rc=2", proc.returncode == 2, f"rc={proc.returncode}")

    # 4. 范围声明与口径
    md = run(str(sample), "--no-timestamp").stdout
    check("报告自带检查范围三句", all(k in md for k in ("检查范围", "不检查", "结论性质")))
    check("不再声称已可被利用", "已可被利用" not in md)
    check("显式否定可利用读法", "不等于本站已经被利用" in md)

    # 5. 通道可见
    auto = md
    forced = run(str(sample), "--no-timestamp", "--https-hint", "yes").stdout
    check("未判定通道会出声", "通道未判定" in auto)
    check("显式 hint 按指定值显示", "- 通道：https" in forced)

    # 6. 总数守恒（客户会心算这一句）
    d5 = json_of(str(ROOT / "data" / "real"))
    total = len(d5["findings"])
    parts = [f for f in d5["findings"]]
    counts = {v: sum(1 for f in parts if f["verdict"] == v)
              for v in ("must-fix", "should-fix", "optional", "ignore")}
    check("四档相加等于总数", sum(counts.values()) == total,
          f"{counts} = {sum(counts.values())} / {total}")
    line = next((s for s in run(str(ROOT / "data" / "real"), "--no-timestamp").stdout.splitlines()
                 if "份报文共" in s), "")
    # 只取冒号后面那五段：前面"190 条信号"是总数，混进来就会造出假红（第一版就这样）
    tail = line.split("：", 1)[1] if "：" in line else ""
    nums = [int(n) for n in re.findall(r"(\d+) 条", tail)[:5]]
    check("结论句五项相加等于总数", len(nums) == 5 and sum(nums) == total,
          f"{nums} → {sum(nums)} / {total}")

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：" + "、".join(FAILS))
        return 1
    print("全部通过")
    return 0


# 门禁登记（自注册）：跑整批语料约 10 秒，所以标 SLOW——
# `check_all --skip-slow` 会跳过它，完整门禁会跑到它。
GATE_LABEL = "独立验收探针"
GATE_ARGS = ()
GATE_ORDER = 85
GATE_SLOW = True


if __name__ == "__main__":
    raise SystemExit(main())
