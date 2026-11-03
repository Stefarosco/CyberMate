#!/usr/bin/env python3
"""结项前总自检：一条命令跑完所有可自动化的验收。

顺序有意如此——**先跑会不会崩的，再跑对不对的**：

  1. 全量用例（含冻结面）
  2. 基线 --check（渲染不许漂移）
  3. 四节守恒探针（完备 / 互斥 / 闭合 / 节头==明细）
  4. 结论与聚合探针（verdicts 构成 / 混档渲染 / 结论句算式）
  5. 真实语料 `failed == 0`（这条救过一次：helper 缺失让 9/25 输入静默失败）
  6. ZAP 对账两个验收命令（主机口径）

**登记方式：自注册，不是清单。** `tools/` 下的守卫脚本只要在模块级写下

    GATE_LABEL = "标签"          # 必填，出现即代表"我是门禁项"
    GATE_ARGS  = ("--check",)    # 可选，运行参数
    GATE_ORDER = 2               # 可选，越小越先跑（默认 50）
    GATE_SLOW  = True            # 可选，`--skip-slow` 时跳过

就会被自动发现并执行——**加守卫的人不需要再想起这里**。此前是手工 `run(...)`
一行行登记，漏一行就等于"这个守卫永远不会被跑"（3BOT 报过三次同类）。

用法：
  python tools/check_all.py                 # 全跑
  python tools/check_all.py --skip-slow     # 跳过全量用例（改文档时用）
"""

import argparse
import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# 解析失败的守卫脚本：语法错误＝这个守卫"消失"，但对账两边会同时少掉它，仍然相等。
# 所以必须单独记下来并让门禁失败（3BOT 在 ea4db9c 指出）。
BROKEN_GUARDS = []
# 独立复核登记表：**不用 keyword 开关**。删 keyword 关不掉复核；
# 只有删/改错登记表条目才关得掉——那时 "复核 N 项" 归零，门禁转红。
RECOUNT_MAP = {}
VERIFIED = [0]
# 守卫目录可被覆盖：测试要在里面放临时探针时，指向临时目录，
# 否则"登记的发现面"就是一棵可被测试临时改写的共享状态（真发生过竞态）。
TOOLS = Path(os.environ.get("CYBERMATE_TOOLS_DIR") or (ROOT / "tools"))
RESULTS = []
# 判决的第二来源：即使有人把 RESULTS.append 删掉（变异），
# "打印过 [FAIL]" 也必须让门禁失败——告警不能走被检查的那条通路。
PRINTED_FAILURES = []

# 由本文件自己执行、不在 tools/ 里的检查项（也要登记，才能与"实际跑了什么"对账）
INLINE_LABELS = (
    "全量用例",
    "内联项形态自检",
    "真实语料 failed==0",
    "ZAP 跨视角（data/wire）",
    "ZAP 无交集（data/real）",
)

# 其中 `--skip-slow` 时允许不跑的（只有全量用例）
INLINE_SLOW = ("全量用例",)


def discover_gates():
    """扫描 tools/*.py 里带 `GATE_LABEL` 的脚本，返回执行计划（按 GATE_ORDER 排序）。

    用 ast 读模块级赋值，不用正则：注释里写一句不该被当成登记。
    """
    gates = []
    for path in sorted(TOOLS.glob("*.py")):
        if path.name == "check_all.py":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError) as exc:
            BROKEN_GUARDS.append((path.name, str(exc).splitlines()[0]))
            continue
        fields = {}
        for node in tree.body:
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target = node.targets[0]
            if not isinstance(target, ast.Name) or not target.id.startswith("GATE_"):
                continue
            try:
                fields[target.id] = ast.literal_eval(node.value)
            except (ValueError, SyntaxError):
                continue
        label = fields.get("GATE_LABEL")
        if not label:
            continue
        gates.append({
            "label": label,
            "script": path.name,
            "args": list(fields.get("GATE_ARGS", ())),
            "slow": bool(fields.get("GATE_SLOW", False)),
            "order": int(fields.get("GATE_ORDER", 50)),
        })
    gates.sort(key=lambda gate: (gate["order"], gate["script"]))
    return gates


def check_inline_items(self_path=None):
    """内联项形态自检：INLINE_LABELS 的每一项都必须在源码里真的出现，
    且「真实语料 failed==0」必须带 verify=（独立复算）。

    为什么要 AST 而不是 grep：`verify=None` 也能被 grep 到 —— AST 节点恒为真，
    只有判断"它指向 Name/Attribute/Call"才挡得住"钩子被摘掉却没人发现"。
    `--skip-slow` 时全量用例不跑，这一项仍然跑，所以它是那种场景下的兜底。
    """
    path = Path(self_path or __file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constants = {node.value for node in ast.walk(tree)
                 if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    record_calls = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "record"):
            continue
        if node.args and isinstance(node.args[0], ast.Constant):
            record_calls[node.args[0].value] = node
    problems = []
    for label in INLINE_LABELS:
        if label not in constants:
            problems.append(f"「{label}」没有出现在源码里")
    if "真实语料 failed==0" not in record_calls:
        problems.append("「真实语料 failed==0」不是一条 record(...) 调用")
    if not callable(RECOUNT_MAP.get("真实语料 failed==0")):
        problems.append("登记表里没有「真实语料 failed==0」的复核函数（被删或被置空）")
    return problems


def run(name, cmd, *, cwd=ROOT, ok_codes=(0,)):
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    ok = proc.returncode in ok_codes
    RESULTS.append((name, ok, proc))
    tail = (proc.stdout or proc.stderr or "").strip().splitlines()
    line = f"[{'PASS' if ok else 'FAIL'}] {name}"
    print(line)
    # 判决依据是**打印出来的那行**，不是 ok 变量：否则显示逻辑被改坏时会出现
    # "打印 FAIL、判决通过"，而这个清单的名字还叫 PRINTED_FAILURES。
    if line.startswith("[FAIL]"):
        PRINTED_FAILURES.append(name)
    for line in tail[-2:]:
        print(f"        {line}")
    return proc


def record(name, ok, detail, verify=None):
    """`verify` 显式给就用它，否则查 `RECOUNT_MAP`；两者都没有 = 这一项不做独立复核。"""
    checker = verify or RECOUNT_MAP.get(name)
    if checker is not None:
        VERIFIED[0] += 1
    RESULTS.append((name, ok, None))
    line = f"[{'PASS' if ok else 'FAIL'}] {name}"
    print(f"{line}\n        {detail}")
    if line.startswith("[FAIL]"):
        PRINTED_FAILURES.append(name)
    # 独立复核：detail 是"检查自报的数字"，verify() 是"门禁自己再算一遍"。
    # 不一致说明检查在说谎——与"信不信检查的返回值"无关，因为推导是独立的。
    if checker is not None and ok:
        try:
            expected = checker(detail)
        except Exception as exc:                      # noqa: BLE001
            record(f"{name}·复核", False, f"复核本身失败：{type(exc).__name__}: {exc}")
        else:
            if expected is not None and expected != detail:
                record(f"{name}·复核", False,
                       f"自报「{detail}」≠ 独立复算「{expected}」")


def recount_corpus(_declared_detail=None):
    """独立复算：不信任何检查的自报，自己再跑一次报告取 summary。

    `record(..., verify=recount_corpus)` 用它比对"检查印出的数字"与"门禁自己算的数字"——
    谎只有一个来源，所以对不上就是有人在说谎（或代码变了而口径没变）。
    """
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "recount.json"
        subprocess.run([sys.executable, "-m", "src.report", "data/real",
                        "--format", "json", "--no-timestamp", "-o", str(out)],
                       cwd=str(ROOT), capture_output=True, text=True)
        payload = json.loads(out.read_text(encoding="utf-8"))
        summary = payload["summary"]
    return (f"inputs {summary['inputs']} / ok {summary['ok']} / "
            f"failed {summary['failed']} / findings {summary['findings']}")


RECOUNT_MAP["真实语料 failed==0"] = recount_corpus      # 需要独立复算的检查在此登记


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-slow", action="store_true", help="跳过标了 GATE_SLOW 的项")
    ap.add_argument("--skip-tests", action="store_true",
                    help="只跳过全量用例（测试里递归调门禁时用，避免自己跑自己）")
    args = ap.parse_args()

    print(f"=== CyberMate 结项自检（{ROOT}）===")
    # 状态指纹：每个读输出的人（和每个评审 Agent）第一眼就能确认"这是哪棵树"。
    # 反复被拿旧锚报同一个已修问题，根因就是输出里没有"我验的是哪棵树"。
    # v1.5：PATH 上的 /mingw64/bin/git 在本机会间歇 Permission denied（权限位看着正常），
    # 那次让门禁写出「HEAD unknown」并让一条用例 skip —— "OK(skipped=1)" 与 "OK" 变成两个锚。
    # 这里改成先找一个真正能跑的 git（tools/git_bin.py），找不到才算"判不出"。
    anchor_reason = ""
    anchor = {"note": ""}
    try:
        try:
            from tools.git_bin import anchor_report        # 被当成包导入时
        except ImportError:
            from git_bin import anchor_report              # 直接 `python tools/check_all.py` 时 sys.path[0] 是 tools/
        anchor = anchor_report(ROOT)
        head, dirty, git_ok = anchor["head"], anchor["dirty"], anchor["ok"]
        anchor_reason = anchor["reason"]
    except (OSError, ImportError) as exc:
        head, dirty, git_ok = "unknown", "", False
        anchor_reason = "锚点探测不可用（%s）" % type(exc).__name__
    default_dir = (ROOT / "tools").resolve()
    try:
        is_default = TOOLS.resolve() == default_dir
    except OSError:
        is_default = False
    gate_dir = f"tools（默认）" if is_default else f"{TOOLS}（已重定向）"
    # 门禁目录是可注入输入（CYBERMATE_TOOLS_DIR）：可注入的东西不进指纹，等于指纹只覆盖一半。
    # 5 BOT：git 不可用时原实现打印「工作树 干净」——把"判不出来"说成"干净"，
    # 与本项目的红线（判不出就说判不出）冲突。这里三态：有未提交改动 / 干净 / 未知。
    untracked_n = len(anchor.get("untracked") or [])
    ignored_n = len(anchor.get("ignored") or [])
    if not git_ok:
        tree_state = "未知（%s）" % (anchor_reason or "git 不可用")
    elif dirty:
        tree_state = "有未提交改动"
    elif untracked_n:
        # 4 BOT ①：拆量后 `??` 不进 dirty，于是"有未跟踪文件"的树会打「干净」——
        # 那正是第三轮 `GIT_CONFIG_COUNT` 攻击要伪造的状态，现在成了正常路径。
        # 状态词是闭集，所以加一个词，而不是在 "干净" 后面加括号。
        tree_state = "有未跟踪文件"
    else:
        tree_state = "干净"
    print(f"[STATE] HEAD {head} ｜ 工作树 {tree_state}"
          f" ｜ 门禁目录 {gate_dir}")
    # 1 BOT：锚是**每 worktree** 的（linked worktree 各有自己的 HEAD），
    # 报告里不带路径，两份报告无法对账。打在单独一行，避免改坏既有 STATE 断言。
    print(f"[TREE] {ROOT}")
    if git_ok and untracked_n:
        print("[UNTRACKED] %d 个未跟踪文件（例：%s）——本进程用最小环境跑 git，"
              "看不到全局 ignore 规则，是不是构建产物请自行判断"
              % (untracked_n, (anchor.get("untracked") or [""])[0]))
    # 「干净」不该被读成"没有多余文件"：被排除规则忽略的未跟踪文件单独一行（4 BOT 穿甲②）。
    if git_ok and ignored_n:
        print("[IGNORED] %d 个未跟踪文件被排除规则忽略（细节见下方 WARN）——"
              "「干净」只表示跟踪文件与 HEAD 一致" % ignored_n)
    if not git_ok:
        print("[WARN] 锚点判不出：%s" % (anchor_reason or "git 不可用"))
        # 1 BOT（v1.5 白盒复核）实测：这里原来只打 WARN 就继续，末行照样打印
        # 「全部通过（N 项）」并退出 0 —— 「判不出锚点」被记成「通过」。
        # 与 m94_check 那条「判不出 = 通过」同源：门禁自己也得讲三态。
        # 锚点是这份报告唯一的出处（哪棵树、哪个提交），判不出就不能给绿灯。
        record("锚可判定（git 可用）", False,
               (anchor_reason or "HEAD / 工作树状态判不出来")
               + "；本次结果无法对应到任何提交。装 git、修正 PATH，"
                 "或用 CYBERMATE_GIT=<git 可执行文件> 显式指定后重跑")
    if dirty:
        # 真发生过：评审方把 record(...) 改成恒 True 的变异后没复原，门禁照样全绿。
        print("[WARN] 工作树有未提交改动：本次结果只代表这棵树，不代表任何已提交状态")
    if anchor.get("note"):
        print("[WARN] %s" % anchor["note"])
    # 「通过时也出声」：门禁能判锚，但它不防伪造的 git 可执行文件（1 BOT / 4 BOT 都攻过）。
    # 边界用断言句式写，比让人以为"绿灯=锚不可伪造"安全（4 BOT 的建议原文）。
    # 4 BOT ④：这句原来硬编码「已用 .git 裸文件做第二意见交叉校验」，而 reftable 仓库上
    # 第二意见根本没跑（note 里正说着"未经交叉校验"）—— 同一份输出两句话互相打脸。
    # 现在由 anchor["crosscheck"] 决定措辞，不再靠猜。
    crosscheck = anchor.get("crosscheck")
    if crosscheck == "files":
        boundary = "（HEAD 已用 .git 裸文件做第二意见交叉校验）"
    else:
        boundary = ("（本树 HEAD **未经**文件级交叉校验：ref 存储不是 files 或读不到 .git/HEAD，"
                    "此处的 head 全部来自 git 二进制）")
    print("[信任边界] 锚点只证明「跑 git 的那一刻这棵树是这样」，不证明「跑的人没换过 git」"
          + boundary)
    print()

    gates = discover_gates()
    # 这一项**总是**记录：只在失败时记录的守卫在健康树上不可见，
    # 不可见 ⇒ 可以被静默删除 ⇒ 它保护的洞重新打开（3BOT 在 2688a4a 之后指出）。
    inline_problems = check_inline_items()
    record("内联项形态自检", not inline_problems,
           "；".join(inline_problems) or
           f"{len(INLINE_LABELS)} 项形态正确（含独立复核登记表）")
    if BROKEN_GUARDS:
        record("门禁脚本可解析", False,
               "这些守卫脚本语法错误，等于从门禁里消失了：" +
               "; ".join(f"{name}（{detail}）" for name, detail in BROKEN_GUARDS))
    if not gates:
        print("[FAIL] 门禁登记自检\n        没有发现任何 GATE_LABEL 守卫脚本——自注册被改坏了")
        return 1

    if not (args.skip_slow or args.skip_tests):
        run("全量用例", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"])

    skipped = []
    for gate in gates:
        if args.skip_slow and gate["slow"]:
            skipped.append(gate["label"])
            continue
        script = TOOLS / gate["script"]
        if not script.exists():
            # 发现与执行之间隔着一整套用例的时间：文件可能已被别的进程删掉。
            # 「文件消失」不是「守卫失败」，但也不能算绿——单列 [SKIP] 并说清原因。
            print(f"[SKIP] {gate['label']}")
            print(f"        脚本在发现后消失：{script}")
            skipped.append(gate["label"])
            continue
        run(gate["label"], [sys.executable, str(script), *gate["args"]])

    # 5. 真实语料 failed == 0 —— 直接看 summary，不信退出码
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "real.json"
        subprocess.run([sys.executable, "-m", "src.report", "data/real",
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
        record("真实语料 failed==0", ok, detail)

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
                detail = (f"inputs={inputs} reconciled={summary.get('reconciled')} "
                          f"both={summary.get('both')} "
                          f"cross={summary.get('cross_viewpoint_ports')}")
                record(label, ok, detail)

    # 6.5 独立复核发生过？—— `--skip-slow` 时测试不跑，这行是唯一可观测证据
    print(f"        复核 {VERIFIED[0]} 项（独立复算）")
    if VERIFIED[0] < 1:
        record("独立复核发生过", False,
               "本轮没有任何检查被独立复算：登记表被删或口径漂移")

    # 7. 登记自检：跑过的 == 登记过的。少跑一项（被注释、被改名、被 assert 掉）立刻红。
    executed = [name for name, _, _ in RESULTS]
    declared = {label for label in INLINE_LABELS
                if not ((args.skip_slow or args.skip_tests) and label in INLINE_SLOW)}
    declared |= {gate["label"] for gate in gates if gate["label"] not in skipped}
    missing = sorted(declared - set(executed))
    if missing:
        record("门禁登记自检", False, f"登记了但没执行：{missing}")
    elif len(executed) != len(set(executed)):
        record("门禁登记自检", False, "同名检查出现两次（会掩盖其中一项失败）")

    bad = sorted({name for name, ok, _ in RESULTS if not ok} | set(PRINTED_FAILURES))
    print()
    if bad:
        print(f"未通过 {len(bad)} 项：" + "、".join(bad))
        return 1
    print(f"全部通过（{len(RESULTS)} 项）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
