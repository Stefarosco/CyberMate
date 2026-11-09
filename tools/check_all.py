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

# ── HERMES-01（P0）修法：期望项必须是**静态字面表** ──────────────────────────
# 原实现把 `discover_gates()` 的结果当期望集，于是"把登记项和执行项一起删掉"
# （删掉一个 gate 脚本、或抹掉它的 GATE_LABEL）会让 declared 与 executed
# **同时缩水**，差集为空 → 全绿。**门禁自己给自己出题**，这正是 P0。
# 现在：期望集是人维护的字面表，被测对象（tools/*.py 的 GATE_LABEL）不能证明它。
EXPECTED_GATES = (
    "渲染基线 --check",
    "四节守恒探针",
    "结论与聚合探针",
    "发布件一致性",
    "PDF 可导出（Chrome 可用）",
    "独立验收探针",
    # 2026-11-09：新增。原来只有「真实语料 failed==0」扫 data/real（25 份冻结基线），
    # 473 份新抓包一条门禁都不跑；N11（4 份解析失败）就是这样被人工发现的。
    "真实语料全覆盖（data/real*）",
)
# 慢项：`--skip-slow` 时这两项都不跑（全量用例是 inline，独立验收探针是 gate）
EXPECTED_SLOW = ("全量用例", "独立验收探针")

# 指纹 = 对**静态期望集**排序后取 sha256。它不是从 discover_gates() 算出来的：
# 想改期望集，必须同时改这个常量 —— 一处改动变成两处，评审看得见。
EXPECTED_FINGERPRINT = (
    "cee325e7389fff397fe8239abe8c8b754956c15863ca31ce0bca8d4e8831bab2"
)

# ── 门禁目录重定向必须**显式授权**（4-bot E1 / 2-bot 逃逸③，P1）────────────
# 只靠 `CYBERMATE_TOOLS_DIR` 一个环境变量就能把 6 个门禁全换成空壳脚本，
# 而门禁照样打印「全部通过（10 项）」——指纹按设计不覆盖 tools/*.py，挡不住。
# 现在：重定向到非默认目录必须**同时**给 `--allow-stub-tools`，否则直接红。
DEFAULT_TOOLS = (ROOT / "tools")

# 项数下限：**按 flag 组合写死的字典**，不从期望表派生（4-bot E2）。
# 派生的问题：改期望表时下限跟着降，于是"删两项 + 同步指纹"能静默通过。
# 字典是独立字面量——少一项就与字典对不上，与指纹互为第二意见。
MIN_ITEMS_BY_FLAGS = {
    (False, False): 12,   # 无 flag（2026-11-09 新增「真实语料全覆盖」：11 → 12）
    (True, False): 11,    # --skip-tests
    (False, True): 10,    # --skip-slow
    (True, True): 10,     # 两者
}


def expected_labels(*, skip_slow=False, skip_tests=False):
    """按 flags 算出**应该跑**的项（来自静态表，不看被测目录）。"""
    skip = set()
    if skip_slow:
        skip.update(EXPECTED_SLOW)
    if skip_tests:
        skip.add("全量用例")          # --skip-tests 只跳全量用例
    return {label for label in list(INLINE_LABELS) + list(EXPECTED_GATES)
            if label not in skip}


def verify_registry(executed, *, skip_slow=False, skip_tests=False):
    """登记自检：返回 ``(ok, 明细列表)``。

    三条独立判据，任一不成立即红：
      ① 期望的每一项都执行过（少了 → 红）
      ② 执行过的每一项都在期望表里（多了 → 红，新增门禁必须登记）
      ③ 期望集指纹与常量一致 + 执行项数不低于 MIN_ITEMS（第二意见，防"两张表一起改"）
    """
    import hashlib

    executed_list = list(executed)
    executed_set = set(executed_list)
    expected = expected_labels(skip_slow=skip_slow, skip_tests=skip_tests)
    problems = []

    missing = sorted(expected - executed_set)
    if missing:
        problems.append(f"登记了但没执行：{missing}")
    extra = sorted(executed_set - expected)
    if extra:
        problems.append(f"执行了但没登记：{extra}（新增门禁必须写进 EXPECTED_GATES）")
    if len(executed_list) != len(executed_set):
        problems.append("同名检查出现两次（会掩盖其中一项失败）")

    fingerprint = hashlib.sha256(
        "\n".join(sorted(list(INLINE_LABELS) + list(EXPECTED_GATES))).encode("utf-8")
    ).hexdigest()
    if fingerprint != EXPECTED_FINGERPRINT:
        problems.append(
            f"期望集指纹不符（算得 {fingerprint[:12]}…，常量 {EXPECTED_FINGERPRINT[:12]}…）"
            "：有人改了期望表却没同步常量，或改了常量没说明理由")
    floor = MIN_ITEMS_BY_FLAGS[(bool(skip_tests), bool(skip_slow))]
    if len(executed_list) != floor:
        problems.append(
            f"执行项数 {len(executed_list)} != 该 flag 组合的下限 {floor}"
            "（少跑或多跑都要说明，不许静默变数字）")
    return (not problems), problems


def registry_problems(executed, discovered, *, skip_slow=False, skip_tests=False):
    """把登记自检的全部判据集中到一处（main 与 `CYBERMATE_REGISTRY_ONLY` 共用）。"""
    _, problems = verify_registry(
        list(executed), skip_slow=skip_slow, skip_tests=skip_tests)
    # 第二意见：自动发现的 gate 必须全部在静态表里，静态表里的也必须都能被发现。
    # 删掉一个 gate 脚本时 executed 与 discovered 会一起缩水，只有这条抓得住。
    unregistered = sorted(set(discovered) - set(EXPECTED_GATES))
    if unregistered:
        problems.append(f"发现到未登记的门禁：{unregistered}")
    # **不按 flag 剔除慢项**——"这一项本轮不跑"和"这一项的文件没了"是两件事。
    missing_scripts = sorted(set(EXPECTED_GATES) - set(discovered))
    if missing_scripts:
        problems.append(f"期望的门禁在 tools/ 里找不到（被删或改名）：{missing_scripts}")
    return problems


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


def failure_lines(text: str) -> list:
    """从子进程输出里提取失败用例名（`FAIL:` / `ERROR:` 行）。

    HERMES-10：判红时只回显末两行会把失败用例名截掉，下一个人只能重跑一遍全量。
    """
    names = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("FAIL: ") or stripped.startswith("ERROR: "):
            head = stripped.split(":", 1)[1].strip()
            names.append(head.split(" (")[0].strip() or head)
    return names


# ---------------- 单项超时（台账 E1 / HERMES-08）----------------
# 为什么必须有：`subprocess.run` 不带 timeout 时，一个死循环守卫会让门禁**永远挂着**——
# 既不是红也不是绿，CI 上表现为"一直没结果"，而这恰好是最容易被忽略的状态。
# **护栏自己没有护栏**，就是这一项。
DEFAULT_ITEM_TIMEOUT = 1800          # 全量用例实测约 540s，留 3 倍余量
TIMEOUT_ENV = "CM_GATE_ITEM_TIMEOUT"


def item_timeout() -> int:
    """单项超时秒数：环境变量 `CM_GATE_ITEM_TIMEOUT` > 默认值。非法值回落并告知。"""
    raw = os.environ.get(TIMEOUT_ENV)
    if raw:
        try:
            value = int(raw)
        except ValueError:
            print(f"  ! {TIMEOUT_ENV}={raw!r} 不是整数，回落到默认 {DEFAULT_ITEM_TIMEOUT}s")
        else:
            return max(1, value)
    return DEFAULT_ITEM_TIMEOUT


class _TimedOut:
    """超时占位：让上游照旧读 `returncode` / `stdout` / `stderr`，不必到处判空。"""

    def __init__(self, limit: int):
        self.returncode = -9
        self.timed_out = True
        self.stdout = (f"[SEC-TIMEOUT] 超过 {limit}s 未结束，已终止"
                       f"（{TIMEOUT_ENV} 可调；这是失败，不是跳过）")
        self.stderr = ""


def subprocess_capture(cmd, *, cwd=ROOT, timeout=None):
    """带超时的 `subprocess.run`。超时不抛异常，统一返回 `_TimedOut` 占位。"""
    limit = item_timeout() if timeout is None else timeout
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=limit)
    except subprocess.TimeoutExpired:
        return _TimedOut(limit)
    proc.timed_out = False
    return proc


def run(name, cmd, *, cwd=ROOT, ok_codes=(0,), scan_fail_lines=False, timeout=None):
    proc = subprocess_capture(cmd, cwd=cwd, timeout=timeout)
    # 超时是**第三种结局**：不是通过，也不是普通失败——必须显式记成 FAIL，
    # 否则一个死循环守卫会让门禁永远挂着（既不是红也不是绿）。
    ok = (not getattr(proc, "timed_out", False)) and proc.returncode in ok_codes
    # 守卫的失败表达方式原先只有退出码，但**从没写进契约**：实测一个只
    # `print("[FAIL]")` 却 `exit 0` 的 gate 会被记成 PASS（2-bot 打穿，P1）。
    # 这里两种表达都认：退出码非零 **或** 自己 stdout 里出现 `[FAIL]` 行，都算失败。
    #
    # **但只对 gate 生效**（`scan_fail_lines=True`）：测试套件会把门禁的 `[FAIL]`
    # 输出原样回显进自己的 stdout（我们自己的用例就这么干），若也扫，
    # 全量用例会被判成失败 —— 实测踩过：单跑 `Ran 2223 tests — OK`，门禁里却红。
    gate_printed_fail = scan_fail_lines and any(
        line.lstrip().startswith("[FAIL]")
        for line in (proc.stdout or "").splitlines())
    if gate_printed_fail:
        ok = False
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
    if not ok:
        # HERMES-10：末两行常常只剩进度点或最后一句话，失败用例名被截掉。
        # 判红时必须把「红在哪」直接写出来，否则下一个人只能重跑一遍全量。
        names = failure_lines(f"{proc.stdout or ''}\n{proc.stderr or ''}")
        if names:
            shown = names[:10]
            print(f"        失败项（{len(names)} 条）：")
            for nm in shown:
                print(f"          · {nm}")
            if len(names) > len(shown):
                print(f"          …另有 {len(names) - len(shown)} 条")
        else:
            print("        未从输出中提取到失败用例名（该守卫的输出格式不是 unittest 形态）")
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
        proc = subprocess_capture([sys.executable, "-m", "src.report", "data/real",
                                   "--format", "json", "--no-timestamp", "-o", str(out)],
                                  timeout=600)
        if getattr(proc, "timed_out", False):
            # 交给 record() 的 `except Exception` 记成一条 FAIL（"复核本身失败"），
            # 不让门禁因为复算挂住而无声停在这里。
            raise RuntimeError(f"独立复算超时：{proc.stdout}")
        payload = json.loads(out.read_text(encoding="utf-8"))
        summary = payload["summary"]
    return (f"inputs {summary['inputs']} / ok {summary['ok']} / "
            f"failed {summary['failed']} / findings {summary['findings']}")


RECOUNT_MAP["真实语料 failed==0"] = recount_corpus      # 需要独立复算的检查在此登记


def tools_dir_problems():
    """门禁目录被重定向却没有显式授权 → 红（4-bot E1 / 2-bot 逃逸③，P1）。"""
    if TOOLS.resolve() == DEFAULT_TOOLS.resolve():
        return []
    if "--allow-stub-tools" in sys.argv:
        return []
    return [
        f"门禁目录被重定向到 {TOOLS}，但没有给 --allow-stub-tools："
        "一个环境变量就能让整套门禁变成空壳，而输出照样写「全部通过」"
    ]


def _registry_only():
    """只跑登记自检（`CYBERMATE_REGISTRY_ONLY=1`），给测试用，零副作用。

    为什么需要这个模式：端到端验证"删掉一个 gate 脚本必须红"必须用**真实的**
    `check_all.py`，但如果它跑完整流程，就会在 `unittest` 里再启动一次门禁
    （门禁套门禁），并发争用 `docs/` / PDF / 站点同步 —— 实测把 `发布件一致性`
    弄红过。这个模式只做「发现 + 登记判据」，不执行任何检查。
    """
    skip_slow = "--skip-slow" in sys.argv
    skip_tests = "--skip-tests" in sys.argv
    gates = discover_gates()
    skipped = [g["label"] for g in gates if skip_slow and g["slow"]]
    executed = [label for label in INLINE_LABELS
                if not ((skip_slow or skip_tests) and label in INLINE_SLOW)]
    executed += [g["label"] for g in gates if g["label"] not in skipped]
    problems = tools_dir_problems() + registry_problems(executed, {g["label"] for g in gates},
                                 skip_slow=skip_slow, skip_tests=skip_tests)
    # `[EXEC]` 而不是 `[PASS]`：这些项**本轮并没有真跑**，只是"按计划会跑"。
    # 必须**先于**判据打印：判据红的时候，"本轮本来打算跑什么"同样是定位所需的信息。
    for label in executed:
        print(f"[EXEC] {label}")
    if problems:
        print("[FAIL] 门禁登记自检")
        for problem in problems:
            print(f"        {problem}")
        print("\n未通过 1 项：门禁登记自检")
        return 1
    print("[PASS] 门禁登记自检")
    print(f"\n全部通过（{len(executed)} 项）")
    return 0


def main():
    if os.environ.get("CYBERMATE_REGISTRY_ONLY"):
        return _registry_only()
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-slow", action="store_true", help="跳过标了 GATE_SLOW 的项")
    ap.add_argument("--allow-stub-tools", action="store_true",
                    help="允许 CYBERMATE_TOOLS_DIR 指向非 tools/ 目录（只给测试/演示用）")
    ap.add_argument("--skip-tests", action="store_true",
                    help="只跳过全量用例（测试里递归调门禁时用，避免自己跑自己）")
    ap.add_argument("--parallel-tests", type=int, default=0, metavar="N",
                    help="用 N 进程并行跑全量用例（迭代用，约 190s；定锚/交付不要加）")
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
        # 迭代用：`--parallel-tests N` 走 tools/run_tests.py 的并行入口（实测 2400+ 用例
        # 从 550–770s 降到约 190s）。**默认仍是串行**：串行是唯一权威口径，
        # 定锚/交付/发版时不要带这个开关。
        parallel_n = getattr(args, "parallel_tests", 0)
        if parallel_n:
            run("全量用例", [sys.executable, str(TOOLS / "run_tests.py"),
                             "--parallel", str(parallel_n), "--skip-agree"])
        else:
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
        run(gate["label"], [sys.executable, str(script), *gate["args"]],
            scan_fail_lines=True)

    # 5. 真实语料 failed == 0 —— 直接看 summary，不信退出码
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "real.json"
        proc = subprocess_capture([sys.executable, "-m", "src.report", "data/real",
                                   "--format", "json", "--no-timestamp", "-o", str(out)],
                                  timeout=600)
        ok = False
        detail = (f"生成超时：{proc.stdout}" if getattr(proc, "timed_out", False)
                  else "无法生成报告")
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
                proc = subprocess_capture(
                    [sys.executable, "-m", "src.ingest", "zap", str(zap),
                     "--input", inputs, "--format", "json", "-o", str(out)],
                    timeout=600)
                if getattr(proc, "timed_out", False):
                    record(f"{label}", False, f"生成超时：{proc.stdout}")
                    continue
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

    # 7. 登记自检：期望集是**静态表**，不是自动发现的结果（HERMES-01，P0）。
    #    原实现用 discover_gates() 当期望集：把登记项与执行项一起删掉，两边同时缩水、
    #    差集为空 → 全绿。现在三条独立判据（缺/多/指纹+下限）任一不成立就红。
    executed = [name for name, _, _ in RESULTS]
    problems = tools_dir_problems() + registry_problems(
        executed, {gate["label"] for gate in gates},
        skip_slow=args.skip_slow, skip_tests=args.skip_tests)
    if problems:
        record("门禁登记自检", False, "；".join(problems))

    bad = sorted({name for name, ok, _ in RESULTS if not ok} | set(PRINTED_FAILURES))
    print()
    if bad:
        print(f"未通过 {len(bad)} 项：" + "、".join(bad))
        return 1
    print(f"全部通过（{len(RESULTS)} 项）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
