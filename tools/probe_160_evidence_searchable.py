"""1.6.0 验收件（五）：`evidence` 是不是输入的**子串**（对外承诺的守卫）。

为什么需要这件：报告 `检查范围` 写「证据出处按容器不同」，`已知局限 7` 写「证据以规范化文本
（canonical_text）为基准，不是原始文件；HAR 等格式的原文里找不到头行原文属正常」。
**这两句是承诺，承诺必须有守卫** —— 否则哪天有人删掉那句限定、或者把 raw 的取证据逻辑改成
规范化文本，报告还在承诺，客户照着搜一条也搜不到。

实测口径（本件复算，不是引用）：
    .raw / .curl  → 证据逐字可在原文件里搜到
    .har          → 证据是 `name`/`value` 两字段重建的，原文里搜不到

**四个细分构成是给语料钉死的**（钉在 2026-11-04 这批语料上，**三个数必须分开写**，混用就会报错分母：

    输入  91 份 = real 25（9 curl + 4 har + 12 raw）+ wire 50 + wire-tls 16
    目录  93 条 = 91 输入 + 2 份 README.md（wire / wire-tls 各一）
    磁盘  94 个 = 93 + data/real/.gitattributes（隐藏文件，`ls` 看不见、`find -type f` 才看得见）

本件只对**输入**计数（按 .raw/.curl/.har 过滤），README 与 .gitattributes 不是被测对象。

**分母必须点名，不许用 `data/*` 通配**：`data/` 下除三批语料外还有 `formats` / `samples` /
`external` / `real-20261102` 等目录，一个 `data/*/*.raw` 就会把它们扫进来（实测同一条 grep：
宽通配 **8** 份含 ACAO，点名三批 **6** 份）。结论对但命令宽，抄走的人会拿到 8。）：
语料一改（加/删报文）必须重算（`14 + 21 + 0 + 0 = 35`），跟 `probe_160_p01_verdicts.py` 同一个处理。
只断「不可搜 == 35」分辨力不够：**取证据的字段枚举坏掉时，21 条头行仍会"整行搜不到"，35 还是 35**。

断四件事：
  1. 前置：每条 finding 的 `input` 都能在语料目录里找到对应文件（防"路径没对上 → 全部算不可搜"的空过）
  2. **非 HAR 容器可搜率必须是 100%** —— 这条有牙：取证据逻辑一改就红
  3. 若 HAR 存在不可搜条数，**Markdown 报告必须写明那条限定**（`已知局限` 第 7 条）
     —— 这条有牙：谁删了限定句，本件立刻红

用法：``python tools/probe_160_evidence_searchable.py``，全过打印 OK，否则以 1 退出。不上门禁。
"""

import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
FAILS = []
CHECKS = 0          # 断言总数（分母）：换版本时分母会变，必须自打印

# 已知局限第 7 条的原文片段：删掉/改写它，本件必须红
CAVEAT = "HAR 等格式的原文里找不到头行原文属正常"

CORPORA = ("real", "wire", "wire-tls")


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" ｜ {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def caveat_paragraph(md):
    """取「已知局限」里那条**以 canonical_text 为基准**的说明（按空行切段）。

    只认同时满足三件事的段：提到 HAR + 有否定语义（搜不到/找不到）+ 有解释语义（规范化/重建）。
    早先版本只要求 "HAR + 局限" 就返回，结果命中了「检查范围」那段 —— **变异取证发现它是假绿**：
    把已知局限 7 整句删掉，本件仍然全绿。现在钉在 canonical_text 这一步上。

    再用「最长段」当选择器会**重新引入假红**（实测 2026-11-05）：`SCOPE_LINES` 里
    「检查范围」段同时具备 HAR + 搜不到 + 重建（它确实在讲 HAR 头行与状态行怎么来的），
    长度 683 > 已知局限那段 636，于是"最长"选中了它，而它不含 `canonical_text` →
    断言红。**内容没错，错的是选择器**：所以改成"在合格段里先找点名 canonical_text 的那段"，
    找不到才退回最长段（此时断言该红，且错误信息还能看到最长段长什么样）。
    """
    blocks = []
    for block in md.split("\n\n"):
        if "HAR" not in block:
            continue
        if not re.search(r"搜不到|找不到|不是原文|无法逐字", block):
            continue
        if not re.search(r"规范化|canonical_text|重建|由字段|按字段", block):
            continue
        blocks.append(block.strip())
    for block in blocks:                      # 文档顺序优先：先出现的先认
        if "canonical_text" in block:
            return block
    return max(blocks, key=len) if blocks else ""


def run_report(dataset, fmt, out=None):
    args = [PY, "-m", "src.report", f"data/{dataset}", "--format", fmt, "--no-timestamp"]
    if out is not None:
        args += ["-o", str(out)]
    proc = subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-500:]
    return out.read_text(encoding="utf-8") if out is not None else proc.stdout


INPUT_EXTS = {".raw", ".curl", ".har"}          # 只认抓包；README.md / .gitattributes 不是输入


def index_inputs(dataset):
    """只收抓包文件。把 README、.gitattributes 算进来会让"语料份数"这个分母悄悄变大。"""
    return {p.name: p for p in (ROOT / "data" / dataset).rglob("*")
            if p.is_file() and p.suffix.lower() in INPUT_EXTS}


def classify_unsearchable(evidence, haystack):
    """不可搜的证据属于哪种"诚实的重建"。

    status    : 状态行（`HTTP/1.1 200 OK`）—— HAR 里没有原始状态行，报告明说"文件里搜不到这行原文"
    hdr_both  : 头行整行搜不到，但 name 与 value **各自都是原文子串** → 报告说的"按 name/value 重建"
    hdr_half  : 只有一半可搜 —— 字段枚举出问题
    neither   : 两半都搜不到 —— 字段名或取值猜错了
    """
    ev = (evidence or "").strip()
    if ev.startswith("HTTP/"):
        return "status"
    if ":" in ev:
        name, value = ev.split(":", 1)
        name_ok = name.strip().encode("utf-8") in haystack
        value_ok = value.strip().encode("utf-8") in haystack
        if name_ok and value_ok:
            return "hdr_both"
        return "hdr_half" if (name_ok or value_ok) else "neither"
    return "other"


def measure(dataset):
    tmp = Path(tempfile.mkdtemp()) / f"{dataset}.json"
    payload = json.loads(run_report(dataset, "json", tmp))
    findings = payload.get("findings") or []
    files = index_inputs(dataset)

    missing_inputs = sorted({f.get("input") for f in findings} - set(files))
    check(f"{dataset} · 前置：每条 finding 的 input 都能定位到文件",
          not missing_inputs,
          f"找不到 {missing_inputs[:3]}" if missing_inputs else f"{len(files)} 份输入")

    stats = Counter()
    unsearchable = []
    for f in findings:
        path = files.get(f.get("input"))
        if path is None:
            continue
        haystack = path.read_bytes()
        needle = (f.get("evidence") or "").encode("utf-8")
        ext = path.suffix.lstrip(".").lower() or "(none)"
        ok = bool(needle) and needle in haystack
        stats[(ext, ok)] += 1
        if not ok:
            unsearchable.append((ext, f.get("input"), f.get("rule_id"),
                                 (f.get("evidence") or "")[:40],
                                 classify_unsearchable(f.get("evidence"), haystack)))

    exts = sorted({ext for ext, _ in stats})
    for ext in exts:
        good, bad = stats[(ext, True)], stats[(ext, False)]
        print(f"    {dataset} · {ext:6s} 可搜 {good:4d} / 不可搜 {bad:4d}")
    return stats, exts, unsearchable, len(findings)


def denominator_guard():
    """分母点名：本件只认三批语料 —— 按**跟踪真相**点名，不按工作树现象。

    三层分母（今晚实操总结）：
      第一层 按目录点名    —— `data/*` 通配会把 formats / real-20261102 扫进来（实测同一条 grep：宽 8 份 vs 点名 6 份）
      第二层 按格式点名    —— .raw 是头行、HAR 是 "name"/"value" 字段；只做行首锚会漏掉 HAR 内嵌的同名头
      第三层 按树点名      —— `data/reports/` 被 .gitignore（0 跟踪文件），只在**跑过生成的那棵树**里存在；
                              用 `iterdir()` 打印"目录清单"会在不同树上给出不同结果，读者会当成语料目录数

    所以这里用 `git ls-files data` 取跟踪真相：任何树上打印都一样。
    """
    dirs, note = set(), ""
    try:
        sys.path.insert(0, str(ROOT / "src"))
        from gitinfo import git_bin                      # 项目自己的 git 定位（PATH 上的 git 会 PermissionError）
        git = git_bin()
        proc = subprocess.run([git, "ls-files", "data"], cwd=str(ROOT),
                              capture_output=True, text=True)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split("/")
                if len(parts) >= 3:                      # data/<dir>/<file> —— 只认真正的子目录
                    dirs.add(parts[1])
        else:
            note = f"git ls-files 失败 rc={proc.returncode}"
    except Exception as exc:                             # 没有 git 也要能跑
        note = f"取跟踪真相失败：{exc!r}"

    check("分母 · 本件点名的语料目录正好是三批",
          set(CORPORA) == {"real", "wire", "wire-tls"}, str(CORPORA))
    if dirs:
        print(f"    data/ 下被 git 跟踪的子目录（本件不读）：{sorted(dirs - set(CORPORA))}")
    present = {p.name for p in (ROOT / "data").iterdir() if p.is_dir()}
    print(f"    data/ 下的工作树目录（含未跟踪产物，仅供参考）：{sorted(present - set(CORPORA))}"
          + (f"  ｜ {note}" if note else ""))
    print(f"    files 登记口径：输入 91 = real 25 + wire 50 + wire-tls 16（README / .gitattributes 不是输入）")


def main():
    print("=== 1.6.0 验收（五）：evidence 是否为输入子串 ===")
    denominator_guard()
    total = Counter()
    har_bad = {}
    all_unsearchable = []
    for dataset in CORPORA:
        stats, exts, unsearchable, n = measure(dataset)
        total.update(stats)
        all_unsearchable += [(dataset,) + u for u in unsearchable]
        for ext in exts:
            total[(f"{dataset}:{ext}", True)] += stats[(ext, True)]
            total[(f"{dataset}:{ext}", False)] += stats[(ext, False)]
        har_bad[dataset] = sum(1 for u in unsearchable if u[0] == "har")
        print()

    exts = sorted({e for e, _ in total if ":" not in e})
    print(f"合计：可搜 {sum(v for (e, ok), v in total.items() if ok and ':' not in e)}"
          f" / 不可搜 {sum(v for (e, ok), v in total.items() if not ok and ':' not in e)}")
    print()

    # 2) 非 HAR 容器必须 100% 可搜
    for ext in exts:
        if ext == "har":
            continue
        bad = sum(v for (e, ok), v in total.items() if e == ext and not ok)
        check(f"证据可搜率 · .{ext} 不可搜必须为 0", bad == 0, f"不可搜 {bad} 条")

    # 3) 不可搜的**构成**必须对得上（只断总数分辨不出"字段枚举坏掉"）
    broken = Counter(row[5] for row in all_unsearchable)   # 0=语料 1=ext 2=input 3=rule 4=证据 5=归类
    target = {"status": 14, "hdr_both": 21, "hdr_half": 0, "neither": 0, "other": 0}
    for kind, want in target.items():
        got = broken.get(kind, 0)
        check(f"不可搜构成 · {kind} == {want}", got == want, f"实际 {got}")
    check("不可搜构成 · 四项相加 == 不可搜总数（14+21+0+0=35）",
          sum(broken.get(k, 0) for k in target) == len(all_unsearchable),
          f"{sum(broken.get(k, 0) for k in target)} vs {len(all_unsearchable)}")

    # 4) HAR 不可搜时，报告必须写明限定 —— 按**语义**断，不按词断
    har_uns = sum(har_bad.values())
    if har_uns:
        md = run_report("real", "markdown")
        para = caveat_paragraph(md)
        check("HAR 不可搜存在 → 报告必须在**同一段**里说清『按 canonical_text 取证据，HAR 原文搜不到』",
              bool(para) and "canonical_text" in para
              and bool(re.search(r"HAR", para))
              and bool(re.search(r"搜不到|找不到|不是原文|无法搜到|无法逐字", para))
              and bool(re.search(r"重建|由字段|规范化|按字段", para)),
              (para[:110] + "…") if para else "没找到含 HAR 的段落")
    else:
        check("HAR 不可搜为 0（无需限定句）", True)

    if all_unsearchable:
        print(f"\n不可搜样本（前 5）：")
        for row in all_unsearchable[:5]:
            print(f"    {row[0]:9s} {row[2]:26s} {row[3]:40s} 证据={row[4]}")

    print()
    if FAILS:
        print(f"未通过 {len(FAILS)} 项：")
        for name in FAILS:
            print(f"  - {name}")
        return 1
    print("OK：非 HAR 证据全部可搜，HAR 的限定句在报告里")
    return 0


if __name__ == "__main__":
    _rc = main()
    print(f"断言 {CHECKS} 条 ／ 未通过 {len(FAILS)} 条 ／ rc={_rc}")
    raise SystemExit(_rc)
