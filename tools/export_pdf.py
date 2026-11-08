#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""export_pdf.py — 用本机 Chrome 把报告 HTML 转成 PDF（让 `docs/样例交付件.pdf` 可复现重出）。

背景：`docs/样例交付件.pdf` 一直是**手工导出**的。步骤只写在
`docs/操作单-第一次真实运行.md:35-38`（Chrome headless + `--print-to-pdf`），
仓里没有任何脚本，所以它永远追不上代码，和"站点副本停在旧版本"是同一类缺陷。
本脚本把那三步搬进代码，并自己做页数自校验。

用法
    python tools/export_pdf.py --check          # 只读：报 Chrome 在哪、命令会是什么（默认行为）
    python tools/export_pdf.py --verify         # 校验仓内 PDF 与当前 HTML 同源（门禁跑这个）
    python tools/export_pdf.py --export         # 真转：docs/样例交付件.html → docs/样例交付件.pdf
    python tools/export_pdf.py --export --expect-pages 18
    python tools/export_pdf.py --export --html a.html --out b.pdf --expect-pages 3

退出码
    0  成功（--check：找到了 Chrome；--verify：内容一致；--export：转出且页数符合）
    2  找不到 Chrome（**不是通过**：明说找不到，不静默跳过）
    3  转档失败 / 产物缺失 / 产物 0 字节
    4  页数与 --expect-pages 不符
    5  **--verify 判内容不一致**（仓内 PDF 已过期，需要重出）

为什么有 `--verify`（N1）
    `--check` 只能证明"Chrome 在、命令拼得出"，证明不了**内容**一致。
    PDF 每次导出 `/CreationDate` `/ModDate` 都会变（实测同一 HTML 连导两次只差 2 字节），
    所以不能逐字节比。`--verify` 把当前 HTML 导到临时目录，去掉这些易变字段后比
    内容指纹（见 `tools/pdf_identity.py`）——这才是"PDF 与源码同源"的直接证据。
    它**不写仓库**：产物落在 TemporaryDirectory 里，用完即删。

纪律
    · **写操作只发生在 `--export` 下**；默认（含门禁调用）只做只读检查，
      因为导出会改 `docs/`，不能挂进门禁的默认路径。
    · 一律用独立的 `--user-data-dir`（临时目录），用完删掉：
      主 Chrome 正在跑时会抢占默认配置目录，两边的 profile 锁会互相干扰，
      表现为进程挂住或转出空白页。
    · `--print-to-pdf` 的目标路径必须是 **Windows 原生路径**（`D:\\x\\y.pdf`）。
      Chrome 不理解 MSYS 风格（`/c/Users/...`），会把它当成相对路径写到意想不到的位置，
      甚至转完不报错——所以本脚本自己把路径规整成 `C:/...` 再传，别指望调用方记得。
      `file:///` 那份反而要用正斜杠（`Path.as_uri()` 已是这个形态）。
"""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

# —— 自注册进门禁（抄 tools/publish_site.py 的写法：check_all 用 ast 读模块级 GATE_*）——
# 门禁跑 `--verify`：把当前 HTML 导到**临时目录**，与仓内 PDF 比内容指纹。
# 为什么不是 `--check`（N1）：只证明"Chrome 在、命令拼得出"，证明不了内容一致。
# 仍然不写仓库：`--verify` 的产物落在 TemporaryDirectory 里，用完即删。
# 要真导出到 docs/ 仍必须人工加 `--export`。
GATE_LABEL = "PDF 可导出（Chrome 可用）"
GATE_ARGS = ("--verify",)
GATE_ORDER = 6
GATE_SLOW = False

DEFAULT_HTML = "docs/样例交付件.html"
DEFAULT_PDF = "docs/样例交付件.pdf"


def default_root() -> pathlib.Path:
    """脚本在 `tools/` 里 → 仓库根；在别处（草案/临时目录）→ 当前工作目录。"""
    here = pathlib.Path(__file__).resolve()
    if here.parent.name == "tools":
        return here.parents[1]
    return pathlib.Path.cwd()


def chrome_candidates() -> list[pathlib.Path]:
    """候选顺序固定：Program Files → Program Files (x86) → 用户目录。"""
    out: list[pathlib.Path] = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            out.append(pathlib.Path(base) / "Google/Chrome/Application/chrome.exe")
    return out


def find_chrome(explicit: str | None = None) -> pathlib.Path | None:
    if explicit:
        path = pathlib.Path(explicit)
        return path if path.is_file() else None
    for candidate in chrome_candidates():
        if candidate.is_file():
            return candidate
    return None


def msys_to_windows(value: str) -> str:
    """`/c/Users/a/x.pdf` → `C:/Users/a/x.pdf`。

    必须在 `Path()` 之前做：Windows 上 `Path('/c/x')` 不算绝对路径，
    会被 `root / args.out` 拼成 `D:\\...\\c\\x`，于是文件悄悄写到了别处（我第一次跑就是这样）。
    """
    text = str(value)
    match = re.match(r"^/([A-Za-z])/(.*)$", text)
    if match:
        return f"{match.group(1).upper()}:/{match.group(2)}"
    return text


def windows_path(value: str) -> str:
    """把路径规整成 Chrome 能吃的形态：Windows 原生反斜杠。

    今晚的实测：`--print-to-pdf` 收到 MSYS 风格（`/c/Users/...`）时 Chrome 不报错，
    但会当成相对路径写歪，甚至"成功了但文件不在那儿"。反斜杠那份实测可写。
    """
    return str(pathlib.PureWindowsPath(msys_to_windows(value)))


def count_pages(pdf_bytes: bytes) -> int:
    """页数 = `/Type /Page` 出现次数 − `/Type /Pages` 出现次数。

    与 `tools/publish_site.py:57` 同一条算式，别处不要另写一份。
    """
    return pdf_bytes.count(b"/Type /Page") - pdf_bytes.count(b"/Type /Pages")


def build_command(chrome: pathlib.Path, html_uri: str, pdf_path: str, profile: str) -> list[str]:
    return [
        str(chrome),
        "--headless=new",
        "--disable-gpu",
        "--no-pdf-header-footer",
        "--virtual-time-budget=6000",
        f"--user-data-dir={profile}",
        f"--print-to-pdf={pdf_path}",
        html_uri,
    ]


def do_check(chrome: pathlib.Path | None, html: pathlib.Path, pdf: pathlib.Path) -> int:
    if chrome is None:
        print("找不到 Chrome：候选路径都不存在 —— 这份 PDF 没转出来（不是通过）", file=sys.stderr)
        for candidate in chrome_candidates():
            print(f"  试过：{candidate}", file=sys.stderr)
        print("  可用 --chrome <路径> 指定，或设 CHROME_PATH。", file=sys.stderr)
        return 2
    print(f"Chrome：{chrome}")
    print(f"源 HTML：{html}（存在={html.is_file()}）")
    print(f"目标 PDF：{pdf}")
    profile = "%TEMP%/cybermate-pdf-XXXX"
    print("命令：")
    for part in build_command(chrome, html.resolve().as_uri(), windows_path(pdf), profile):
        print(f"  {part}")
    return 0


def _wait_for_product(path: pathlib.Path, timeout: float = 60.0) -> bool:
    """等 Chrome 把文件写完。

    **坑**：Windows 上 `chrome.exe` 只是个启动器，它会先返回 rc=0，真正转档的是子进程；
    立刻 `path.is_file()` 会看到"不存在"——我第一次跑就栽在这，明明产物几秒后才落盘。
    所以这里既等"出现"，也等"大小连续两次不变"，再往下判页数。
    """
    import time

    deadline = time.time() + timeout
    last = -1
    stable = 0
    while time.time() < deadline:
        if path.is_file():
            size = path.stat().st_size
            if size > 0 and size == last:
                stable += 1
                if stable >= 2:
                    return True
            else:
                stable = 0
            last = size
        time.sleep(0.4)
    return path.is_file() and path.stat().st_size > 0


def do_export(chrome: pathlib.Path, html: pathlib.Path, pdf: pathlib.Path,
              expect_pages: int | None, timeout: int) -> int:
    if not html.is_file():
        print(f"源 HTML 不存在：{html} —— 判不出，不是通过", file=sys.stderr)
        return 3
    pdf.parent.mkdir(parents=True, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="cybermate-pdf-")
    try:
        cmd = build_command(chrome, html.resolve().as_uri(), windows_path(pdf), profile)
        print("执行：", " ".join(cmd))
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        # profile 不能立刻删：子进程还在写盘，删了 profile 等于抽掉它的运行时目录
        if not _wait_for_product(pdf, timeout=timeout):
            print(f"转档失败：产物不存在或 0 字节（Chrome rc={proc.returncode}）", file=sys.stderr)
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-3:]
            for line in tail:
                print(f"  {line}", file=sys.stderr)
            return 3
    finally:
        shutil.rmtree(profile, ignore_errors=True)   # 临时 profile 用完就删

    data = pdf.read_bytes()
    pages = count_pages(data)
    print(f"产物：{pdf} ｜ 字节数={len(data)} ｜ 页数={pages}")
    if expect_pages is not None and pages != expect_pages:
        print(f"页数不符：期望 {expect_pages}，实际 {pages} —— 要么源 HTML 变了（重出声明处），"
              f"要么转档被截断", file=sys.stderr)
        return 4
    if expect_pages is None:
        print("提示：未给 --expect-pages，页数未与站点声明比对。")
    return 0


def do_verify(chrome: pathlib.Path, html: pathlib.Path, pdf: pathlib.Path,
              timeout: int) -> int:
    """校验"仓里的 PDF 与当前 HTML 同源"——N1 的正面证据。

    做法：把当前 HTML 导到**临时目录**（不碰仓库），去掉时间戳/ID 后比内容指纹。
    以前的「PDF 可导出」只证明 Chrome 在、命令能拼出来；这一项证明的是内容一致。

    退出码：0 一致；2 找不到 Chrome；3 转档失败；5 内容不一致（PDF 已过期）。
    """
    import pdf_identity  # 同目录模块

    if not pdf.is_file():
        print(f"目标 PDF 不存在：{pdf} —— 判不出，不是通过", file=sys.stderr)
        return 3
    committed = pdf.read_bytes()
    expected = pdf_identity.digest(committed)

    with tempfile.TemporaryDirectory(prefix="cybermate-pdfid-") as tmp:
        fresh_path = pathlib.Path(tmp) / "fresh.pdf"
        rc = do_export(chrome, html, fresh_path, None, timeout)
        if rc != 0:
            print("转档失败：没法生成对照件 —— 这是失败，不是跳过", file=sys.stderr)
            return 3
        fresh = fresh_path.read_bytes()

    actual = pdf_identity.digest(fresh)
    pages = count_pages(committed)
    print(f"仓内 PDF 内容指纹 = {expected}（{len(committed):,} 字节 / {pages} 页）")
    print(f"现导出内容指纹   = {actual}（{len(fresh):,} 字节）")
    if expected == actual:
        print("一致：仓里的 PDF 就是当前 HTML 转出来的（时间戳已归一化后比对）")
        return 0

    print("不一致：仓里的 PDF 与当前 HTML 不同源 —— 需要重出", file=sys.stderr)
    print(f"  仓内易变字段 = {pdf_identity.volatile_fields(committed)}", file=sys.stderr)
    print(f"  新导易变字段 = {pdf_identity.volatile_fields(fresh)}", file=sys.stderr)
    print("  重出：python tools/export_pdf.py --export", file=sys.stderr)
    return 5


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="export_pdf",
                                     description="用本机 Chrome 把报告 HTML 转成 PDF（可复现）")
    parser.add_argument("--html", default=DEFAULT_HTML, help=f"源 HTML（默认 {DEFAULT_HTML}）")
    parser.add_argument("--out", default=DEFAULT_PDF, help=f"目标 PDF（默认 {DEFAULT_PDF}）")
    parser.add_argument("--expect-pages", type=int, default=None,
                        help="期望页数；对不上即非 0 退出（建议给成站点首页声明的那个数）")
    parser.add_argument("--chrome", default=os.environ.get("CHROME_PATH"),
                        help="Chrome 可执行文件路径（默认按 Program Files → Program Files (x86) → LOCALAPPDATA 找）")
    parser.add_argument("--timeout", type=int, default=120, help="转档超时秒数（默认 120）")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="只读：报 Chrome 位置与将执行的命令（默认）")
    mode.add_argument("--export", action="store_true", help="真转档（会写目标 PDF）")
    mode.add_argument("--verify", action="store_true",
                      help="校验仓内 PDF 与当前 HTML 同源（导到临时目录后比内容指纹，不写仓库）")
    args = parser.parse_args(argv)

    root = default_root()
    html = pathlib.Path(msys_to_windows(args.html))
    if not html.is_absolute():
        html = root / html
    pdf = pathlib.Path(msys_to_windows(args.out))
    if not pdf.is_absolute():
        pdf = root / pdf

    chrome = find_chrome(args.chrome)
    if args.export:
        if chrome is None:
            return do_check(None, html, pdf)          # 走同一条"找不到就明说"的分支
        return do_export(chrome, html, pdf, args.expect_pages, args.timeout)
    if args.verify:
        if chrome is None:
            return do_check(None, html, pdf)
        return do_verify(chrome, html, pdf, args.timeout)
    return do_check(chrome, html, pdf)


if __name__ == "__main__":
    sys.exit(main())
