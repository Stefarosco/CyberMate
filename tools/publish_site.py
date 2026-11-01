"""发布站点：把 `docs/site/` 原样推到静态托管，**不在发布时手改内容**。

为什么要有这个脚本（3BOT 的观察）：

    线上 `<a href="mailto:gzx…@outlook.com">`
    仓库 `<a href="mailto:你的邮箱@example.com">`

两边不一致，是因为"发布"这一步是**手工替换**。手工替换必然漂移：从仓库重发就换回占位符，
把线上版提交进仓库就把个人邮箱写进新历史。**发布动作必须可复现，否则它就不是流程，是一次性操作。**

用法：

    python tools/publish_site.py                     # 只检查：站点数字与样例 PDF 是否一致
    python tools/publish_site.py --out /path/to/repo # 复制进去（不替换任何内容）

发布件里**不存在**需要替换的占位符：联系方式指向 GitHub 主页，不写个人邮箱。
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SITE = PROJECT_ROOT / "docs" / "site"
FILES = ("index.html", "样例交付件.pdf")
# 发布件里**不允许**出现的东西：个人邮箱、未遮罩的凭据值
EMAIL = re.compile(r"[\w.\-+]+@[\w\-]+\.[\w.\-]+")
SECRET = re.compile(r"(?:Set-Cookie|Cookie|Authorization)\s*:\s*[\w.\-\[\]]+=([^;\s<`|]{6,})", re.I)


def check() -> list[str]:
    problems = []
    index = SITE / "index.html"
    if not index.exists():
        return ["缺少 docs/site/index.html"]
    text = index.read_text(encoding="utf-8")

    for mail in EMAIL.findall(text):
        if not mail.endswith("example.com"):
            problems.append(f"index.html 里出现真实邮箱：{mail}（发布件别写个人邮箱，用主页或别名）")

    for value in SECRET.findall(text):
        if value.upper().startswith("REDACTED") or set(value) <= set(".<>*xX"):
            continue
        problems.append(f"index.html 里出现未遮罩的凭据值：{value[:8]}…")

    if "本样例" in text:
        match = re.search(r"本样例 (\d+) 页", text)
        pdf = SITE / "样例交付件.pdf"
        if not match:
            problems.append("index.html 写了样例页数但没给数字")
        elif pdf.exists():
            data = pdf.read_bytes()
            pages = data.count(b"/Type /Page") - data.count(b"/Type /Pages")
            if int(match.group(1)) != pages:
                problems.append(f"页面声明 {match.group(1)} 页，PDF 实际 {pages} 页")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="publish_site", description="发布站点（可复现，不手改内容）")
    parser.add_argument("--out", help="目标目录（通常是站点仓库的工作副本）")
    args = parser.parse_args(argv)

    problems = check()
    if problems:
        for line in problems:
            print(f"错误：{line}", file=sys.stderr)
        return 2
    print("检查通过：无真实邮箱、无未遮罩凭据、页数与 PDF 一致")

    if not args.out:
        return 0

    target = Path(args.out)
    target.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copy2(SITE / name, target / name)
        print(f"已复制 {name} → {target}")
    print("下一步：cd 到目标目录 → git add -A → commit → push")
    return 0


if __name__ == "__main__":                      # pragma: no cover
    raise SystemExit(main())

# --- 门禁自注册：写在这里就等于接进 tools/check_all.py，不需要有人记得登记 ---
GATE_LABEL = "发布件一致性"
GATE_ARGS = ()
GATE_ORDER = 5
