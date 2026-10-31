#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exc_check.py 的双向自检（评审工具，随仓库维护）。

判据版本：对应裁决 2.4.6 + 2.4.7 + 2.4.8；每类误判都必须有「该判命中」与「该判不命中」两条对照。

背景：3BOT 的例外检查器连续出现三种误判 —— 标签绑定、否定表述未识别、窗口过窄。
本脚本对每一种都构造【该判命中】与【该判不命中】两条对照，
保证「出数前工具在已知正确样本上给绿灯」这条纪律可执行。

用法：python selftest_exceptions.py        （全绿输出 PASS 8/8）
"""
from __future__ import annotations

import io
import os
import sys
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exc_check as EC  # noqa: E402

HDR = "| 规则 | 目标 | 次数 | 文件 | severity | 处置 | 谁改 | 改什么 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n"
IGN_HDR = "| 规则 | 条数 | 为什么不用管 |\n| --- | --- | --- |\n"


def doc(agg_rows=(), ign_rows=(), extra=""):
    s = "## 聚合视图\n\n" + HDR + "".join(agg_rows) + "\n\n"
    s += "## 可以忽略\n\n" + IGN_HDR + "".join(ign_rows) + "\n\n## 摘要\n\n" + extra
    return s


def run(md, tmp="._selftest.md"):
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(md)
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = EC.main(tmp)
    os.remove(tmp)
    return code, buf.getvalue()


CSRF_BAD = "| `cookie.missing-httponly` | _xsrf | 2 | 1 | low | 尽快修 | 后端 | 在 Set-Cookie 里补 HttpOnly 属性 |\n"
CSRF_OK = "| `cookie.missing-httponly` | _xsrf | 2 | 1 | low | 多数场景可忽略 | 后端 | 不要给这枚 Cookie 加 HttpOnly：CSRF token 必须能被 JS 读取 |\n"
SEC_FIX = "| `cookie.missing-secure` | _xsrf | 2 | 1 | low | 尽快修 | 后端 | 给这枚 Cookie 加 Secure 属性（不影响前端 JS 读取） |\n"
# how 已否定（不触发 E1 第一条），但处置仍是可执行 —— 用来单独隔离「处置列」判据
CSRF_NEG_ACTION = "| `cookie.missing-httponly` | _xsrf | 2 | 1 | low | 尽快修 | 后端 | 不要给这枚 Cookie 加 HttpOnly |\n"

CASES = [
    # (名称, markdown, 期望违规数>0?)
    ("E1 该命中：CSRF 族被建议补 HttpOnly（无否定词）", doc([CSRF_BAD]), True),
    ("E1 该不命中：同一行写成『不要加 HttpOnly』", doc([CSRF_OK]), False),
    # 只隔离「处置列」：HttpOnly 已是否定表述（不影响 E1 第一条判据），但处置仍是可执行
    ("E1 该命中：CSRF 的 missing-httponly 进可执行清单（how 已否定）",
     doc([CSRF_NEG_ACTION]), True),
    ("E1 该不命中：缺的是 Secure，W1 允许 should-fix", doc([SEC_FIX]), False),
    ("E7 该命中：samesite 的理由在讲 HttpOnly（串台）",
     doc([], ["| `cookie.missing-samesite` | 2 | 加了 HttpOnly 会让前端拿不到 token |\n"]), True),
    ("E7 该不命中：leak 理由写『不构成可直接利用的漏洞』",
     doc([], ["| `header.server-version-leak` | 6 | 版本号只辅助指纹识别，不构成可直接利用的漏洞 |\n"]), False),
    ("E7 该命中：leak 理由反过来论证风险",
     doc([], ["| `header.server-version-leak` | 6 | 攻击者能直接对号入座已知版本漏洞 |\n"]), True),
    ("E3 该命中：提到 gzip 但没有任何『未解压』说明", doc([], [], "样本含 Content-Encoding: gzip\n"), True),
    ("E3 该不命中：明确写了未解压", doc([], [], "样本含 Content-Encoding: gzip，工具未解压\n"), False),
    # E8（2.4.8-Y3）：抑制/理由的适用对象必须覆盖该规则下每个目标
    ("E8 该命中：身份类目标 logged_in 被判成『可忽略』",
     doc(["| `cookie.expires-too-long` | logged_in | 4 | 1 | low | 多数场景可忽略 | 后端 | 缩短 Max-Age |\n"],
         ["| `cookie.expires-too-long` | 4 | 长期有效属这类 cookie 的常态 |\n"]), True),
    ("E8 该命中：可忽略理由用绝对断言『不是登录态』",
     doc(["| `cookie.expires-too-long` | _ga | 2 | 1 | low | 多数场景可忽略 | 后端 | 无需改动 |\n"],
         ["| `cookie.expires-too-long` | 2 | 统计类 cookie，不是登录态，过期长不构成风险 |\n"]), True),
    ("E8 该不命中：身份类走『有空再修』且理由中性",
     doc(["| `cookie.expires-too-long` | logged_in | 4 | 1 | low | 有空再修 | 后端 | 缩短 Max-Age |\n",
          "| `cookie.expires-too-long` | _ga | 2 | 1 | low | 多数场景可忽略 | 后端 | 无需改动 |\n"],
         ["| `cookie.expires-too-long` | 2 | 长期有效属这类 cookie 的常态 |\n"]), False),
]


def main():
    bad = 0
    for name, md, expect_hit in CASES:
        code, out = run(md)
        hit = code != 0
        ok = hit == expect_hit
        if not ok:
            bad += 1
        print("[%s] %s（期望%s，实际%s）" % ("PASS" if ok else "FAIL", name,
                                          "命中" if expect_hit else "不命中",
                                          "命中" if hit else "不命中"))
        if not ok:
            print("       " + out.strip().replace("\n", "\n       ")[:400])
    print("\n自检 %d/%d PASS" % (len(CASES) - bad, len(CASES)))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
