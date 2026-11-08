"""PDF 内容指纹：把"每次重出都会变的字节"去掉后取 sha256。

## 为什么需要

N1（`docs/下一批-待办台账.md`）：`docs/样例交付件.pdf` 的校验一直只有三条间接判据——
尺寸相等、`CreationDate` 与构建提交时间差 14 秒、门禁「PDF 可导出」。
**这三条都不能证明"PDF 正文 == 当前源码产物"。**

为什么不能直接逐字节比：实测同一份 HTML 连导两次（`tools/export_pdf.py --export`）

    字节数相同 939,306 ｜ 逐字节相同 = False
    差异字节数 = **2** ｜ 位置 286…321
    a: /CreationDate (D:20261108071314+00'00') /ModDate (D:20261108071314+00'00')
    b: /CreationDate (D:20261108071318+00'00') /ModDate (D:20261108071318+00'00')

⇒ **只有秒数在变**。归一化这三个易变字段后，同内容的两份 PDF 哈希相同，
内容一变哈希就变 —— 这才是"PDF 与 HTML 同源"的**直接**证据。

## 不归一化的字段（故意的）

    /Producer (Skia/PDF m156)   ← Chrome 版本，是真信号：换了渲染器就该看得出来
    正文内容流                    ← 要检的就是它
    页数 / 页面对象

## 用法

    from pdf_identity import digest, normalize
    digest(open("docs/样例交付件.pdf", "rb").read())
"""

from __future__ import annotations

import hashlib
import re

# 顺序有意义：先抹日期，再抹 ID（ID 有时也由时间派生）。
_VOLATILE = (
    (re.compile(rb"/CreationDate\s*\(D:[^)]*\)"), b"/CreationDate(D:X)"),
    (re.compile(rb"/ModDate\s*\(D:[^)]*\)"), b"/ModDate(D:X)"),
    (re.compile(rb"/ID\s*\[\s*<[0-9A-Fa-f]*>\s*<[0-9A-Fa-f]*>\s*\]"), b"/ID[<X><X>]"),
)


def normalize(data: bytes) -> bytes:
    """抹掉易变字段，保留全部内容与 /Producer。"""
    out = data
    for pattern, replacement in _VOLATILE:
        out = pattern.sub(replacement, out)
    return out


def digest(data: bytes) -> str:
    """内容指纹（sha256 hex，取前 32 位够用且好贴日志）。"""
    return hashlib.sha256(normalize(data)).hexdigest()[:32]


def volatile_fields(data: bytes) -> dict:
    """把被抹掉的原值列出来 —— 比对失败时要能说清"差在哪"。"""
    found = {}
    for name, pattern in (
        ("creation_date", _VOLATILE[0][0]),
        ("mod_date", _VOLATILE[1][0]),
        ("id", _VOLATILE[2][0]),
    ):
        match = pattern.search(data)
        found[name] = match.group(0).decode("latin-1") if match else None
    return found


def same_content(a: bytes, b: bytes) -> bool:
    return digest(a) == digest(b)
