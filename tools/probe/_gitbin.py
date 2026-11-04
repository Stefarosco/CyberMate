#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""探针统一的 git 取法：走 gitinfo.git_bin()；拿不到就「判不出」(exit 3)，不假装通过。

用法：`from _gitbin import BIN`（同目录），或 `from _gitbin import BIN as EXE`。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
import gitinfo  # noqa: E402

BIN = gitinfo.git_bin()
if BIN is None:
    print("本机找不到能跑的 git：这份探针判不出（不是通过）", file=sys.stderr)
    raise SystemExit(3)
