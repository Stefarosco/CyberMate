"""兼容层：真正的实现在 `src/gitinfo.py`（报告抬头也要用同一个解析器）。

保留这个模块名是因为 `tools/check_all.py` 与几条用例已经按它导入；
两处各写一份候选列表，迟早会出现"门禁能找到 git、报告写 not-a-git-worktree"的分叉——
今晚就发生过。
"""

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from gitinfo import git, git_bin  # noqa: E402,F401
