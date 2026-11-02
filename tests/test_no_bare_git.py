"""规则：仓库里任何子进程调 git，都必须经过 `tools/git_bin.py` 的解析器。

为什么要有这条：git-bash 默认 PATH 里 `/mingw64/bin/git` 会
`PermissionError [WinError 5]`。裸调 `git` 的代码在不同 shell 下给出不同结论 ——
门禁说「通过」、探针说「拒绝访问」、交付报告把判不出写成 `not-a-git-worktree`，
同一棵树三个锚。`git_bin.py` 就是为消灭这件事写的，但只修了调用点一处没用。

守卫是**规则化**的：扫 `src/` 与 `tools/` 下全部 `.py`，不要改成白名单清单
（清单化的守卫只能挡住昨天那个洞）。
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# subprocess.run(["git", ...]) / check_output(["git", ...]) / Popen(['git', ...])
BARE_GIT = re.compile(r"""\[\s*["']git["']\s*,""")
# 解析器自己：它的料表里当然要写 "git"
ALLOWED = {(ROOT / "tools" / "git_bin.py").resolve()}


class TestNoBareGit(unittest.TestCase):
    def test_every_git_call_goes_through_the_resolver(self):
        offenders = []
        for folder in ("src", "tools"):
            for path in sorted((ROOT / folder).rglob("*.py")):
                if path.resolve() in ALLOWED:
                    continue
                for lineno, line in enumerate(
                        path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    stripped = line.lstrip()
                    if stripped.startswith("#"):
                        continue                    # 注释里提到 ["git", 不算调用
                    if BARE_GIT.search(line):
                        offenders.append("%s:%d: %s"
                                         % (path.relative_to(ROOT), lineno, stripped))
        self.assertEqual(
            offenders, [],
            "裸调 git（必须改用 tools/git_bin.py 的 git_bin()）：\n" + "\n".join(offenders))


if __name__ == "__main__":
    unittest.main()
