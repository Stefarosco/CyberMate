"""规则：仓库里任何子进程调 git，都必须经过 `tools/git_bin.py` 的解析器。

为什么要有这条：git-bash 默认 PATH 里 `/mingw64/bin/git` 会
`PermissionError [WinError 5]`。裸调 `git` 的代码在不同 shell 下给出不同结论 ——
门禁说「通过」、探针说「拒绝访问」、交付报告把判不出写成 `not-a-git-worktree`，
同一棵树三个锚。`git_bin.py` 就是为消灭这件事写的，但只修了调用点一处没用。

守卫是**规则化**的，且**用 ast 不用正则**（5 BOT 实测正则漏了四种写法）：
```
subprocess.run("git rev-parse --short HEAD", shell=True)   # 字符串形态
subprocess.run(["git"])                                    # 单元素、无逗号
subprocess.run(("git", "rev-parse"))                       # 元组
tests/ 下的任何一处                                        # 只扫了 src/ 与 tools/
```
扫描范围是**全部** `.py`（src / tools / tests），不要改成白名单清单 ——
清单只能挡住昨天那个洞。

5 BOT 又实测出两种同族写法（同样踩 PATH，同样给出环境相关的结论），已纳入：
```
os.system("git rev-parse --short HEAD")                  # 连 subprocess 都不过
asyncio.create_subprocess_exec("git", "status")          # 首参是裸程序名
```
**别名已纳入**（v1.5 之后）：`GIT = ["git", …]`、`CMD = "git …"` 这类赋值右侧是裸 git 的写法，
现在一起报 —— 实测它能绕过所有调用点扫描（`tests/test_v15_anchor_evidence.py` 就是这么漏的，
默认 PATH 下 5 条 error）。**仍不追的是真数据流**：`f"git {x}"` 拼接、跨函数传递的字符串。
那要写污点分析，收益不抵复杂度；边界写在这里，review 时看得见。
"""

import ast
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = ("src", "tools", "tests")
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen",
                    "create_subprocess_exec", "create_subprocess_shell"}
# 连 subprocess 都不经过的两条：os.system / os.popen（只吃字符串）
OS_FUNCS = {"system", "popen"}
GIT_NAMES = {"git", "git.exe", "git.cmd", "git.bat"}
# 解析器自己：它的候选表当然要写 "git"；本文件自己带着反例样本的字符串
ALLOWED = {
    (ROOT / "tools" / "git_bin.py").resolve(),
    Path(__file__).resolve(),
}


def _literal_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _bare_git_call(node):
    """这条调用是不是「直接把 git 当可执行文件」——是就返回形态说明。"""
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    name = getattr(func, "attr", None) or getattr(func, "id", None)
    if not node.args:
        return None
    if name in OS_FUNCS:
        text = _literal_str(node.args[0])
        if text is not None and text.strip():
            first_word = text.strip().split()[0].strip("\"'")
            if os.path.basename(first_word).lower() in GIT_NAMES:
                return "os.%s 字符串" % name
        return None
    if name not in SUBPROCESS_FUNCS:
        return None
    first = node.args[0]
    # 列表/元组字面量：subprocess.run(["git", ...]) / subprocess.run(("git", ...))
    if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
        head = _literal_str(first.elts[0])
        if head is not None and os.path.basename(head).lower() in GIT_NAMES:
            return "序列字面量"
    # 字符串形态：subprocess.run("git rev-parse …", shell=True)
    text = _literal_str(first)
    if text is not None and text.strip():
        first_word = text.strip().split()[0].strip("\"'")
        if os.path.basename(first_word).lower() in GIT_NAMES:
            return "字符串（多半配 shell=True）"
    return None


def _bare_git_alias(node):
    """`GIT = ["git", …]` / `CMD = "git status"` —— 变量级别名，调用点扫描看不见。

    6 号案：`tests/test_v15_anchor_evidence.py` 用 `GIT = ["git", …]` 再 `run(GIT + args)`，
    本守卫完全没报；在默认 PATH（`/mingw64/bin/git` 会 Permission denied）下直接 5 条 error。
    别名是**写法的起点**，不是不可追的数据流：判据只看赋值右侧是不是裸 git。
    """
    if not isinstance(node, (ast.Assign, ast.AnnAssign)):
        return None
    value = getattr(node, "value", None)
    if value is None:
        return None
    if isinstance(value, (ast.List, ast.Tuple)) and value.elts:
        head = _literal_str(value.elts[0])
        if head is not None and os.path.basename(head).lower() in GIT_NAMES:
            return "序列别名（后续拿它拼命令）"
    text = _literal_str(value)
    if text is not None and text.strip():
        first_word = text.strip().split()[0].strip("\"'")
        if os.path.basename(first_word).lower() in GIT_NAMES:
            return "字符串别名（后续多半配 shell=True）"
    return None


class TestNoBareGit(unittest.TestCase):
    def test_every_git_call_goes_through_the_resolver(self):
        offenders = []
        scanned = 0
        for folder in SCAN_DIRS:
            for path in sorted((ROOT / folder).rglob("*.py")):
                if path.resolve() in ALLOWED:
                    continue
                scanned += 1
                try:
                    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
                except SyntaxError as exc:          # 读不了不等于没问题
                    offenders.append("%s: 解析失败（%s）" % (path.relative_to(ROOT), exc))
                    continue
                for node in ast.walk(tree):
                    shape = _bare_git_call(node) or _bare_git_alias(node)
                    if shape:
                        offenders.append("%s:%d: %s —— %s"
                                         % (path.relative_to(ROOT), node.lineno,
                                            shape, ast.unparse(node)[:90]))
        self.assertGreater(scanned, 20, "扫到的文件太少（%d），多半是路径写错了" % scanned)
        self.assertEqual(
            offenders, [],
            "裸调 git（必须改用 tools/git_bin.py 的 git_bin()）：\n" + "\n".join(offenders))

    def test_detects_all_known_shapes(self):
        """守卫自己要能认出 5 BOT 列的全部写法，也不能误伤 —— 否则它只是「扫了个空集合」。"""
        samples = [
            'subprocess.run(["git", "rev-parse"])',
            'subprocess.run(["git"])',
            'subprocess.run(("git", "rev-parse"))',
            'subprocess.run("git rev-parse --short HEAD", shell=True)',
            'subprocess.check_output(["git", "status"])',
            'os.system("git rev-parse --short HEAD")',
            'os.popen("git status")',
            'asyncio.create_subprocess_exec("git", "status")',
            'asyncio.create_subprocess_shell("git status")',
            'GIT = ["git", "-c", "user.name=t"]',              # 序列别名
            'CMD = "git rev-parse --short HEAD"',               # 字符串别名
        ]
        for code in samples:
            hits = [n for n in ast.walk(ast.parse(code)) if _bare_git_call(n) or _bare_git_alias(n)]
            self.assertTrue(hits, "守卫认不出这种写法：%s" % code)
        safe = [
            'subprocess.run([exe, "rev-parse"])',        # 经过解析器
            'subprocess.run(["gitleaks", "detect"])',    # 名字像但不是 git
            'subprocess.run("git2 foo")',
            'os.system("gitleaks detect")',
            'asyncio.create_subprocess_exec(exe, "status")',
            'GIT = [git_bin(), "-c", "user.name=t"]',            # 经过解析器的别名
            'CMD = "gitleaks detect"',
        ]
        for code in safe:
            hits = [n for n in ast.walk(ast.parse(code)) if _bare_git_call(n) or _bare_git_alias(n)]
            self.assertEqual(hits, [], "误伤：%s" % code)


if __name__ == "__main__":
    unittest.main()
