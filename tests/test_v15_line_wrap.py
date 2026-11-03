"""折行不许劈开标识符；门禁状态不许把"判不出"写成"干净"。

两条都来自 5 BOT 独立实测（锚 b96ff09）：

1. `bound_line_lengths` 对超长行做**定长硬折**，折点落在 `<code>` / 反引号内部，
   把规则 ID 劈成 `head\\ner.cors-wildcard-with-credentials`、`cookie.expires-too-\\nlong`
   ——与 HTML 里"规则 ID 不许断开"的注释直接矛盾。客户要按 ID 去 grep，断了就搜不到。
2. `check_all` 在 git 不可用时打印 `HEAD unknown ｜ 工作树 干净`，
   把"判不出来"说成"干净"——正是本项目反复封堵的那类假绿。
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import report as rp  # noqa: E402

LIMIT = 1800
RULE_IDS = ("header.cors-wildcard-with-credentials", "cookie.expires-too-long")


class TestWrapKeepsIdentifiers(unittest.TestCase):

    def _long_line(self):
        return (("前缀 " * 400)
                + f"<code>{RULE_IDS[0]}</code>"
                + (" 中间 " * 400)
                + f"`{RULE_IDS[1]}`"
                + (" 尾巴 " * 200))

    def test_code_spans_are_not_split(self):
        out = rp.bound_line_lengths(self._long_line() + "\n")
        lines = out.splitlines()
        self.assertGreater(len(lines), 1, "这份构造行必须先被折开，否则测不到折点")
        for line in lines:
            self.assertEqual(line.count("<code>"), line.count("</code>"),
                             f"<code> 被劈开了：{line[:80]}…")
            self.assertEqual(line.count("`") % 2, 0,
                             f"反引号被劈开了：{line[:80]}…")

    def test_rule_ids_survive_wrapping(self):
        out = rp.bound_line_lengths(self._long_line() + "\n")
        for rule_id in RULE_IDS:
            self.assertIn(rule_id, out, f"折行把 {rule_id} 弄坏了，客户按它搜不到")
            for line in out.splitlines():
                self.assertNotRegex(line, re.escape(rule_id[:6]) + r"\b$",
                                    "规则 ID 的前缀不许单独落在一行末尾")

    def test_lines_stay_within_limit(self):
        out = rp.bound_line_lengths(self._long_line() + "\n")
        too_wide = [len(line) for line in out.splitlines() if len(line) > LIMIT]
        self.assertEqual(too_wide, [], f"有行超过 {LIMIT} 字符：{too_wide}")


class TestGateStateIsHonest(unittest.TestCase):

    def _gate_proc_without_git(self):
        """用一个不含 git 的 PATH 跑门禁，返回完整进程（含退出码）。"""
        env = dict(os.environ)
        env["PATH"] = str(PROJECT_ROOT / "tools")  # 只有项目目录：找不到 git
        # v1.5：git_bin 的候选里有绝对路径，清 PATH 不再等于"没有 git"，
        # 所以再显式关掉探测——否则这条用例会因为本机装了 git 而假红。
        env["CYBERMATE_NO_GIT"] = "1"
        return subprocess.run(
            [sys.executable, "tools/check_all.py", "--skip-tests", "--skip-slow"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, env=env)

    def _run_gate_without_git(self):
        return self._gate_proc_without_git().stdout

    def test_unknown_state_is_not_called_clean(self):
        out = self._run_gate_without_git()
        state = [line for line in out.splitlines() if line.startswith("[STATE]")]
        self.assertTrue(state, f"门禁没有输出 [STATE] 行：{out[:200]}")
        line = state[0]
        self.assertIn("未知", line, f"git 不可用时必须写「未知」，实际：{line}")
        self.assertNotIn("干净", line, f"git 不可用时不许声称工作树干净：{line}")

    def test_warns_when_git_missing(self):
        out = self._run_gate_without_git()
        self.assertIn("[WARN]", out)
        self.assertIn("git 不可用", out)

    def test_gate_is_not_green_when_anchor_unknown(self):
        """判不出锚点 = 判不出，不许给绿灯。

        1 BOT 白盒复核实测：旧实现在 git 不可用时只打 WARN 就继续，
        末行照样打印「全部通过（8 项）」并退出 0 —— 判不出被记成通过，
        与 m94_check 那条同源（gate 自己不讲三态）。
        """
        proc = self._gate_proc_without_git()
        self.assertIn("[FAIL] 锚可判定（git 可用）", proc.stdout,
                      "git 不可用时必须有一项 FAIL 点名锚点判不出：\n" + proc.stdout[-600:])
        self.assertNotIn("全部通过", proc.stdout,
                         "判不出锚点时不许打印「全部通过」：\n" + proc.stdout[-600:])
        self.assertNotEqual(proc.returncode, 0,
                            "判不出锚点时退出码必须非 0：\n" + proc.stdout[-600:])


def _tree_view(report):
    """dirty 只放**跟踪改动**；未跟踪单独一栏（4 BOT：`??` 与 ` M` 不能合成同一个判决）。"""
    return "\n".join([report.get("dirty") or ""] + list(report.get("untracked") or []))


class TestAnchorCannotBeForged(unittest.TestCase):
    """锚点四道门（4 BOT 红队给的三条伪造路径）。"""

    def _env(self):
        env = dict(os.environ)
        env.setdefault("CYBERMATE_GIT", "C:/Program Files/Git/cmd/git.exe")
        return env

    @staticmethod
    def _git_exe():
        """用项目自己的探测结果，别用 PATH 上那个坏的 /mingw64/bin/git。"""
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        exe = git_bin.git_bin()
        if exe is None:
            raise unittest.SkipTest("本机找不到能跑的 git，无法验证锚点守卫")
        return exe

    def _make_repo(self, tmp, git_exe):
        """建一个干净的小仓库，返回 (repo, run)。"""
        from pathlib import Path as _P
        repo = _P(tmp) / "repo"
        repo.mkdir()
        base = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

        def run(*a):
            return subprocess.run([git_exe] + list(a), cwd=str(repo),
                                  capture_output=True, text=True, env=base)

        for args in (("init", "-q"), ("config", "user.name", "t"),
                     ("config", "user.email", "t@example.invalid"),
                     # Windows 默认 autocrlf=true：LF 写盘、CRLF 入库，提交后工作区立刻显脏，
                     # 夹具就不再是"干净基线"，后面断 dirty == "" 的用例会红在夹具上。
                     ("config", "core.autocrlf", "false")):
            self.assertEqual(run(*args).returncode, 0, "仓库初始化失败")
        (repo / "a.txt").write_text("1\n", encoding="utf-8")
        self.assertEqual(run("add", "a.txt").returncode, 0)
        self.assertEqual(run("commit", "-q", "-m", "init").returncode, 0)
        return repo, run

    def test_git_config_show_untracked_no_is_defeated(self):
        """1 BOT 的 c9b：只改 `.git/config`（不设任何环境变量）就能把脏树报干净。

        `status.showUntrackedFiles=no` 写进 `.git/config`，一个 `GIT_*` 变量都不碰。
        `.git/config` 不在工作树里，`git status` 永远不会把它自己报成脏 —— 这类
        入口只能靠命令行 `-c` 压住（优先级高于仓库配置与 `GIT_CONFIG_COUNT` 注入）。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, run = self._make_repo(tmp, git_exe)
            (repo / "junk.py").write_text("x=1\n", encoding="utf-8")
            self.assertEqual(run("config", "status.showUntrackedFiles", "no").returncode, 0)
            report = git_bin.anchor_report(repo)
            self.assertIn("junk.py", _tree_view(report),
                          "`.git/config` 的 showUntrackedFiles=no 把未跟踪文件藏掉了：%s" % report)

    def test_state_line_survives_clean_tree_with_ignored_files(self):
        """5 BOT：干净树 + `data/reports/`（gitignored）= **交付态**。

        我曾给 `[STATE]` 的状态词加过括号后缀（"干净（另有 N 个…）"），
        自检正则 `工作树 (干净|有未提交改动)` 立刻红 → 全量用例在交付态必红。
        状态词是闭集；被忽略的数量走 `[IGNORED]` / `[WARN]` 独立行。
        """
        import subprocess as sp
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "wt"
            # 不用 clone：`--local` 在这台机上会 `Improper link`（硬链接被拒），
            # 用例会变成 skip —— 跳过的守卫等于没写。worktree 是瞬时的，不会失败。
            add = sp.run([git_exe, "worktree", "add", "--detach", str(dst), "HEAD"],
                         cwd=str(PROJECT_ROOT), capture_output=True, text=True)
            if add.returncode != 0:
                self.fail("worktree 建不出来（不跳过，否则这条守卫生效与否无人知道）：%s"
                          % add.stderr[-300:])
            try:
                # 把**当前工作区**的 tools/ 拷进临时树再提交一次：
                # 否则检测的是 HEAD 上的旧代码，测不到未提交的改动（第一版就栽在这）。
                import shutil
                for sub in ("tools", "src"):
                    shutil.copytree(PROJECT_ROOT / sub, dst / sub, dirs_exist_ok=True)
                sp.run([git_exe, "add", "-A"], cwd=str(dst), capture_output=True, text=True)
                sp.run([git_exe, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "commit", "-q", "-m", "test-snapshot"],
                       cwd=str(dst), capture_output=True, text=True)
                (dst / "data" / "reports").mkdir(parents=True, exist_ok=True)
                (dst / "data" / "reports" / "x.json").write_text("{}", encoding="utf-8")
                env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
                out = sp.run([sys.executable, "tools/check_all.py", "--skip-slow"],
                             cwd=str(dst), capture_output=True, text=True, env=env)
                states = [l for l in out.stdout.splitlines() if l.startswith("[STATE]")]
                self.assertTrue(states, "门禁没打印 [STATE]：\n" + out.stdout[-500:])
                self.assertRegex(
                    states[0],
                    r"^\[STATE\] HEAD ([0-9a-f]{7,}|unknown) ｜ 工作树 "
                    r"(干净|有未提交改动|有未跟踪文件|未知（.+）) ｜ 门禁目录 (.+)$",
                    "状态词必须是闭集，不许带括号后缀（自检正则按它解析）：%s" % states[0])
                self.assertIn("[IGNORED]", out.stdout,
                              "被排除规则忽略的文件必须单独一行说明：\n" + out.stdout[-500:])
                # 4 BOT ①：再加一个**真未跟踪**文件 —— 状态词必须换，不能还说「干净」
                (dst / "stray_untracked.py").write_text("x=1\n", encoding="utf-8")
                env2 = dict(env)
                env2["PYTHONDONTWRITEBYTECODE"] = "1"
                out_a = sp.run([sys.executable, "tools/check_all.py", "--skip-slow"],
                               cwd=str(dst), capture_output=True, text=True, env=env2)
                out_b = sp.run([sys.executable, "tools/check_all.py", "--skip-slow"],
                               cwd=str(dst), capture_output=True, text=True, env=env2)
                state_a = [l for l in out_a.stdout.splitlines() if l.startswith("[STATE]")]
                state_b = [l for l in out_b.stdout.splitlines() if l.startswith("[STATE]")]
                self.assertTrue(state_a and state_b, out_a.stdout[-400:])
                self.assertIn("有未跟踪文件", state_a[0],
                              "有未跟踪文件时不许打「干净」——那正是攻击要伪造的状态：%s"
                              % state_a[0])
                self.assertIn("[UNTRACKED]", out_a.stdout, out_a.stdout[-400:])
                # 4 BOT ③：同一棵树连跑两次必须给出同一行（索引 stat 缓存冷的假脏）
                self.assertEqual(state_a[0], state_b[0],
                                 "同一棵树两次结论不同，锚点就失去意义：\n%s\n%s"
                                 % (state_a[0], state_b[0]))
            finally:
                sp.run([git_exe, "worktree", "remove", "--force", str(dst)],
                       cwd=str(PROJECT_ROOT), capture_output=True, text=True)

    def test_fresh_worktree_is_not_reported_dirty(self):
        """4 BOT ③：**新检出**的树索引 stat 缓存是冷的，第一次 `status` 会把所有跟踪文件报成 ` M`。

        实测：新 worktree 首跑 dirty 有 100+ 行，`update-index --refresh` 之后为空 ——
        干净树被判脏，而且同一棵树连跑两次结论不同（锚点的全部价值就是"同一棵树同一个答案"）。
        这条必须在**刚建好的树**上跑：跑过一次门禁之后索引已被刷新，假脏就复现不出来了。
        """
        import subprocess as sp
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "fresh"
            add = sp.run([git_exe, "worktree", "add", "--detach", str(dst), "HEAD"],
                         cwd=str(PROJECT_ROOT), capture_output=True, text=True)
            self.assertEqual(add.returncode, 0, add.stderr[-300:])
            try:
                first = git_bin.anchor_report(dst)
                second = git_bin.anchor_report(dst)
                self.assertEqual(first["dirty"], "",
                                 "刚检出的树被报成脏（索引 stat 缓存没刷新）：%s"
                                 % (first["dirty"] or "")[:200])
                self.assertEqual(first["dirty"], second["dirty"], "同一棵树两次结论必须一致")
            finally:
                sp.run([git_exe, "worktree", "remove", "--force", str(dst)],
                       cwd=str(PROJECT_ROOT), capture_output=True, text=True)

    def test_missing_git_result_is_not_cached(self):
        """`git_bin()` 只缓存成功。缓存"找不到"会让一次瞬时失败把整个进程变成无 git。"""
        sys.path.insert(0, str(PROJECT_ROOT / "src"))
        import gitinfo as git_bin                          # noqa: PLC0415  实现本体
        saved_candidates, saved_cache = git_bin.CANDIDATES, list(git_bin._CACHE)
        try:
            git_bin.CANDIDATES = ("definitely-not-a-git-binary",)
            git_bin._CACHE.clear()
            self.assertIsNone(git_bin.git_bin(), "前置条件不成立：这个候选不该存在")
            git_bin.CANDIDATES = saved_candidates
            self.assertIsNotNone(git_bin.git_bin(),
                                 "「找不到」被缓存了：一次瞬时失败会让整个进程永久没有 git")
        finally:
            git_bin.CANDIDATES = saved_candidates
            git_bin._CACHE[:] = saved_cache

    def test_untracked_artifacts_do_not_make_a_clean_commit_dirty(self):
        """4 BOT：最小环境看不到全局 ignore 规则，`?? __pycache__/a.pyc` 会进 dirty。

        结果就是**一个干净提交被判「有未提交改动」**。拆量：跟踪改动才判红，
        未跟踪只进 note（并说明"本进程看不到全局 ignore 规则"）。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, _run = self._make_repo(tmp, git_exe)
            (repo / "__pycache__").mkdir()
            (repo / "__pycache__" / "a.pyc").write_bytes(b"\x00\x01")

            report = git_bin.anchor_report(repo)
            self.assertEqual(report["dirty"], "", "未跟踪文件不该让一个干净提交变脏：%s" % report)
            self.assertIn("__pycache__/a.pyc", _tree_view(report), report)
            self.assertTrue(report.get("untracked"),
                            "未跟踪文件必须进 untracked 字段，不能静默：%s" % report)

    def test_tracked_edit_still_counts_as_dirty(self):
        """拆量的反向锚：跟踪文件被改必须仍然判红，别把 `??` 一起放掉。"""
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, _run = self._make_repo(tmp, git_exe)
            (repo / "a.txt").write_text("CHANGED\n", encoding="utf-8")
            report = git_bin.anchor_report(repo)
            self.assertIn("a.txt", report["dirty"],
                          "跟踪文件被改必须进 dirty：%s" % report)

    def test_reftable_says_the_head_was_not_cross_checked(self):
        """4 BOT：reftable 仓库里 `.git/HEAD` 读不出 ref，第二意见静默失效。

        「没校验」必须说出来 —— 否则这个 head 看起来和普通仓库一样可信。
        """
        import subprocess as sp
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "rt"
            probe = sp.run([git_exe, "init", "-q", "--ref-format=reftable", str(repo)],
                           capture_output=True, text=True)
            if probe.returncode != 0:
                self.skipTest("本机 git 不支持 --ref-format=reftable")
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

            def run(*a):
                return sp.run([git_exe] + list(a), cwd=str(repo), capture_output=True,
                              text=True, env=env)

            run("config", "user.name", "t")
            run("config", "user.email", "t@example.invalid")
            (repo / "a.txt").write_text("1\n", encoding="utf-8")
            run("add", "a.txt")
            self.assertEqual(run("commit", "-q", "-m", "init").returncode, 0)

            report = git_bin.anchor_report(repo)
            self.assertTrue(report["ok"], report)
            self.assertIn("未经文件级交叉校验", report.get("note", ""),
                          "reftable 上第二意见没执行，必须说出来：%s" % report)

    def test_legit_sparse_config_forms_are_not_called_forgery(self):
        """4 BOT：`[core] ; 行尾注释` 与 `sparseCheckout = "true"` 都是 git 合法写法。

        手写 INI 解析会把这两种形态读成「没有 sparseCheckout」→ 把真 sparse 判成伪造，
        而唯一能让它过门的动作恰恰是 `--no-skip-worktree`（比原洞更危险）。
        所以配置一律**用 git 自己读**（`git config --bool`）。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, run = self._make_repo(tmp, git_exe)
            (repo / "out").mkdir()
            (repo / "out" / "y.txt").write_text("2\n", encoding="utf-8")
            self.assertEqual(run("add", "out/y.txt").returncode, 0)
            self.assertEqual(run("commit", "-q", "-m", "out").returncode, 0)
            self.assertEqual(run("sparse-checkout", "set", "--cone", ".").returncode, 0)
            # 合法但"手写解析器读不出"的两种形态
            (repo / ".git" / "config.worktree").write_text(
                '[core] ; 行尾注释\n\tsparseCheckout = "true"\n\tsparseCheckoutCone = "true"\n',
                encoding="utf-8")
            self.assertEqual(
                run("config", "--bool", "core.sparseCheckout").stdout.strip().lower(), "true",
                "前置条件不成立：git 应认为 sparse 已开")

            report = git_bin.anchor_report(repo)
            self.assertTrue(report["ok"], "合法 sparse 被判成伪造了：%s" % report)
            self.assertIn("sparse-checkout", report.get("note", ""), report)

    def test_exclude_source_traces_include_directive(self):
        """4 BOT：`[include] path = …` 里的 `core.excludesFile` 也要能点名（`--show-origin`）。

        手写解析读不到 include，`exclude_sources` 会空 —— 被忽略的文件仍会显形（不是漏报），
        但 WARN 说不出"谁干的"，而这一轮的价值恰恰在点名。
        """
        from pathlib import Path as _P
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, run = self._make_repo(tmp, git_exe)
            (repo / "hidden.py").write_text("x=1\n", encoding="utf-8")
            excluded = _P(tmp) / "exclist"
            excluded.write_text("hidden.py\n", encoding="utf-8")
            included = _P(tmp) / "inc.conf"
            included.write_text("[core]\n\texcludesFile = %s\n" % excluded.as_posix(),
                                encoding="utf-8")
            self.assertEqual(
                run("config", "include.path", included.as_posix()).returncode, 0)
            self.assertEqual(
                run("config", "--get", "core.excludesFile").stdout.strip(),
                excluded.as_posix(), "前置条件不成立：include 没被读进来")

            report = git_bin.anchor_report(repo)
            self.assertIn("hidden.py", report.get("ignored", []), report)
            self.assertTrue(any("excludesFile" in s for s in report.get("exclude_sources", [])),
                            "include 里的 excludesFile 没被点名：%s" % report)

    def test_handwritten_sparse_checkout_cannot_launder_a_tracked_edit(self):
        """4 BOT 穿甲①：手写 `.git/info/sparse-checkout` + `--skip-worktree` 就能把
        **已跟踪文件被改**洗成「干净」，还让 note 替伪造背书。

        判据不能只看「文件非空」—— 权威状态是 `core.sparseCheckout`（且 `--cone`
        实际写在 `config.worktree` 里），要三件同时成立才放行。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, run = self._make_repo(tmp, git_exe)
            info = repo / ".git" / "info"
            info.mkdir(exist_ok=True)
            (info / "sparse-checkout").write_text("*\n", encoding="utf-8")
            self.assertEqual(run("update-index", "--skip-worktree", "a.txt").returncode, 0)
            (repo / "a.txt").write_text("MUTATED_TRACKED\n", encoding="utf-8")
            self.assertEqual(run("status", "--porcelain").stdout.strip(), "",
                             "前置条件不成立：git 自己应当看不见这次改动")

            report = git_bin.anchor_report(repo)
            self.assertFalse(report["ok"],
                             "手写 sparse-checkout 把已跟踪文件的改动洗白了：%s" % report)
            self.assertNotIn("合法", report.get("note", ""),
                             "伪造的 sparse 不该得到「合法」背书：%s" % report)

    def test_excluded_untracked_files_are_surfaced_not_silently_hidden(self):
        """`core.excludesFile` / `.git/info/exclude` 在工作树之外，无法"打败"，
        但也不能静默：被忽略的未跟踪文件必须列出来（`--ignored=matching`）。

        仓库自带的 `.gitignore` 是合法的（`data/reports/` 就该被忽略），所以判据不是
        「忽略即红」，而是「忽略清单必须可见」。1 BOT 的 c9b 与我的 `-c` 都只挡
        `showUntrackedFiles`，挡不住排除规则 —— 这条补的是可见性。
        """
        from pathlib import Path as _P
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, run = self._make_repo(tmp, git_exe)
            (repo / "junk.py").write_text("x=1\n", encoding="utf-8")
            evil = _P(tmp) / "evil_excludes"
            evil.write_text("*.py\n", encoding="utf-8")
            self.assertEqual(run("config", "core.excludesFile", evil.as_posix()).returncode, 0)

            report = git_bin.anchor_report(repo)
            self.assertIn("junk.py", report.get("ignored", []),
                          "被排除规则藏起来的未跟踪文件没有显形：%s" % report)
            self.assertIn("排除规则", report.get("note", ""),
                          "显形了但没在 note 里说明来源与含义：%s" % report)

    def test_home_gitconfig_cannot_hide_untracked(self):
        """**不碰任何 `GIT_*` 变量**，只把 HOME 指向带 `[status] showUntrackedFiles = no`
        的 `.gitconfig`，也能把脏树报成干净 —— 所以拉黑列不完，必须重建最小环境。

        4 BOT 的根因：`ls-files -v` 只列已跟踪文件，「未跟踪即脏」全靠 status 的默认值。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, _run = self._make_repo(tmp, git_exe)
            (repo / "junk.py").write_text("x=1\n", encoding="utf-8")
            self.assertIn("junk.py", _tree_view(git_bin.anchor_report(repo)),
                          "前置条件不成立：基线应当看见未跟踪文件")

            fake_home = Path(tmp) / "home"
            fake_home.mkdir()
            (fake_home / ".gitconfig").write_text(
                "[status]\n\tshowUntrackedFiles = no\n", encoding="utf-8")
            saved = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE")}
            os.environ["HOME"] = str(fake_home)
            os.environ["USERPROFILE"] = str(fake_home)
            try:
                report = git_bin.anchor_report(repo)
            finally:
                for key, value in saved.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
            self.assertIn("junk.py", _tree_view(report),
                          "HOME 里的 .gitconfig 把未跟踪文件藏掉了 —— 环境没隔离干净：%s" % report)

    def test_missing_path_is_unknown_not_exception(self):
        """公开函数收到不存在的路径要落「判不出」，不许抛 NotADirectoryError。"""
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        with tempfile.TemporaryDirectory() as tmp:
            report = git_bin.anchor_report(Path(tmp) / "no-such-dir")
        self.assertFalse(report["ok"], report)
        self.assertEqual(report["head"], "unknown", report)
        self.assertTrue(report["reason"], "判不出必须给理由：%s" % report)

    def test_git_config_env_injection_cannot_hide_untracked(self):
        """GIT_CONFIG_COUNT / KEY_n / VALUE_n 能注入任意配置，必须被洗掉。

        1 BOT 实攻：注入 `status.showUntrackedFiles=no` 后，旧实现的
        anchor_report 返回 dirty="" 而真实存在 `?? junk.py` —— 门禁会打「工作树 干净」。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, _run = self._make_repo(tmp, git_exe)
            (repo / "junk.py").write_text("x=1\n", encoding="utf-8")
            self.assertIn("junk.py", _tree_view(git_bin.anchor_report(repo)),
                          "前置条件不成立：基线应当看见未跟踪文件")

            inject = {"GIT_CONFIG_COUNT": "1",
                      "GIT_CONFIG_KEY_0": "status.showUntrackedFiles",
                      "GIT_CONFIG_VALUE_0": "no"}
            os.environ.update(inject)
            try:
                report = git_bin.anchor_report(repo)
            finally:
                for key in inject:
                    os.environ.pop(key, None)
            self.assertIn("junk.py", _tree_view(report),
                          "GIT_CONFIG_* 注入把未跟踪文件藏掉了 —— 环境没洗干净：%s" % report)

    def test_sparse_checkout_is_legit_not_forgery(self):
        """sparse-checkout 是合法工作流，不能用同一个判据把它判成伪造。

        1 BOT 实攻：`ls-files -v` 里 skip-worktree 与 assume-unchanged 都是"看不见的改动"，
        但 sparse 是有意把文件移出工作树 —— 一律判伪造会逼人 `--no-skip-worktree`，那才真危险。
        """
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()
        with tempfile.TemporaryDirectory() as tmp:
            repo, run = self._make_repo(tmp, git_exe)
            (repo / "out").mkdir()
            (repo / "out" / "y.txt").write_text("2\n", encoding="utf-8")
            self.assertEqual(run("add", "out/y.txt").returncode, 0)
            self.assertEqual(run("commit", "-q", "-m", "out").returncode, 0)
            run("sparse-checkout", "set", "--cone", ".")
            info = repo / ".git" / "info"
            info.mkdir(exist_ok=True)
            if not (info / "sparse-checkout").exists():
                (info / "sparse-checkout").write_text("/*\n!out/\n", encoding="utf-8")

            report = git_bin.anchor_report(repo)
            self.assertTrue(report["ok"],
                            "合法 sparse-checkout 被判成伪造了：%s" % report)
            self.assertIn("sparse-checkout", report.get("note", ""),
                          "合法 sparse 必须在 note 里说明，不能静默通过：%s" % report)

            (info / "sparse-checkout").unlink()
            forged = git_bin.anchor_report(repo)
            self.assertFalse(forged["ok"],
                             "没有 sparse 却留着 skip-worktree = 隐藏改动，必须判不出：%s" % forged)
            self.assertIn("skip-worktree", forged["reason"], forged["reason"])

    def test_git_dir_env_cannot_redirect_the_anchor(self):
        """GIT_DIR / GIT_WORK_TREE 指到别处时，门禁必须仍读这棵树。"""
        env = self._env()
        env["GIT_DIR"] = str(PROJECT_ROOT / "no_such_dir")
        env["GIT_WORK_TREE"] = str(PROJECT_ROOT / "no_such_dir")
        proc = subprocess.run(
            [sys.executable, "tools/check_all.py", "--skip-tests", "--skip-slow"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True, env=env)
        state = [ln for ln in proc.stdout.splitlines() if ln.startswith("[STATE]")]
        self.assertTrue(state, f"门禁没有输出 [STATE] 行：{proc.stdout[:300]}")
        self.assertNotIn("未知", state[0],
                         "GIT_DIR 环境变量把锚点弄丢了 —— 说明环境没洗过：\n" + state[0])
        real = subprocess.run([self._git_exe(), "rev-parse", "--short", "HEAD"],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True,
                              env=self._env())
        self.assertIn(real.stdout.strip(), state[0],
                      "报告的 HEAD 不是这棵树的 HEAD：\n" + state[0])

    def test_assume_unchanged_is_detected(self):
        """assume-unchanged 能让脏树报干净，且不依赖任何环境变量 —— 必须判成判不出。"""
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        import git_bin                                    # noqa: PLC0415
        git_exe = self._git_exe()

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env = dict(os.environ)
            env.pop("GIT_DIR", None)
            env.pop("GIT_WORK_TREE", None)

            def run(*a):
                return subprocess.run(
                    [git_exe] + list(a), cwd=str(repo), capture_output=True,
                    text=True, env=env)

            def need(*a):
                proc = run(*a)
                self.assertEqual(proc.returncode, 0, f"git {a} 失败：{proc.stderr}")

            need("init", "-q")
            need("config", "user.name", "t")
            need("config", "user.email", "t@example.invalid")
            (repo / "a.txt").write_text("1\n", encoding="utf-8")
            need("add", "a.txt")
            need("commit", "-q", "-m", "init")

            self.assertTrue(git_bin.anchor_report(repo)["ok"], "基线应该是可判定的")

            need("update-index", "--assume-unchanged", "a.txt")
            (repo / "a.txt").write_text("1\n2\n", encoding="utf-8")
            status = run("status", "--porcelain")
            self.assertEqual(status.stdout.strip(), "",
                             "前置条件不成立：assume-unchanged 之后 git status 应当是空的")

            report = git_bin.anchor_report(repo)
            self.assertFalse(report["ok"],
                             "索引里有 assume-unchanged 条目时必须判「判不出」，"
                             f"实际：{report}")
            self.assertIn("assume-unchanged", report["reason"],
                          f"原因里要点名 assume-unchanged：{report['reason']}")


if __name__ == "__main__":
    unittest.main()
