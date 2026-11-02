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
                     ("config", "user.email", "t@example.invalid")):
            self.assertEqual(run(*args).returncode, 0, "仓库初始化失败")
        (repo / "a.txt").write_text("1\n", encoding="utf-8")
        self.assertEqual(run("add", "a.txt").returncode, 0)
        self.assertEqual(run("commit", "-q", "-m", "init").returncode, 0)
        return repo, run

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
            self.assertIn("junk.py", git_bin.anchor_report(repo)["dirty"],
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
            self.assertIn("junk.py", report["dirty"],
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
            self.assertIn("junk.py", git_bin.anchor_report(repo)["dirty"],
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
            self.assertIn("junk.py", report["dirty"],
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
