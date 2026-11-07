"""锚点取证的三条硬约束（都来自实测缺陷，不是风格偏好）：

1. **取证不能改被取证对象**：`anchor_report` 跑完，索引的字节不能变。
   对照组必须有——普通 `git status` 要能把索引改掉，否则「没写回」和「没测」是同一种绿。
2. **`info/exclude` 的路径必须问 git 自己**：linked worktree 的 gitdir 是
   `.git/worktrees/<n>`，但 exclude 在 common `.git/info/exclude`。
   自己拼路径的话，21 个工作树会全部点错地方，还把「我没找到」写成「来源不在本仓库」。
3. **伪造 sparse 与"只是藏了改动"要分得开**：两者原来 reason 逐字相同，读者分不出。
"""

import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import gitinfo  # noqa: E402

# 不许用裸 "git"：本机 PATH 上的 /mingw64/bin/git 会间歇 Permission denied，
# 测试就会随环境红/绿（V2 在默认 PATH 下实测 5 条 error）。找得到才跑，找不到就 skip。
_GIT_BIN = gitinfo.git_bin()
GIT = [_GIT_BIN, "-c", "user.name=t", "-c", "user.email=t@t"]   # 不用 None 兜底：找不到就 skip


def _need_git(case):
    if _GIT_BIN is None:
        case.skipTest("本机找不到能跑的 git：这些用例判不出，不假装通过")


def run(args, cwd):
    return subprocess.run(GIT + args, cwd=str(cwd), capture_output=True, text=True)


def make_repo(tmp, name="repo"):
    root = pathlib.Path(tmp) / name
    root.mkdir()
    run(["init", "-q", "-b", "main", "."], root)
    (root / "a.txt").write_text("hello\n", encoding="utf-8")
    run(["add", "a.txt"], root)
    run(["commit", "-qm", "init"], root)
    return root


def index_of(tree):
    out = run(["rev-parse", "--git-path", "index"], tree).stdout.strip()
    p = pathlib.Path(out)
    return p if p.is_absolute() else pathlib.Path(tree) / p


def digest(p):
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    except OSError:
        return "missing"


class TestAnchorReportDoesNotWrite(unittest.TestCase):
    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-anchor-")

    def test_anchor_report_leaves_index_untouched_with_control_group(self):
        repo = make_repo(self.tmp)
        wt = pathlib.Path(self.tmp) / "wt"
        self.assertEqual(run(["worktree", "add", "-q", str(wt), "HEAD"], repo).returncode, 0)
        idx = index_of(wt)
        self.assertTrue(idx.is_file(), f"找不到索引：{idx}")

        # 先让 stat 缓存明显过期：把 mtime 推到很久以前（不碰内容）。
        # 只 touch 一下不够——同一秒内 git 会把条目当 "racily clean" 跳过，索引不重写，
        # 对照组就会假绿（实测踩过）。
        old = time.time() - 100000
        os.utime(wt / "a.txt", (old, old))

        before = digest(idx)
        report = gitinfo.anchor_report(wt)
        after = digest(idx)
        self.assertTrue(report.get("ok"), report)
        self.assertEqual(before, after,
                         "anchor_report 跑完索引字节变了 —— 取证改了被取证对象")

        # 对照组：普通 git status 必须能把索引改掉，否则上面的"没变"没有说服力
        run(["status", "--porcelain"], wt)
        self.assertNotEqual(before, digest(idx),
                            "对照组没有改索引：说明这个场景根本测不出写回（换更冷的树再测）")


class TestExcludeSourceIsTheCommonOne(unittest.TestCase):
    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-excl-")

    def test_linked_worktree_finds_common_info_exclude(self):
        repo = make_repo(self.tmp)
        wt = pathlib.Path(self.tmp) / "wt"
        self.assertEqual(run(["worktree", "add", "-q", str(wt), "HEAD"], repo).returncode, 0)
        exclude = repo / ".git" / "info" / "exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        exclude.write_text("hidden_by_test.py\n", encoding="utf-8")

        sources = gitinfo._exclude_sources(wt)
        self.assertTrue(sources, "linked worktree 里读不到 common .git/info/exclude")
        self.assertIn(".git/info/exclude", sources[0])
        self.assertIn("1 条有效规则", sources[0])


class TestFakeSparseIsDistinguishable(unittest.TestCase):
    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-sparse-")

    def _hide(self, tree, with_sparse_file):
        (tree / "a.txt").write_text("changed\n", encoding="utf-8")
        run(["update-index", "--skip-worktree", "a.txt"], tree)
        if with_sparse_file:
            gitdir = pathlib.Path(run(["rev-parse", "--git-path", "info/sparse-checkout"], tree).stdout.strip())
            if not gitdir.is_absolute():
                gitdir = tree / gitdir
            gitdir.parent.mkdir(parents=True, exist_ok=True)
            gitdir.write_text("*\n", encoding="utf-8")

    def test_reasons_differ(self):
        fake = make_repo(self.tmp, "fake")
        self._hide(fake, with_sparse_file=True)
        r_fake = gitinfo.anchor_report(fake)
        self.assertFalse(r_fake.get("ok"))
        self.assertIn("非法 sparse-checkout", r_fake.get("reason", ""))

        plain = make_repo(self.tmp, "plain")
        self._hide(plain, with_sparse_file=False)
        r_plain = gitinfo.anchor_report(plain)
        self.assertFalse(r_plain.get("ok"))
        self.assertNotIn("非法 sparse-checkout", r_plain.get("reason", ""),
                         "两种情形又共用一句话了：读者分不出伪造与藏改动")
        self.assertNotEqual(r_fake.get("reason"), r_plain.get("reason"))


class TestReportCommitLineAgreesWithGate(unittest.TestCase):
    """版本行的 `+dirty` 与门禁的 `[STATE]` 必须同源（2 BOT 黑盒：两个自家工具结论相反）。"""

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-crlf-")

    def test_crlf_checkout_is_not_reported_dirty(self):
        import report as rp
        repo = make_repo(self.tmp)
        # 把 blob 写成 LF，再用 autocrlf=true 检出成 CRLF：这正是本机真实情形
        (repo / "b.txt").write_bytes(b"l1\nl2\n")
        run(["add", "b.txt"], repo)
        run(["commit", "-qm", "addb"], repo)
        (repo / "b.txt").unlink()
        subprocess.run(GIT + ["-c", "core.autocrlf=true", "checkout", "--", "b.txt"],
                       cwd=str(repo), capture_output=True, text=True)
        self.assertIn(b"\r\n", (repo / "b.txt").read_bytes(), "没造出 CRLF 工作区")

        line = rp.git_commit(root=repo)
        self.assertNotIn("+dirty", line,
                         f"干净树被写成 {line}：版本行与门禁的判据不同源")
        self.assertNotIn("+unknown-state", line)


class TestUntrackedNamesAreReadable(unittest.TestCase):
    """2 BOT 黑盒：`[UNTRACKED]` 里的中文文件名被转义成八进制，客户读不出是哪个文件。"""

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-quote-")

    def test_chinese_untracked_name_survives(self):
        repo = make_repo(self.tmp)
        (repo / "另一个中文.txt").write_text("y\n", encoding="utf-8")
        report = gitinfo.anchor_report(repo)
        self.assertTrue(report.get("ok"), report)
        names = report.get("untracked") or []
        self.assertIn("另一个中文.txt", names,
                      f"中文文件名被转义了（实际 {names}）—— 客户读不出是哪个文件")


class TestSubmoduleChangesCannotBeHidden(unittest.TestCase):
    """1 BOT 实攻：`.git/config` 写 `diff.ignoreSubmodules=all` 后，子模块里的改动从 status 消失。

    子模块指针没变、里面文件变了 —— 这也是"树 != HEAD"，不能报干净。
    """

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-sub-")

    def _git(self, args, cwd, extra=()):
        return subprocess.run(GIT + list(extra) + args, cwd=str(cwd),
                              capture_output=True, text=True)

    def test_all_three_hiding_mechanisms_are_overridden(self):
        """三层开关：.git/config 的 diff.ignoreSubmodules / submodule.<name>.ignore / .gitmodules 的 ignore。

        3 BOT 补齐后两条 —— 只钉 diff.ignoreSubmodules 时，另外两种照样能把改动藏掉。
        """
        for mechanism in ("diff", "per_sub", "gitmodules"):
            with self.subTest(mechanism=mechanism):
                parent, sub = self._nest(mechanism)
                (parent / "sub" / "f.txt").write_text("a\nchanged\n", encoding="utf-8")
                if mechanism == "diff":
                    self._git(["config", "diff.ignoreSubmodules", "all"], parent)
                elif mechanism == "per_sub":
                    self._git(["config", "submodule.sub.ignore", "all"], parent)
                else:
                    text = (parent / ".gitmodules").read_text(encoding="utf-8")
                    (parent / ".gitmodules").write_text(text + "\tignore = all\n", encoding="utf-8")
                report = gitinfo.anchor_report(parent)
                self.assertTrue(report.get("ok"), report)
                self.assertIn("sub", report.get("dirty", ""),
                              f"{mechanism} 把子模块改动藏住了（dirty={report.get('dirty')!r}）")

    def _nest(self, tag):
        sub = pathlib.Path(self.tmp) / f"subsrc-{tag}"
        sub.mkdir()
        self._git(["init", "-q", "-b", "main", "."], sub)
        (sub / "f.txt").write_text("a\n", encoding="utf-8")
        self._git(["add", "f.txt"], sub)
        self._git(["commit", "-qm", "sub"], sub)
        parent = pathlib.Path(self.tmp) / f"nest-{tag}"
        parent.mkdir()
        self._git(["init", "-q", "-b", "main", "."], parent)
        add = self._git(["submodule", "add", "-q", str(sub.resolve()), "sub"],
                        parent, extra=["-c", "protocol.file.allow=always"])
        if add.returncode != 0:
            self.skipTest("本机 git 无法创建子模块：" + (add.stderr or "")[-120:])
        self._git(["commit", "-qm", "addsub"], parent)
        return parent, sub

    def test_ignore_submodules_config_cannot_hide_real_change(self):
        sub = pathlib.Path(self.tmp) / "subsrc"
        sub.mkdir()
        self._git(["init", "-q", "-b", "main", "."], sub)
        (sub / "f.txt").write_text("a\n", encoding="utf-8")
        self._git(["add", "f.txt"], sub)
        self._git(["commit", "-qm", "sub"], sub)

        parent = pathlib.Path(self.tmp) / "nest"
        parent.mkdir()
        self._git(["init", "-q", "-b", "main", "."], parent)
        # URL 用**原生 Windows 路径**：MSYS 的 /c/... 传给原生 git 不认（3 BOT 踩过）
        add = self._git(["submodule", "add", "-q", str(sub.resolve()), "sub"],
                        parent, extra=["-c", "protocol.file.allow=always"])
        if add.returncode != 0:                      # 环境不允许子模块：判不出，不假装通过
            self.skipTest("本机 git 无法创建子模块：" + (add.stderr or "")[-120:])
        self._git(["commit", "-qm", "addsub"], parent)

        # 在子模块里制造真实改动
        (parent / "sub" / "f.txt").write_text("a\nchanged\n", encoding="utf-8")
        # 攻击：让 status 忽略子模块
        self._git(["config", "diff.ignoreSubmodules", "all"], parent)

        report = gitinfo.anchor_report(parent)
        self.assertTrue(report.get("ok"), report)
        self.assertIn("sub", report.get("dirty", ""),
                      f"子模块改动被 diff.ignoreSubmodules=all 藏住了（dirty={report.get('dirty')!r}）")


class TestIgnoredSourceWordingIsHonest(unittest.TestCase):
    """4 BOT：全新 clone 里唯一来源是仓库自带 `.gitignore`，却被打成「来源不在本仓库」。"""

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-ign-")

    def test_repo_gitignore_is_not_called_suspicious(self):
        repo = make_repo(self.tmp)
        (repo / ".gitignore").write_text("*.log\n", encoding="utf-8")
        run(["add", ".gitignore"], repo)
        run(["commit", "-qm", "ignore"], repo)
        (repo / "build.log").write_text("noise\n", encoding="utf-8")

        report = gitinfo.anchor_report(repo)
        self.assertTrue(report.get("ok"), report)
        note = report.get("note") or ""
        self.assertIn("gitignore", note, f"没说清来源是仓库内的 .gitignore（note={note!r}）")
        self.assertNotIn("来源不在本仓库", note,
                         "把仓库自带 .gitignore 说成「来源不在本仓库」，等于把合法规则说成可疑")



class TestEmptyRepoIsNotAMissingRepo(unittest.TestCase):
    """V2：`git init` 但零提交时，报告写 `not-a-git-worktree`（"没有仓库"）、
    门禁写「git 命令执行失败」—— 两个都不对，仓库明明在、git 也跑得动，只是没提交。

    两支的 stderr 可区分，所以判据不许猜：空仓 `Needed a single revision`，
    非仓库 `not a git repository`。
    """

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-empty-")

    def test_empty_repo_reports_no_commit_yet(self):
        import report as rp
        repo = pathlib.Path(self.tmp) / "empty"
        repo.mkdir()
        self.assertEqual(run(["init", "-q", "."], repo).returncode, 0)
        self.assertEqual(rp.git_commit(root=repo), "no-commit-yet")

    def test_not_a_repo_still_says_not_a_worktree(self):
        import report as rp
        plain = pathlib.Path(self.tmp) / "plain"
        plain.mkdir()
        self.assertEqual(rp.git_commit(root=plain), "not-a-git-worktree")

    def test_anchor_reason_names_the_real_cause(self):
        repo = pathlib.Path(self.tmp) / "empty2"
        repo.mkdir()
        run(["init", "-q", "."], repo)
        report = gitinfo.anchor_report(repo)
        self.assertFalse(report.get("ok"))
        self.assertIn("还没有任何提交", report.get("reason", ""),
                      f"空仓被说成别的（reason={report.get('reason')!r}）")


class TestRenameEntriesAreOneThing(unittest.TestCase):
    """4 BOT：`-z` 下重命名条目占两段（`R  new\\0old\\0`），当成两条会多出一个"无状态码路径"。"""

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-ren-")

    def test_staged_rename_counts_once(self):
        repo = make_repo(self.tmp)
        run(["mv", "a.txt", "b.txt"], repo)          # 暂存的重命名
        report = gitinfo.anchor_report(repo)
        self.assertTrue(report.get("ok"), report)
        dirty = report.get("dirty") or ""
        self.assertIn("R  b.txt <- a.txt", dirty, f"重命名没被读成一条（dirty={dirty!r}）")
        self.assertEqual(len([ln for ln in dirty.splitlines() if ln.strip()]), 1,
                         f"重命名被切成了多条（dirty={dirty!r}）")


class TestNestedGitignoreIsLocated(unittest.TestCase):
    """4 BOT：规则写在 `src/.gitignore`（根目录没有 .gitignore）时，note 仍写「来源不在本仓库」。"""

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-nest-")

    def test_nested_rule_is_named(self):
        repo = make_repo(self.tmp)
        (repo / "src").mkdir()
        (repo / "src" / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
        run(["add", "src/.gitignore"], repo)
        run(["commit", "-qm", "nested-ignore"], repo)
        (repo / "src" / "x.pyc").write_text("bin\n", encoding="utf-8")

        report = gitinfo.anchor_report(repo)
        note = report.get("note") or ""
        self.assertIn("src/.gitignore", note,
                      f"没点出嵌套规则文件（note={note!r}）")
        self.assertNotIn("来源不在本仓库", note)


class TestPathsWithSpacesStayReadable(unittest.TestCase):
    """4 BOT：`--porcelain` 会给含空格/中文的路径加双引号，原样带进 untracked 字段。"""

    def setUp(self):
        _need_git(self)
        self.tmp = tempfile.mkdtemp(prefix="cm-sp-")

    def test_space_in_name_is_not_quoted(self):
        repo = make_repo(self.tmp)
        name = "报告 测试.txt"
        (repo / name).write_text("y\n", encoding="utf-8")
        report = gitinfo.anchor_report(repo)
        self.assertIn(name, report.get("untracked") or [],
                      f"路径被加了引号或转义（实际 {report.get('untracked')}）")


class TestPartialFailureIsAnnounced(unittest.TestCase):
    """2 BOT：1 好 + 1 坏时 exit=1，但结论句只写成功那份，读者看不出还有一份没读成。"""

    def test_headline_mentions_failed_count(self):
        import actions as ac
        class F:                                   # 最小 finding 替身
            rule_id, severity, message, evidence = "header.x", "low", "m", "e"
        line = ac.summary_line([F()], inputs=1, failed=1)
        self.assertIn("另有 1 份读取失败", line)
        self.assertNotIn("另有", ac.summary_line([F()], inputs=1, failed=0))


class TestTotalFailureSpeaksOnStderr(unittest.TestCase):
    """2 BOT 黑盒：全部输入读取失败时 exit=2 但 stderr 一行都没有 —— CI 里就是静默失败。"""

    def test_all_inputs_missing_writes_stderr(self):
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", "data/绝对不存在的目录-x9", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr[-200:])
        self.assertIn("读取失败", proc.stderr,
                      "全部输入失败时 stderr 是空的：调用方分不清「没读到」和「没问题」")
        self.assertNotIn("读取失败（", proc.stderr,
                         "stderr 里数字重复了两次（2 BOT 报过）")


class TestSummaryLineAdmitsFailedInputs(unittest.TestCase):

    def test_all_inputs_failed_is_not_reported_as_clean(self):
        import actions as ac
        line = ac.summary_line([], inputs=0, failed=1)
        self.assertIn("读取失败", line)
        self.assertNotIn("没有发现信号。", line,
                         "全部失败时仍写『没有发现信号』——把没读到说成没问题")


if __name__ == "__main__":
    unittest.main()
