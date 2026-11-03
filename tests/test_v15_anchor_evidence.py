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

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]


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
        self.tmp = tempfile.mkdtemp(prefix="cm-sub-")

    def _git(self, args, cwd, extra=()):
        return subprocess.run(GIT + list(extra) + args, cwd=str(cwd),
                              capture_output=True, text=True)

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


class TestTotalFailureSpeaksOnStderr(unittest.TestCase):
    """2 BOT 黑盒：全部输入读取失败时 exit=2 但 stderr 一行都没有 —— CI 里就是静默失败。"""

    def test_all_inputs_missing_writes_stderr(self):
        proc = subprocess.run(
            [sys.executable, "-m", "src.report", "data/绝对不存在的目录-x9", "--no-timestamp"],
            cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr[-200:])
        self.assertIn("读取失败", proc.stderr,
                      "全部输入失败时 stderr 是空的：调用方分不清「没读到」和「没问题」")


class TestSummaryLineAdmitsFailedInputs(unittest.TestCase):

    def test_all_inputs_failed_is_not_reported_as_clean(self):
        import actions as ac
        line = ac.summary_line([], inputs=0, failed=1)
        self.assertIn("读取失败", line)
        self.assertNotIn("没有发现信号。", line,
                         "全部失败时仍写『没有发现信号』——把没读到说成没问题")


if __name__ == "__main__":
    unittest.main()
