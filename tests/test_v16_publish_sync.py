# -*- coding: utf-8 -*-
"""发布脚本必须把**三个**对外件都同步，且副本与源逐字节相同。

真实事故：`docs/site/样例交付件.html` 停在旧口径（写着"1 条要立刻处理"，实际 0 条），
而 `tools/publish_site.py` 的 `FILES` 只有 index.html 与 PDF —— 脚本 rc=0、日志正常，
只是少拷一个文件。**"文件存在" ≠ "文件是新的"**，复制型发布只能用 sha256 判。
"""
from __future__ import annotations

import importlib.util
import pathlib
import shutil
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "publish_site_under_test", PROJECT_ROOT / "tools" / "publish_site.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestPublishCoversEveryArtifact(unittest.TestCase):

    def test_all_three_files_are_published(self):
        module = _load_module()
        self.assertEqual(set(module.FILES),
                         {"index.html", "样例交付件.html", "样例交付件.pdf"},
                         "站点对外三个文件，发布清单必须三个都在")

    def test_synced_list_is_the_two_generated_ones(self):
        module = _load_module()
        self.assertEqual(set(module.SYNCED), {"样例交付件.html", "样例交付件.pdf"},
                         "这两个是 docs/ 下的源被复制进站点，需要逐字节校验")


class TestCheckDetectsDrift(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cm-pub-")
        root = pathlib.Path(self.tmp.name)
        self.module = _load_module()
        self.module.DOCS = root
        self.module.SITE = root / "site"
        self.module.SITE.mkdir()
        (root / "样例交付件.html").write_bytes(b"new")
        (root / "样例交付件.pdf").write_bytes(b"pdf")
        (root / "site" / "样例交付件.html").write_bytes(b"new")
        (root / "site" / "样例交付件.pdf").write_bytes(b"pdf")
        (root / "site" / "index.html").write_text("<html></html>", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_in_sync_passes(self):
        self.assertEqual(self.module.check(), [])

    def test_stale_copy_is_reported(self):
        (self.module.SITE / "样例交付件.html").write_bytes(b"old")
        problems = self.module.check()
        self.assertTrue(any("样例交付件.html" in p and "不一致" in p for p in problems),
                        f"陈旧副本必须被报出来：{problems}")

    def test_missing_copy_is_reported(self):
        (self.module.SITE / "样例交付件.pdf").unlink()
        problems = self.module.check()
        self.assertTrue(any("缺少" in p for p in problems), problems)

    def test_sync_repairs_drift(self):
        (self.module.SITE / "样例交付件.html").write_bytes(b"old")
        self.assertEqual(self.module.sync(), 0)
        self.assertEqual(self.module.check(), [])


if __name__ == "__main__":
    unittest.main()
