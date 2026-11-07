# -*- coding: utf-8 -*-
"""「evidence 必须是输入子串」这句只能按容器读，内部裁决文档也得跟上。

V2 用它验了一遍：35 条 HAR 证据里，状态行重建 14 条、头行重建 21 条，
"只有一半可搜" 0 条、"两者都不可搜" 0 条 —— 报告承诺的是「头行按 name/value 重建」，
它没承诺整行可搜，所以外部承诺没错；错的是内部裁决里那句无条件的断言。
"""
from __future__ import annotations

import pathlib
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
DECISION = PROJECT_ROOT / "docs" / "2.5.12-裁决.md"
MANUAL = PROJECT_ROOT / "docs" / "使用手册.md"


class TestEvidencePromiseIsPerContainer(unittest.TestCase):

    def test_decision_doc_is_per_container(self):
        text = DECISION.read_text(encoding="utf-8")
        for token in ("raw / curl / legacy", "HAR 头行", "HAR 起始行", "base64"):
            self.assertIn(token, text, f"裁决文档缺少按容器的分述：{token}")

    def test_decision_doc_records_the_measurement(self):
        text = DECISION.read_text(encoding="utf-8")
        self.assertIn("状态行重建 14 条", text)
        self.assertIn("头行重建 21 条", text)

    def test_manual_agrees(self):
        text = MANUAL.read_text(encoding="utf-8")
        self.assertIn("重建", text)
        self.assertIn("搜不到", text)


if __name__ == "__main__":
    unittest.main()
