# -*- coding: utf-8 -*-
"""提档机制必须「读侧有写侧」——不许留一条只在注释里存在的通路。

背景：`actions.effective_action()` 曾有一行
`forced = getattr(finding, "force_verdict", None)`，注释写着"由 analyzer 写在
finding.force_verdict 上"。全库 grep 结果：**读 1 次、写 0 次** —— 那个机制从没实现过，
读侧永远拿到 None。它的危险不是报错，是**读代码的人会以为有一条通用提档通路**，
于是新增的提档逻辑被写在"应该有人读"的位置，静默失效。

守卫分两层：
1. 源码层：若出现对 `force_verdict` 的读取，必须同时存在写入点；否则红。
2. 行为层：C3-a（COEP: require-corp 下缺 CORP）确实把档位从 optional 提到 should-fix。
"""
from __future__ import annotations

import ast
import pathlib
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = PROJECT_ROOT / "src"


def _reads_and_writes(attr: str) -> tuple[int, int]:
    reads = writes = 0
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "getattr" and len(node.args) >= 2 \
                    and isinstance(node.args[1], ast.Constant) and node.args[1].value == attr:
                reads += 1
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == attr:
                        writes += 1
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Attribute) \
                    and node.target.attr == attr and node.value is not None:
                writes += 1
    return reads, writes


class TestNoOrphanOverrideChannel(unittest.TestCase):

    def test_force_verdict_has_no_reader_without_writer(self):
        reads, writes = _reads_and_writes("force_verdict")
        self.assertFalse(reads and not writes,
                         f"force_verdict 读 {reads} 次、写 {writes} 次：读侧永远拿 None，"
                         "要么补上写入点，要么删掉读侧")

    def test_coep_require_corp_still_upgrades(self):
        import sys
        sys.path.insert(0, str(PROJECT_ROOT))
        from src.actions import effective_action
        from src.analyzer import Finding

        finding = Finding(
            rule_id="header.missing-corp",
            severity="info",
            category="response-header",
            title="非 HTML 资源未声明 Cross-Origin-Resource-Policy",
            evidence="Content-Type: image/png",
            where="https://shop.example/logo.png",
            header="Cross-Origin-Resource-Policy",
            rationale="响应声明了 COEP: require-corp，缺 CORP 会让图片被浏览器拒绝",
        )
        action = effective_action(finding)
        self.assertIsNotNone(action, "C3-a 场景必须产出动作")
        self.assertEqual(action.verdict, "should-fix",
                         "COEP: require-corp 下缺 CORP 是功能故障，不该停在 optional")

    def test_without_coep_it_stays_optional(self):
        import sys
        sys.path.insert(0, str(PROJECT_ROOT))
        from src.actions import effective_action
        from src.analyzer import Finding

        finding = Finding(
            rule_id="header.missing-corp",
            severity="info",
            category="response-header",
            title="非 HTML 资源未声明 Cross-Origin-Resource-Policy",
            evidence="Content-Type: image/png",
            where="https://shop.example/logo.png",
            header="Cross-Origin-Resource-Policy",
            rationale="同源策略不影响这类静态资源",
        )
        action = effective_action(finding)
        self.assertEqual(action.verdict, "optional",
                         "没有 COEP 时不该被提档，这是反向锚")


if __name__ == "__main__":
    unittest.main()
