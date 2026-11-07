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


def _reads_and_writes(attr: str, root: pathlib.Path | None = None) -> tuple[int, int]:
    """数 `attr` 的读写次数。

    读侧认 `getattr(obj, "x", ...)`；写侧必须把**所有合法写入形态**都认下来，
    否则守卫会做反事：将来有人用 `setattr` / `dataclasses.replace` / `vars()[...]`
    补上写侧，读 1 写 0 仍成立 → 正确实现被判红 → 下一个人的第一反应是关掉守卫。

    写侧认三种：
      obj.x = ...                        Attribute 赋值
      obj.x: T = ...                     AnnAssign
      setattr(obj, "x", ...)             Call
      replace(obj, x=...)                Call 关键字
      vars(obj)["x"] = ...               Subscript 赋值
    """
    reads = writes = 0
    for path in (root or SRC).rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                name = node.func.id
                if (name == "getattr" and len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and node.args[1].value == attr):
                    reads += 1
                if (name == "setattr" and len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and node.args[1].value == attr):
                    writes += 1
                if name == "replace":
                    writes += sum(1 for kw in node.keywords if kw.arg == attr)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == attr:
                        writes += 1
                    if (isinstance(target, ast.Subscript)
                            and isinstance(target.slice, ast.Constant)
                            and target.slice.value == attr):
                        writes += 1
            if (isinstance(node, ast.AnnAssign)
                    and isinstance(node.target, ast.Attribute)
                    and node.target.attr == attr and node.value is not None):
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


class TestScannerRecognisesEveryWriteForm(unittest.TestCase):
    """反向锚：守卫不能把"正确实现"判红。

    只证明"该报的报了"是不够的——假红会让下一个人把守卫关掉。
    这里在临时目录里造五种写入形态，`_reads_and_writes` 必须都数出来。
    """

    def _scan(self, source: str):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="cm-scan-") as tmp:
            (pathlib.Path(tmp) / "sample.py").write_text(source, encoding="utf-8")
            return _reads_and_writes("force_verdict", pathlib.Path(tmp))

    def test_attribute_assign_counts(self):
        self.assertEqual(self._scan('def f(o):\n    o.force_verdict = "should-fix"\n'), (0, 1))

    def test_setattr_counts(self):
        self.assertEqual(self._scan('def f(o):\n    setattr(o, "force_verdict", "x")\n'), (0, 1))

    def test_dataclasses_replace_counts(self):
        self.assertEqual(
            self._scan('def f(o):\n    return replace(o, force_verdict="x")\n'), (0, 1))

    def test_vars_subscript_counts(self):
        self.assertEqual(self._scan('def f(o):\n    vars(o)["force_verdict"] = "x"\n'), (0, 1))

    def test_reader_plus_setattr_writer_is_green(self):
        src = ('def f(o):\n'
               '    v = getattr(o, "force_verdict", None)\n'
               '    setattr(o, "force_verdict", "x")\n')
        reads, writes = self._scan(src)
        self.assertEqual((reads, writes), (1, 1),
                         "读 1 写 1 必须是绿的：否则用 setattr 补写侧会被守卫误判")

    def test_reader_alone_is_red(self):
        reads, writes = self._scan('def f(o):\n    return getattr(o, "force_verdict", None)\n')
        self.assertEqual((reads, writes), (1, 0))



if __name__ == "__main__":
    unittest.main()
