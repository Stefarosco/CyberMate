"""测试目录里不许有「模块级、无下划线、以 test 开头」的函数。

## 为什么（这是并行实验逼出来的）

项目一直用 `python -m unittest discover` 跑全量。unittest 的收集规则是：
**只收 `TestCase` 子类的方法**，模块级函数一律不碰。

pytest 的默认规则不同：`python_functions = "test*"`，所以
`tests/test_collection_integrity.py` 里这三个模块级函数被当成了用例：

```
test_files()               → 收成一条「用例」，实际是 glob 返回文件列表
tests_inside_main_guard(t) → 收成用例，报 fixture 'tree' 找不到 → ERROR
tests_in_dead_code(t)      → 同上 → ERROR
```

2026-11-06 实测（隔离树 @6ee9dfc，`-n 6`）：

```
pytest 收集 2155 条 = 2152 真用例 + 3 条 helper
unittest 收集 2152 条
差集精确为这 3 条，unittest 侧独有 0 条
```

两个后果，一个是好的一个是坏的：

* 好的：`test_files()` 只是 helper、不含断言，所以**没有丢测试**——如果是含断言的
  `def test_xxx()` 写在模块级，unittest 会安静地永远不跑它。这套测试用的是
  unittest，谁写成模块级 `test_` 函数，那条断言就白写了。
* 坏的：pytest/xdist 跑起来直接多 2 个 ERROR，**并行结果不可信**，
  只能靠人肉对比差集才发现——所以必须机械化。

## 判据

扫 `tests/*.py` 的 AST：模块级 `FunctionDef` / `AsyncFunctionDef`，名字以
`test` 开头且不以 `_` 开头 → 一律判红。改名成本是一行，收益是"两种收集器说法一致"。

## 反向锚

`test_detector_catches_module_level_test_function` 用合成源码证明检测器有牙；
`test_detector_allows_class_methods_and_underscore` 证明它不误伤
（`TestCase` 里的方法、`_test_files()` 这类带下划线的 helper、以及普通 helper）。
"""

import ast
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"

# pytest 的默认收集模式，也是本条要防的东西
_MODULE_LEVEL_TEST_NAME = re.compile(r"^test")


def offenders_in_source(source, filename="<mem>"):
    """返回 [(行号, 函数名)]；纯函数，便于用合成源码做反向锚。"""
    tree = ast.parse(source, filename=filename)
    bad = []
    for node in tree.body:                      # 只看模块级
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _MODULE_LEVEL_TEST_NAME.match(node.name):
                bad.append((node.lineno, node.name))
    return bad


def scan_repo():
    hits = []
    for path in sorted(TESTS.glob("test_*.py")):
        for lineno, name in offenders_in_source(path.read_text(encoding="utf-8"), path.name):
            hits.append((f"tests/{path.name}:{lineno}", name))
    return hits


class TestNoModuleLevelTestFunctions(unittest.TestCase):
    def test_repo_has_no_module_level_test_functions(self):
        hits = scan_repo()
        if hits:
            detail = "\n".join(f"  {where}  def {name}(...)" for where, name in hits)
            self.fail(
                "tests/ 里有模块级、无下划线、以 test 开头的函数。\n"
                "unittest 不会收集它们（断言白写），pytest 会收集它们（可能直接 ERROR）。\n"
                "改名的成本是一行：加下划线前缀，或搬进 TestCase。\n" + detail
            )

    def test_detector_catches_module_level_test_function(self):
        """反向锚①：检测器必须能命中——否则上一条的绿是假的。"""
        src = (
            "def test_real_looking():\n"
            "    assert True\n"
            "\n"
            "def tests_helper(tree):\n"
            "    return tree\n"
        )
        self.assertEqual([n for _, n in offenders_in_source(src)],
                         ["test_real_looking", "tests_helper"])

    def test_detector_allows_class_methods_and_underscore(self):
        """反向锚②：不许误伤——类方法、带下划线 helper、普通 helper 都要放行。"""
        src = (
            "class TestThing(unittest.TestCase):\n"
            "    def test_method(self):\n"
            "        pass\n"
            "    def test_another(self):\n"
            "        pass\n"
            "\n"
            "def _test_files():\n"
            "    return []\n"
            "\n"
            "def parsed(path):\n"
            "    return path\n"
        )
        self.assertEqual(offenders_in_source(src), [])

    def test_class_methods_still_counted_by_unittest(self):
        """落脚点：本条守卫不能把「类方法里的 test」也禁了——那是主体。

        类名不写死：按 `unittest.TestCase` 子类动态找（写死类名的代价是改一次名就红一次，
        与本轮「注释不写死条数」是同一个道理）。
        """
        import inspect
        from tests import test_collection_integrity as mod
        cases = [obj for _, obj in inspect.getmembers(mod, inspect.isclass)
                 if issubclass(obj, unittest.TestCase) and obj is not unittest.TestCase]
        self.assertTrue(cases, "该文件应有 unittest.TestCase 子类")
        methods = [n for case in cases for n in dir(case) if n.startswith("test_")]
        self.assertTrue(methods, "该文件应仍有 TestCase 类方法在跑")
        # 且这些方法必须真的被 unittest 收集到（id 形式可查）
        loader = unittest.TestLoader()
        collected = sum(len(loader.loadTestsFromTestCase(case)._tests) for case in cases)
        self.assertEqual(collected, len(set(methods)), "类方法数与收集数应一致")


if __name__ == "__main__":
    unittest.main()
