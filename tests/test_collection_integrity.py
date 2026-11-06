"""收集完整性：存在 ≠ 被注册。

我实际踩过的坑：两条用例被追加到 `if __name__ == "__main__":` **块里面**——
文件里明明有 `def test_...`，但 discover 收集的是"导入后的模块"，
而那段代码在导入时根本不执行 → **测试存在，却从不运行**，`Ran N` 里也没有它们。

这和"守卫存在但不在门禁"、"字段写了但没人读"是同一个形状：
**报警信号只有人工核对条数时才有用。** 所以这里把它变成结构性断言：

1. `if __name__` **块体内**不许定义 `def test_*`（用 ast 精确判断，
   不是"文件里第一个 `if __name__` 之后"——正常文件允许把类写在它后面）；
2. 每个测试文件**实际被收集到的用例数**必须等于它定义的 `def test_` 数。

第 2 条是兜底：将来用别的方式写坏了（拼错装饰器、塞进 `if TYPE_CHECKING`、
放进不会被调用的函数），只要"收集数 < 定义数"就红。
"""

import ast
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TESTS = PROJECT_ROOT / "tests"
sys.path.insert(0, str(PROJECT_ROOT / "src"))


def _test_files():
    return sorted(TESTS.glob("test_*.py"))


def parsed(path):
    """解析一个测试文件；语法错误时给出**指得准**的失败，而不是三条 ERROR。

    真发生过：有人在编辑某个测试文件的中途跑了全量，这一函数抛 SyntaxError，
    `test_collection_integrity` 的三条用例一起变成 ERROR——看起来像"守卫坏了"，
    实际是"被检查的文件正在被写"。所以这里把文件名与行列带出来。
    """
    try:
        return ast.parse(path.read_text(encoding="utf-8"))
    except SyntaxError as exc:
        raise AssertionError(
            f"{path.name} 语法错误（{exc.msg}，第 {exc.lineno} 行）——"
            "若这是编辑中途跑的，请在保存后重跑"
        ) from exc


def is_main_guard(node):
    """`if __name__ == "__main__":` —— 兼容 == / is 两种写法。"""
    if not isinstance(node, ast.If):
        return False
    text = ast.unparse(node.test)
    return "__name__" in text and "__main__" in text


def _tests_inside_main_guard(tree):
    """写在 `if __name__` 块体里的测试（导入时不会执行 → 永不收集）。"""
    found = []
    for node in ast.walk(tree):
        if not is_main_guard(node):
            continue
        for inner in ast.walk(node):
            if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                    inner.name.startswith("test_"):
                found.append(inner.name)
    return found


def _tests_in_dead_code(tree):
    """`if False:` / `if 0:` 这类永不执行的分支里定义的测试（存在但永不注册）。"""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.If) or is_main_guard(node):
            continue
        try:
            truth = ast.literal_eval(node.test)
        except (ValueError, SyntaxError):
            continue
        if truth:
            continue
        for inner in ast.walk(node):
            if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)) and inner.name.startswith("test_"):
                found.append(inner.name)
    return found


def declared_tests(tree):
    """模块里**作为类方法**定义的测试。

    只看类方法：模块级的 `_test_files()` 这类 helper 名字也以 `test_` 开头，
    但它不是用例；而继承自基类的用例会让"收集数"多于"本文件定义数"，
    所以判据是 `收集数 >= 定义数`（少才是 bug，多正常）。
    """
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        # 类体内的任意深度（if/with/try 里藏着的也算）——只扫直接子节点会被绕过
        for inner in node.body:
            for sub in ast.walk(inner):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and                         sub.name.startswith("test_"):
                    found.append(f"{node.name}.{sub.name}")
    return found


def collected_per_module():
    """真的跑一遍 discover，按模块统计收集到的用例数。"""
    suite = unittest.TestLoader().discover(str(TESTS))
    counts = {}

    def walk(item):
        if isinstance(item, unittest.TestSuite):
            for child in item:
                walk(child)
        else:
            counts[type(item).__module__] = counts.get(type(item).__module__, 0) + 1

    walk(suite)
    return counts


class TestEveryTestMethodIsActuallyCollected(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.collected = collected_per_module()

    def test_no_test_defined_inside_main_guard(self):
        offenders = []
        for path in _test_files():
            inside = _tests_inside_main_guard(parsed(path))
            if inside:
                offenders.append(f"{path.name}: {inside}")
        self.assertEqual(offenders, [],
                         "这些测试定义在 `if __name__ == \"__main__\"` 块体内，永远不会被收集："
                         + "; ".join(offenders))

    def test_no_test_defined_in_dead_code(self):
        offenders = []
        for path in _test_files():
            dead = _tests_in_dead_code(parsed(path))
            if dead:
                offenders.append(f"{path.name}: {dead}")
        self.assertEqual(offenders, [],
                         "这些测试写在永不执行的分支里，永远不会被收集：" + "; ".join(offenders))

    def test_collected_count_matches_declared_count(self):
        """收集数必须等于定义数——少一条就是「存在但没注册」。"""
        problems = []
        for path in _test_files():
            declared = len(declared_tests(parsed(path)))
            got = self.collected.get(path.stem, 0)
            if got >= declared:
                continue
            problems.append(f"{path.name}: 定义 {declared} 条，只收集到 {got} 条")
        self.assertEqual(problems, [], "定义与收集不一致：" + "; ".join(problems))

    def test_guard_itself_catches_a_regression(self):
        """反向锚：构造「测试写在 __main__ 块体内」的样本，判据必须抓到。"""
        module = ast.parse(
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        pass\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
            "    def test_lost(self):\n"
            "        pass\n"
        )
        self.assertEqual(_tests_inside_main_guard(module), ["test_lost"],
                         "反向锚失效：判据没认出 __main__ 块体内的测试")

    def test_guard_does_not_flag_class_after_the_block(self):
        """反向锚（另一侧）：类写在 `__main__` 块之后是合法的，不许误报。"""
        module = ast.parse(
            "import unittest\n"
            "class A(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        pass\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
            "class B(unittest.TestCase):\n"
            "    def test_b(self):\n"
            "        pass\n"
        )
        self.assertEqual(_tests_inside_main_guard(module), [],
                         "误报：块体后的类定义不该被判为未收集")


if __name__ == "__main__":                      # pragma: no cover
    unittest.main()
