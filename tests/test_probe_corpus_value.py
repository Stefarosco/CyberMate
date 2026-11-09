"""`tools/probe_corpus_value.py` 的判据自检。

为什么要有这一件
----------------
探针本身会给出「扩量无效 / 门禁是盲的」这类**对外结论**。结论错一次，代价是
大家按错的方向扩量，或者反过来把真问题压下去。所以探针的每个判据都要能被单独钉住：

1. **空正文不算重复**——第一版把 14 个 HEAD/302 的空正文事务全塞进同一个
   `"<empty>"` 簇，直接把重复率从 58.3% 抬到 80%，差一点得出"整批语料都是复制品"。
2. **语料目录必须从 `data/` 现场枚举**，不能只用 `--corpus` 参数：只比参数会把
   "仓库里存在但这一次没跑"的新目录漏掉，于是把"门禁是盲的"误判成"已覆盖"。
3. **写死数字要三分**：提及 / 防写死守卫 / 真的断言 —— 把守卫误判成安慰剂，
   会让人去删掉本来在防问题的那条用例。
4. **厂商识别不猜**：认不出就写「缺失」，不能编一个。

反向锚（实测）：把 `norm_body` 的空白归一去掉，`test_norm_body_strips_whitespace`
必须变红。
"""

import importlib.util
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_probe():
    path = PROJECT_ROOT / "tools" / "probe_corpus_value.py"
    spec = importlib.util.spec_from_file_location("probe_corpus_value", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe = _load_probe()


class TestCorpusValueHelpers(unittest.TestCase):
    # ---------------- 正文归一化 ----------------

    def test_norm_body_strips_whitespace(self):
        self.assertEqual(probe.norm_body(b"a  b\r\nc\t d"), b"a b c d")
        self.assertEqual(probe.norm_body(b"   \r\n\t "), b"")

    def test_norm_body_ignores_line_endings(self):
        """CRLF 与 LF 必须归一到同一个指纹——否则同一份抓包换个行尾就成"新样本"。"""
        self.assertEqual(probe.norm_body(b"<html>\r\n<body>x"), probe.norm_body(b"<html>\n<body>x"))

    # ---------------- 空正文不是重复 ----------------

    def test_empty_body_not_counted_as_duplicate(self):
        records = [
            {"name": "a.raw", "transactions": [{"status": 204, "headers": {"server": "nginx"}, "body": b""}]},
            {"name": "b.raw", "transactions": [{"status": 302, "headers": {"server": "nginx"}, "body": b"\r\n"}]},
        ]
        q1 = probe.q1_duplicates(Path("x"), records)
        self.assertEqual(q1["空正文事务"], 2)
        self.assertEqual(q1["有正文的文件数"], 0)
        self.assertEqual(q1["正文重复"]["重复组数"], 0, "空正文不能被算成重复簇")

    def test_same_body_counted_as_duplicate(self):
        body = b"<html>same</html>"
        records = [
            {"name": "a.raw", "transactions": [{"status": 200, "headers": {"server": "nginx"}, "body": body}]},
            {"name": "b.har", "transactions": [{"status": 200, "headers": {"server": "nginx"}, "body": body}]},
        ]
        q1 = probe.q1_duplicates(Path("x"), records)
        self.assertEqual(q1["正文重复"]["重复组数"], 1)
        self.assertEqual(q1["正文重复"]["涉及文件数"], 2)
        self.assertEqual(q1["正文重复占比"], 1.0)

    # ---------------- 厂商识别 ----------------

    def test_vendor_detection_is_conservative(self):
        self.assertEqual(probe.vendor_of({"server": "cloudflare"}), "Cloudflare")
        self.assertEqual(probe.vendor_of({"cf-ray": "8a1b2c3d-SJC"}), "Cloudflare")
        self.assertEqual(probe.vendor_of({"server": "nginx/1.24.0"}), "nginx")
        self.assertEqual(probe.vendor_of({}), "缺失")

    def test_vendor_does_not_guess_unknown_server(self):
        got = probe.vendor_of({"server": "blb/25.12.0.2"})
        self.assertTrue(got.startswith("其它:"), f"认不出的 server 应写「其它:」，实际 {got!r}")

    # ---------------- 头集合指纹 ----------------

    def test_header_name_set_order_insensitive(self):
        a = {"server": "nginx", "content-type": "text/html"}
        b = {"content-type": "text/html", "server": "nginx"}
        self.assertEqual(probe.header_name_set_hash(a), probe.header_name_set_hash(b))

    def test_header_name_set_detects_extra_header(self):
        a = {"server": "nginx"}
        b = {"server": "nginx", "cf-ray": "x"}
        self.assertNotEqual(probe.header_name_set_hash(a), probe.header_name_set_hash(b))

    # ---------------- 门禁盲区：语料目录必须现场枚举 ----------------

    def test_gate_scope_uses_data_dir_not_argv(self):
        q4 = probe.q4_guard_blindspots(["data/real"])     # 故意只传 real
        dirs = q4["门禁扫描的语料目录"]
        self.assertIn("data/real", dirs)
        # 传了 real 也不能把"仓库里其它 real*/wire* 目录"当成已覆盖
        self.assertIsInstance(q4["未被门禁纳入的语料目录"], (list, str))

    def test_gate_scope_true_for_known_dirs(self):
        """data/real 与 data/wire 确实出现在门禁里（否则这条自检本身就错了）。"""
        q4 = probe.q4_guard_blindspots(["data/real"])
        self.assertIn("data/real", q4["门禁扫描的语料目录"])
        self.assertIn("data/wire", q4["门禁扫描的语料目录"])

    # ---------------- 写死数字的三分法 ----------------

    def test_hardcoded_number_verdicts_are_three_way(self):
        q4 = probe.q4_guard_blindspots(["data/real"])
        verdicts = {row["判断"] for row in q4["写死数字的用例"]}
        self.assertTrue(verdicts)
        allowed = {
            "提及但未断言该数字（可能是防写死的守卫，需人工看一眼）",
            "仍有效（断言的数字跑在 data/real 上）",
            "疑似安慰剂（断言写死数字，但不绑定任何语料）",
        }
        self.assertTrue(verdicts <= allowed, f"出现了未定义的三分法取值：{verdicts - allowed}")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestSchemeIsActuallyMeasured(unittest.TestCase):
    """4 BOT 自纠的那条：探针读 `getattr(loaded, "https_hint", None)`。

    `LoadedExchange` **没有** `https_hint` 属性（只有 `scheme`），`getattr` 静默返回 None，
    于是「有 scheme」这一栏恒为 0 —— 一个不报错、只安静给出 0 的假绿。
    修法：读真字段，并且**接口一变就报错**，不许再静默降级。

    反向锚：把 `scheme = loaded.scheme` 改回 `getattr(loaded, "https_hint", None)`，
    下面两条同时变红。
    """

    def test_curl_capture_reports_scheme(self):
        """.curl 抓包带 `https://` 形式的目标，探针必须数得出来。"""
        path = PROJECT_ROOT / "data" / "real" / "curl_baidu.curl"
        if not path.exists():                             # 语料被挪走时不算通过
            self.skipTest("语料不在，跳过（不当作通过）")
        txs, err = probe.load_transactions(path)
        self.assertEqual(err, "", err)
        self.assertTrue(txs, "解析出 0 个事务")
        got = probe.input_availability([{"transactions": txs}])
        self.assertGreater(got["scheme"], 0,
                           f"scheme 应 >0，实得 {got['scheme']}（疑似又读了不存在的字段）")

    def test_missing_scheme_attribute_fails_loudly(self):
        """loader 接口变了（没有 scheme）时必须返回错误，而不是静默全 None。"""
        import types
        from src import loader as real_loader

        class _NoScheme:
            exchange = types.SimpleNamespace(transactions=[])

        origin = real_loader.load_exchange
        real_loader.load_exchange = lambda _p: _NoScheme()
        try:
            txs, err = probe.load_transactions(PROJECT_ROOT / "data" / "real" / "curl_baidu.curl")
        finally:
            real_loader.load_exchange = origin
        self.assertEqual(txs, [])
        self.assertIn("scheme", err, f"错误说明里应点名 scheme，实得：{err!r}")
