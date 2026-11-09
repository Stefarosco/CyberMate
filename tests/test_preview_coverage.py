"""`tools/preview_real_capture.py` 的语料覆盖面自检。

## 为什么要有这一件

预览文档是对外看的「真实站点抓包全景」。第一版只 `glob("*.raw")`，于是：

```
预览显示   文件 488 ｜ 可解析 488 ｜ 失败 0
实际语料   文件 502（488 .raw + 9 .curl + 5 .har）
```

少掉的 14 份恰好是**带 scheme 的那批**（`.curl` 的绝对 URI、`.har` 的 URL 字段）——
它们一消失，预览看起来"全绿"，但 scheme 可判率会从 14 掉到 0，谁看谁误判。

同一个函数还有第二个坑：方法/状态码靠扫文本首行取。`.curl` 的起始行带 `> ` 前缀、
`.har` 是 JSON，两者都扫不到 ⇒ 会出现"有文件、无方法、无状态"的行。

## 反向锚

把 `CAPTURE_SUFFIXES` 改回只留 `(".raw",)`，`test_counts_match_corpus` 立刻红；
把方法/状态改回只扫文本，`test_curl_and_har_have_method_and_status` 红。
"""

import importlib.util
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "preview_real_capture", PROJECT_ROOT / "tools" / "preview_real_capture.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


preview = _load()

# 测试自己的期望后缀名单（故意与实现解耦，见 _corpus_counts 的注释）
TEST_SUFFIXES = (".raw", ".curl", ".har")


def _corpus_counts():
    """按后缀数一遍真实语料（排除 manifest.jsonl / .gitattributes / README）。

    ⚠ 这里**故意用测试自己的后缀名单**，不复用 `preview.CAPTURE_SUFFIXES`：
    复用同一个常量时，把常量改错了两边会同时变，测试永远是绿的（自证）。
    反向锚实测：早先版本复用常量，后缀回退后本条**不红**，只有 test_suffix_set 红。
    """
    counts = {"all": 0}
    for d in sorted((PROJECT_ROOT / "data").glob("real*")):
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_file() and f.suffix.lower() in TEST_SUFFIXES:
                counts["all"] += 1
                counts[f.suffix.lower()] = counts.get(f.suffix.lower(), 0) + 1
    return counts


class TestPreviewCoversWholeCorpus(unittest.TestCase):

    def test_suffix_set_covers_every_capture_format(self):
        for suffix in (".raw", ".curl", ".har"):
            with self.subTest(suffix=suffix):
                self.assertIn(suffix, preview.CAPTURE_SUFFIXES)

    def test_counts_match_corpus(self):
        """预览收集到的份数必须等于语料里抓包文件的总数（不是只有 .raw 的数）。"""
        dirs = [str(p) for p in sorted((PROJECT_ROOT / "data").glob("real*")) if p.is_dir()]
        if not dirs:
            self.skipTest("语料目录不在，跳过（不当作通过）")
        want = _corpus_counts()["all"]
        rows = preview.collect(dirs)
        self.assertEqual(len(rows), want,
                         f"预览 {len(rows)} 份 ≠ 语料 {want} 份（差额多半是后缀白名单漏了）")

    def test_curl_and_har_have_method_and_status(self):
        """`.curl` / `.har` 必须也能取到方法与状态码——按文本首行扫是取不到的。"""
        rows = preview.collect([str(PROJECT_ROOT / "data" / "real")])
        rich = [r for r in rows if r["file"].endswith((".curl", ".har"))]
        if not rich:
            self.skipTest("data/real 下没有 .curl/.har，跳过")
        for r in rich:
            with self.subTest(file=r["file"]):
                self.assertEqual(r["error"], "", r["error"])
                self.assertTrue(r["method"], f"{r['file']} 方法为空")
                self.assertTrue(r["status"], f"{r['file']} 状态码为空")

    def test_raw_rows_still_parsed(self):
        """反方向：加了后缀不等于放宽判据，`.raw` 份数不能被别的格式顶掉。"""
        target = PROJECT_ROOT / "data" / "real"
        rows = preview.collect([str(target)])
        raw_got = len([r for r in rows if r["file"].endswith(".raw")])
        raw_want = len([f for f in target.iterdir()
                        if f.is_file() and f.suffix.lower() == ".raw"])
        self.assertEqual(raw_got, raw_want,
                         f"data/real 的 .raw 份数 {raw_got} ≠ 盘上 {raw_want}")


if __name__ == "__main__":
    unittest.main()
