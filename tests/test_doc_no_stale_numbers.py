"""第六批守卫：文档里不许出现"会腐的具体数字"。

## 为什么

第六批（VIBEC-1 / HERMES-04）修的都是「文档写死了会变的数」：
- `docs/使用手册.md` 曾写「25 份报文共 190 条信号：11 条要立刻处理…17 条可忽略」
  → 五档全过期；两和都是 190，**加法自检抓不到**。
- `README.md` 曾写「九项门禁」「门禁 9 项（python tools/check_all.py）」
  → 无 flag 实为 12 项，「10」是 `--skip-slow` 的档位。

只把那几处改对，等于**把下一次漂移推迟到下一次改动**。本守卫按形态判：
出现"五档数字"或"单一门禁项数绑给某个命令"即红。

## 判据（形态，不列清单）

1. `docs/*.md` 与 `README.md` 中不得出现 `N 条要立刻处理 / N 条尽快修 / N 条可选加固 /
   N 条加固建议 / N 条可忽略`——结论句必须由工具生成，文档只给命令。
2. 不得出现「九项门禁」这类把单一项数当常量的表述。
3. 不得出现 `门禁 **N 项**（`python tools/check_all.py`）` 这种"项数 + 无 flag 命令"的绑定。

## 反向锚

`test_checker_catches_*` 用**运行时拼出来**的旧字样证明扫描器真能命中；
`test_checker_ignores_*` 证明它不误伤现行写法（如「分四档，项数按档位不同」）。
两条同时成立才算判据有效。
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# 全部拼接构造：本文件源码里不出现被禁字样，运行时才成形
_FIVE_TIERS = ("条要立" + "刻处理", "条尽" + "快修", "条可选" + "加固",
               "条加固" + "建议", "条可忽" + "略")
_NINE_GATE = "九" + "项门禁"
_ONE_VALUE_BINDING = re.compile(r"门禁\s*\*\*\s*\d+\s*项\s*\*\*\s*（\s*`python tools/check_all\.py`\s*）")

# 射程 = 「对外指导性文档」白名单。
#
# 为什么用白名单而不是"扫全部文档 + 豁免清单"：
#   结项/裁决/复盘/基线 这些文档里的五位数字**本来就是历史事实**
#   （例如 `3.0-B-结项.md` 记的是当时的 13/108/25/27/17）。它们不该被改，
#   也不该被"豁免"——豁免清单一长，就等于用配置把守卫关掉。
#   所以射程直接限定为「教用户怎么用、给他看什么」的三份文档。
#
# 新增对外文档时，把文件加进这里；这是显式动作，diff 里看得见。
WHITELIST = (
    ROOT / "README.md",
    ROOT / "docs" / "使用手册.md",
    ROOT / "docs" / "给非技术读者看的说明.md",
)


def scan_text(text):
    """返回命中的问题列表；空列表 = 通过。"""
    problems = []
    for i, line in enumerate(text.splitlines(), 1):
        # 判据 1：五档数字（数字 + 紧随的五种措辞）
        for phrase in _FIVE_TIERS:
            if re.search(r"\d+\s*" + re.escape(phrase), line):
                problems.append((i, f"五档数字：{phrase}", line.strip()[:80]))
                break
        # 判据 2：单一项数当常量
        if _NINE_GATE in line:
            problems.append((i, "门禁项数当常量", line.strip()[:80]))
        # 判据 3：项数 + 无 flag 命令绑定
        if _ONE_VALUE_BINDING.search(line):
            problems.append((i, "项数绑给无 flag 命令", line.strip()[:80]))
    return problems


class TestDocsHaveNoStaleNumbers(unittest.TestCase):
    def test_no_stale_numbers_in_docs(self):
        """现行文档必须干净：无五档数字、无写死门禁项数。"""
        offenders = []
        for path in WHITELIST:
            if not path.exists():
                continue
            for line_no, why, snippet in scan_text(path.read_text(encoding="utf-8", errors="replace")):
                offenders.append(f"{path.name}:{line_no} [{why}] {snippet}")
        self.assertEqual(offenders, [], "文档里出现会腐的具体数字：\n" + "\n".join(offenders))

    # ---------------- 反向锚 ----------------
    def test_checker_catches_five_tier_numbers(self):
        """反向锚①：拼出来的旧结论句必须被抓到。"""
        fake = "25 份报文共 190 条信号：" + "11 " + _FIVE_TIERS[0] + "、79 条尽快修。"
        problems = scan_text(fake)
        self.assertTrue(problems, "扫描器没抓到五档数字——这条守卫是假的")

    def test_checker_catches_nine_gate_constant(self):
        """反向锚②：拼出来的「九项门禁」必须被抓到。"""
        problems = scan_text("# 改完代码先跑这个（" + _NINE_GATE + "，一条命令）")
        self.assertTrue(problems, "扫描器没抓到写死项数——这条守卫是假的")

    def test_checker_catches_item_count_bound_to_plain_command(self):
        """反向锚③：把项数与无 flag 命令绑死必须被抓到。"""
        fake = "- 门禁 **9 项**（`python tools/check_all.py`），产物必须在干净树上生成"
        problems = scan_text(fake)
        self.assertTrue(problems, "扫描器没抓到'项数绑给无 flag 命令'——这条守卫是假的")

    def test_checker_ignores_current_wording(self):
        """反向锚④：现行正确写法不得误伤（否则守卫会逼着人写回旧样式）。"""
        ok = [
            "- 门禁（`python tools/check_all.py`）**分四档，项数按档位不同，一律以命令输出为准**："
            "无 flag **12 项** ｜ `--skip-tests` **11 项**",
            "那句话（`N 份报文共 M 条信号：…`）由工具生成，本文不复制具体数字。",
            "- **34 条规则**：响应头 22 / Cookie 8 / 请求侧 4。",
        ]
        for line in ok:
            self.assertEqual(scan_text(line), [], f"误伤现行写法：{line}")


    def test_whitelist_files_exist(self):
        """白名单里的文件必须真实存在：改名后守卫不能静默变成"什么都不扫"。"""
        missing = [str(p.relative_to(ROOT)) for p in WHITELIST if not p.exists()]
        self.assertEqual(missing, [], "白名单里的文件不存在——守卫会静默失效")
        self.assertGreaterEqual(len(WHITELIST), 3, "白名单不该缩到家都不认识")


if __name__ == "__main__":
    unittest.main()
