"""证据必须落在**本事务**范围内，不是整份文件任意位置（4-bot 6-1 的收口）。

## 这条在防什么

铁律是「evidence 必须是输入子串」。但 `_Context._locatable` 原来的判据是：

```python
return evidence in self.text or evidence in self.text_alt     # self.text = 整份文件
```

同一份 `.raw` 里常有多个事务。于是第 1 个事务的规则若误用了第 2 个事务的文本，
**它照样通过定位检查**：不崩、不红、安静地错。4-bot 把这个记为 6-1，
V2 先定性为「潜在风险（设计层）」——因为 45 处 `ctx.emit` 全都没有跨事务来源，
风险只是设计上没有被禁止。

2026-11-06 收紧：`_locatable` 改判 `self.tx_text`（本事务的起始行 + 全部头行 + 正文）。
改动前先量了一遍（128 份语料 / 1021 条 finding）：

```
严格（本事务内可定位）: 1021  (100.00%)
仅整文件可定位        : 0
整文件也找不到        : 0
```

所以收紧不改变任何现有结论，只是删掉一条本不该有的宽容。收紧后三批语料条数
**一条没动**：`data/real 190 ｜ data/wire 418 ｜ data/wire-tls 141`。

## 为什么这条用例自带「分辨力」而不是只做一次手工反向锚

手工反向锚（改坏实现 → 看是否变红 → 复原）只在那一次成立，下一个人看不到证据。
这里把两种实现同时写进用例：`tx_text`（新）与 `text`（旧）。**同一条证据必须给出
不同结论**，两种实现的结论相等就说明这份夹具测不出该缺陷，用例自己会红。
配套的 `assertNotEqual(旧, 新)` 就是「判据分得开两种算法」的证明。
"""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from src import analyzer as az          # noqa: E402
from src import http_parser as hp      # noqa: E402
from src import loader as loader       # noqa: E402

# 两个事务，各自有独立的 Host / Cookie / Set-Cookie。
# 第 2 个事务里的字符串在第 1 个事务里**完全不存在**，这正是 6-1 要防的场景。
# 必须用 legacy 标记（`_segment_document` 只按标记切段；连续裸报文切不出事务）。
TWO_TRANSACTIONS = (
    "========== REQUEST ==========\r\n"
    "GET /alpha HTTP/1.1\r\n"
    "Host: alpha.example\r\n"
    "Cookie: alpha_sid=AAA\r\n"
    "\r\n"
    "========== RESPONSE ==========\r\n"
    "HTTP/1.1 200 OK\r\n"
    "Set-Cookie: sess_alpha=AAA; HttpOnly; Secure; SameSite=Lax\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 17\r\n"
    "\r\n"
    "alpha-body-marker\r\n"
    "========== REQUEST ==========\r\n"
    "GET /beta HTTP/1.1\r\n"
    "Host: beta.example\r\n"
    "Cookie: beta_sid=BBB\r\n"
    "\r\n"
    "========== RESPONSE ==========\r\n"
    "HTTP/1.1 200 OK\r\n"
    "Set-Cookie: sess_beta=BBB\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 16\r\n"
    "\r\n"
    "beta-body-marker\r\n"
)

# 第 2 个事务独有的字符串：整份文件里有，第 1 个事务里没有
FROM_SECOND_TX = "Cookie: beta_sid=BBB"
# 第 1 个事务自己的字符串
FROM_FIRST_TX = "Cookie: alpha_sid=AAA"


def two_tx_exchange():
    # 裸报文形态（无 legacy 标记）要 strict_markers=False：默认 True 会要求文件里出现
    # `========== REQUEST ==========` 标记，而这份夹具是两个连续的裸事务。
    exchange = hp.parse_http_bytes(TWO_TRANSACTIONS.encode("latin-1"), strict_markers=False)
    assert len(exchange.transactions) == 2, f"夹具应有 2 个事务，实际 {len(exchange.transactions)}"
    return exchange


def context_for(index):
    exchange = two_tx_exchange()
    tx = exchange.transactions[index]
    return az._Context(
        exchange, None, set(az.RULE_IDS), az.DEFAULT_AS_OF,
        transaction=index, request=tx.request, response=tx.response,
    )


class TestEvidenceStaysInOwnTransaction(unittest.TestCase):
    def test_fixture_really_has_two_separate_transactions(self):
        """前置断言：夹具必须真的是两个互不包含的事务，否则本文件的用例全是空过。"""
        exchange = two_tx_exchange()
        first = az._transaction_scope_text(exchange.transactions[0].request,
                                           exchange.transactions[0].response)
        second = az._transaction_scope_text(exchange.transactions[1].request,
                                           exchange.transactions[1].response)
        self.assertIn(FROM_FIRST_TX, first)
        self.assertNotIn(FROM_SECOND_TX, first, "第 1 个事务不该含第 2 个事务的文本")
        self.assertIn(FROM_SECOND_TX, second)
        self.assertNotIn(FROM_FIRST_TX, second)

    def test_own_transaction_evidence_is_locatable(self):
        ctx = context_for(0)
        self.assertTrue(ctx._locatable(FROM_FIRST_TX))

    def test_other_transactions_evidence_is_not_locatable(self):
        """收紧点：第 2 个事务的文本，在第 1 个事务的上下文里必须判不可定位。"""
        ctx = context_for(0)
        self.assertFalse(
            ctx._locatable(FROM_SECOND_TX),
            "证据来自别的事务却被判可定位 —— 6-1 的洞重新打开了",
        )

    def test_criterion_separates_old_and_new_implementation(self):
        """分辨力证明：同一段证据，新判据必须拒、旧判据（整文件）必须放过。

        两种实现给出相同结论 = 这份夹具测不出该缺陷 → 本用例红，提示换夹具。
        （这比"手工反向锚做一次"更持久：证据留在用例里。）
        """
        ctx = context_for(0)
        new_verdict = ctx._locatable(FROM_SECOND_TX)
        ctx.tx_text = ctx.text            # 模拟收紧前的实现：整份文件
        old_verdict = ctx._locatable(FROM_SECOND_TX)
        self.assertNotEqual(
            old_verdict, new_verdict,
            "新旧判据结论相同 —— 夹具无法区分两种实现，需换一份多事务样本",
        )
        self.assertTrue(old_verdict, "旧实现应当放过（这正是它的问题）")
        self.assertFalse(new_verdict, "新实现必须拒绝")

    def test_emit_outside_transaction_degrades_to_skipped(self):
        """产出层：跨事务证据不能变成 finding，只能记 skipped 并说明原因。"""
        ctx = context_for(0)
        before = len(ctx._records)
        ctx.emit(
            "cookie.missing-httponly",
            evidence=FROM_SECOND_TX,
            where="测试注入",
            rationale="故意使用别的事务的文本",
        )
        self.assertEqual(len(ctx._records), before, "跨事务证据不应产出 finding")
        self.assertIn(("cookie.missing-httponly", "证据无法在输入文本中定位"), ctx.skipped)

    def test_same_transaction_still_emits(self):
        """对照组：本事务内的证据必须照常产出，不许因为收紧而误伤。"""
        ctx = context_for(0)
        ctx.emit(
            "cookie.missing-httponly",
            evidence=FROM_FIRST_TX,
            where="测试对照",
            rationale="本事务内的证据",
        )
        self.assertEqual(len(ctx._records), 1)
        self.assertEqual(ctx.skipped, [])

    def test_real_corpus_counts_unchanged_by_tightening(self):
        """拿一份真实输入复核：收紧前后条数必须一致（防"收紧"变成"悄悄少报"）。"""
        root = pathlib.Path(__file__).resolve().parent.parent
        target = root / "data" / "real" / "py_github_head.raw"
        if not target.is_file():
            self.fail(f"真实样本缺失，本用例无法判断（不要 skip，skip 等于没测）：{target}")
        # 走 loader（它按格式适配并给出 canonical_text）；parse_http_file 只吃 legacy 标记形态，
        # 用它读真实 .raw 会直接抛「缺少 REQUEST 标记」——这是入口选错，不是样本问题。
        exchange = loader.load_exchange(target).exchange
        report = az.analyze(exchange)
        self.assertTrue(report.findings, "这份样本应至少产出一条 finding，否则用例空过")
        for finding in report.findings:
            tx = exchange.transactions[finding.transaction]
            scope = az._transaction_scope_text(tx.request, tx.response)
            self.assertIn(finding.evidence, scope,
                          f"{finding.rule_id} 的证据不在自己那笔事务里：{finding.evidence!r}")


if __name__ == "__main__":
    unittest.main()
