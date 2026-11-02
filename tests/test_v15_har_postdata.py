"""HAR 的 postData：声明了正文就必须能被判到，且判定只认结构化字段。

两类问题：
1. 4 BOT 实测：HAR 把请求正文放在 `postData` 里，不参与定界 → `body_kind` 恒为 NONE
   → `request.get-with-body` 在 HAR 上**永远不报**，是漏报；
2. V2 复核：我上一版把"数组被忽略"挂在 notes 的中文文案上（嗅探 `已忽略`），
   把文案改成 `已丢弃`（语义不变）就能让两条用例变红 —— 判据挂在文案上就是设计错误。

所以这里钉三件：
- postData 三态：有 text / 有非空 params → hit；声明了但两者都空 → skipped（不是 clean）；
- 判定不许依赖文案：`har_ignored` 只能来自结构化事实；
- Burp 回归：`data/formats/burp_*.xml` 上不许因为这次改动凭空冒出"GET 带正文"。
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def har(post_data, *, method="GET", url="https://a.test/search"):
    request = {"method": method, "url": url, "httpVersion": "HTTP/2.0",
               "headers": [{"name": "Host", "value": "a.test"}], "queryString": []}
    if post_data is not None:
        request["postData"] = post_data
    return {"log": {"version": "1.2", "entries": [{
        "request": request,
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/2.0",
                     "headers": [{"name": "Content-Type", "value": "text/html"}],
                     "content": {"size": 0, "text": ""}},
    }]}}


def run(payload, *extra):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "s.har"
        path.write_text(json.dumps(payload), encoding="utf-8")
        proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                               "--no-timestamp", *extra],
                              cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-400:]
    return json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]


def hits(payload, rule="request.get-with-body"):
    return [f for f in run(payload)["findings"] if f["rule_id"] == rule]


class TestHarPostData(unittest.TestCase):

    def test_params_only_is_a_hit(self):
        payload = har({"mimeType": "application/x-www-form-urlencoded",
                       "params": [{"name": "q", "value": "x"}]})
        got = hits(payload)
        self.assertEqual(len(got), 1, f"params-only 的 GET 正文必须报，实际 {len(got)} 条")
        self.assertEqual(got[0]["evidence"], "GET /search HTTP/2.0",
                         "HAR 里没有可定界的原始正文，证据应取重建的请求行")

    def test_text_body_is_a_hit(self):
        payload = har({"mimeType": "application/json", "text": '{"q":"x"}'})
        self.assertEqual(len(hits(payload)), 1, "postData.text 非空必须报")

    def test_declared_but_empty_is_skipped_not_clean(self):
        payload = har({"mimeType": "application/json", "text": "   ", "params": []})
        coverage = run(payload)["inputs"][0]["coverage"]
        self.assertEqual(coverage.get("request.get-with-body"), "skipped",
                         "声明了正文但抓包里是空的 → 判不了，不能记 clean")

    def test_no_post_data_stays_clean(self):
        payload = har(None)
        coverage = run(payload)["inputs"][0]["coverage"]
        self.assertEqual(coverage.get("request.get-with-body"), "clean",
                         "没有 postData 的 GET 本来就是正常的，应记 clean")
        self.assertEqual(hits(payload), [])

    def test_burp_xml_does_not_gain_fake_hits(self):
        for name in ("burp_plain.xml", "burp_empty_response.xml"):
            path = PROJECT_ROOT / "data" / "formats" / name
            proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                                   "--no-timestamp"],
                                  cwd=str(PROJECT_ROOT), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
            payload = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]
            bad = [f for f in payload["findings"] if f["rule_id"] == "request.get-with-body"]
            self.assertEqual(bad, [], f"{name} 上凭空出现了「GET 带正文」：{bad}")


class TestFlagsAreNotTextSniffed(unittest.TestCase):
    """判定不许依赖中文文案：那次变异改「已忽略」→「已丢弃」就红了。"""

    def test_har_flags_come_only_from_structured_facts(self):
        source = (PROJECT_ROOT / "src" / "loader.py").read_text(encoding="utf-8")
        assignments = [line.strip() for line in source.splitlines()
                       if "har_ignored" in line and "=" in line and "getattr" not in line]
        self.assertTrue(assignments, "loader 里找不到 har_ignored 的赋值，守卫失效")
        for line in assignments:
            self.assertIn("har_facts", line,
                          f"har_ignored 只能来自结构化事实，这一行不是：{line}")

    def test_note_wording_change_does_not_change_verdicts(self):
        """把文案换成同义词，判定结果必须一模一样。

        **在临时拷贝里做**，不改工作树：这个用例第一版直接改 `src/loader.py` 里的字符串，
        两个测试进程同时跑时互相踩，把仓库里两行文案留成了改过的状态（实测发生）。
        任何"验证性改写"都不许落在被别人共用的工作树上。
        """
        import shutil

        payload = har({"mimeType": "application/json", "text": "{}"})
        before = run(payload)["inputs"][0]["coverage"]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            shutil.copytree(PROJECT_ROOT / "src", root / "src")
            shutil.copytree(PROJECT_ROOT / "data", root / "data",
                            ignore=shutil.ignore_patterns("reports"))
            target = root / "src" / "loader.py"
            original = target.read_text(encoding="utf-8")
            mutated = original.replace("已忽略", "已丢弃")
            self.assertNotEqual(mutated, original, "没找到可替换的文案，守卫失效")
            target.write_text(mutated, encoding="utf-8")

            path = root / "s.har"
            path.write_text(json.dumps(payload), encoding="utf-8")
            proc = subprocess.run([sys.executable, "-m", "src.report", str(path), "--format", "json",
                                   "--no-timestamp"], cwd=str(root), capture_output=True, text=True,
                                  env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        after = json.JSONDecoder().raw_decode(proc.stdout[proc.stdout.find("{"):])[0]["inputs"][0]["coverage"]
        self.assertEqual(before, after, "改文案竟然改了判定——又挂回文案上了")


if __name__ == "__main__":
    unittest.main()
