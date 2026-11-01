"""主机归一化与对账主机口径（3.1-Z.1）。

为什么单独一个文件：这条判据的失败方式是**静默的**——两个不同服务被归一化成同一个主机后，
对账会给出 `verified=true`，报告看起来完全正常。只有专门断言才抓得住，所以给它独立的用例。

对应裁决：`docs/3.1-Z.1-裁决.md` §三（Z1–Z4）与 §七（端口必须保留）。
"""

import unittest

from src.ingest import host_from_uri, normalize_host


class TestNormalizeHost(unittest.TestCase):
    """归一化的四个不变量。"""

    def test_same_side_aliases_match(self):
        """**同一视角**下的回环别名可以合并（用户写 localhost 还是 127.0.0.1 是同一台）。"""
        self.assertEqual(normalize_host("localhost:18080"),
                         normalize_host("127.0.0.1:18080"))
        self.assertEqual(normalize_host("127.0.0.1:18080"), "loopback:18080")

    def test_cross_viewpoint_aliases_never_merge(self):
        """4 BOT：容器里的 127.0.0.1 是容器自己，host.docker.internal 是宿主机服务。

        同端口、不同服务——合并会产出 verified=true 的假互证。
        """
        self.assertNotEqual(normalize_host("127.0.0.1:18080"),
                            normalize_host("host.docker.internal:18080"),
                            "跨视角别名同端口也不能合并")
        self.assertEqual(normalize_host("host.docker.internal:18080"), "docker-host:18080")

    def test_different_ports_never_merge(self):
        """端口是区分同主机两台服务的唯一依据——抹掉它就是把两个站并成一个。"""
        self.assertNotEqual(normalize_host("127.0.0.1:18080"),
                            normalize_host("127.0.0.1:18443"),
                            "cm-srv:18080 与 cm-tls:18443 是两台服务，不许归一成同一主机")

    def test_non_loopback_is_exact(self):
        """非回环主机一律精确比对，不做任何放宽。"""
        self.assertEqual(normalize_host("www.BaiDu.com"), "www.baidu.com")
        self.assertNotEqual(normalize_host("a.example.com"), normalize_host("b.example.com"))

    def test_ipv6_and_empty(self):
        self.assertEqual(normalize_host("[::1]:8080"), "loopback:8080")
        self.assertEqual(normalize_host(""), "")
        self.assertEqual(normalize_host("   "), "")

    def test_uri_keeps_port(self):
        self.assertEqual(host_from_uri("http://host.docker.internal:18080/cookie-session"),
                         "docker-host:18080")
        self.assertEqual(host_from_uri("https://www.baidu.com/"), "www.baidu.com")


class TestHostScopedReconciliation(unittest.TestCase):
    """对账只认「同一主机（含端口）+ 同一规则」。"""

    def test_same_rule_on_another_host_is_not_verified(self):
        """不同主机的同 rule_id 不是互证——这是本判据存在的理由。"""
        entry_host = host_from_uri("http://127.0.0.1:18443/hsts-zero")
        our_hosts = {"loopback:18080"}
        self.assertNotIn(entry_host, our_hosts,
                         "别的主机上有同一规则，不代表我们复核了这一条")

    def test_missing_host_yields_empty(self):
        """拿不到主机就是空串——调用方据此走 `our-inputs-do-not-cover-this-host`。"""
        self.assertEqual(host_from_uri(""), "")
        self.assertEqual(host_from_uri("not-a-uri"), "not-a-uri")


if __name__ == "__main__":
    unittest.main()
