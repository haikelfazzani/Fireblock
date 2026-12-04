"""Tests for IP, CIDR, domain, URL validation, safety filters, and collapsing."""

import ipaddress
import unittest

from fireblock.validators import (
    classify_target,
    collapse_networks,
    extract_from_url,
    is_allowlisted,
    parse_adblock_or_hosts_line,
    parse_domain,
    parse_ip,
    parse_network,
)


class ValidatorTests(unittest.TestCase):
    def test_parse_ip_public_and_port_stripping(self) -> None:
        self.assertEqual(str(parse_ip("45.155.205.233")), "45.155.205.233")
        self.assertEqual(str(parse_ip("45.155.205.233:4444")), "45.155.205.233")
        self.assertEqual(str(parse_ip("[2a01:4f8:c17:b8f::2]:8443")), "2a01:4f8:c17:b8f::2")

    def test_rejects_private_loopback_reserved_ips(self) -> None:
        for bad in ("127.0.0.1", "10.0.0.5", "172.16.10.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "::1", "fe80::1", "2001:db8::1"):
            self.assertIsNone(parse_ip(bad), f"Expected {bad} to be rejected")

    def test_rejects_broad_or_private_cidrs(self) -> None:
        self.assertIsNotNone(parse_network("185.220.101.0/24"))
        self.assertIsNone(parse_network("192.168.0.0/16"))
        self.assertIsNone(parse_network("10.0.0.0/8"))
        self.assertIsNone(parse_network("0.0.0.0/0"))
        self.assertIsNone(parse_network("128.0.0.0/1"))

    def test_domain_and_url_extraction(self) -> None:
        self.assertEqual(parse_domain("Phishing-Login.Example.COM."), "phishing-login.example.com")
        self.assertIsNone(parse_domain("1.2.3.4"))
        self.assertIsNone(parse_domain("localhost"))
        self.assertEqual(extract_from_url("https://bad-phish.example/login?a=1"), ("domain", "bad-phish.example"))
        self.assertEqual(extract_from_url("http://45.155.205.233:8080/payload.exe"), ("ip", "45.155.205.233"))
        self.assertEqual(parse_adblock_or_hosts_line("0.0.0.0 malware.example # comment"), "malware.example")
        self.assertEqual(parse_adblock_or_hosts_line("||phish.example^"), "phish.example")

    def test_collapse_networks_removes_redundant_ips(self) -> None:
        v4_ips = [ipaddress.IPv4Address("45.155.205.10"), ipaddress.IPv4Address("8.8.4.4")]
        v4_nets = [ipaddress.IPv4Network("45.155.205.0/25"), ipaddress.IPv4Network("45.155.205.128/25")]
        ips_v4, ips_v6, cidrs_v4, cidrs_v6 = collapse_networks(v4_ips, v4_nets, [], [])
        self.assertEqual(cidrs_v4, ["45.155.205.0/24"])
        self.assertEqual(ips_v4, ["8.8.4.4"])
        self.assertEqual(ips_v6, [])
        self.assertEqual(cidrs_v6, [])

    def test_allowlist_matching(self) -> None:
        allow_ips = {"1.1.1.1", "198.51.100.0/24"}
        allow_domains = {"github.com"}
        self.assertTrue(is_allowlisted("1.1.1.1", "ip", allow_ips, allow_domains))
        self.assertTrue(is_allowlisted("198.51.100.42", "ip", allow_ips, allow_domains))
        self.assertFalse(is_allowlisted("45.155.205.1", "ip", allow_ips, allow_domains))
        self.assertTrue(is_allowlisted("raw.github.com", "domain", allow_ips, allow_domains))
        self.assertFalse(is_allowlisted("notgithub.com", "domain", allow_ips, allow_domains))

    def test_classify_target(self) -> None:
        self.assertEqual(classify_target("45.155.205.233"), "ip")
        self.assertEqual(classify_target("45.155.205.0/24"), "cidr")
        self.assertEqual(classify_target("evil.example"), "domain")
        self.assertEqual(classify_target("not valid!"), "unknown")


if __name__ == "__main__":
    unittest.main()
