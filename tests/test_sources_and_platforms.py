"""Tests for feed parsers, VirusTotal/AbuseIPDB/OTX/ThreatFox/PhishStats/Shodan, and aggregation."""

import json
import ssl
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

from fireblock.aggregator import aggregate_threats, load_saved_indicators, write_aggregation_outputs
from fireblock.config import load_config
from fireblock.http_client import http_request
from fireblock.models import AggregationReport, FeedSource
from fireblock.platforms_intel import check_target_across_platforms
from fireblock.sources import BUILTIN_FEEDS, parse_feed_payload


class FeedAndPlatformTests(unittest.TestCase):
    def test_parse_ipsum_respects_min_score_and_private_filter(self) -> None:
        src = FeedSource("ipsum", "https://example.test", "suspicious", "ip", "ipsum", "test")
        payload = "\n".join(
            [
                "# comment",
                "45.155.205.233\t5",
                "198.51.100.9\t1",
                "192.168.1.10\t9",
            ]
        )
        res = parse_feed_payload(src, payload, ipsum_min_score=2)
        self.assertEqual([r.value for r in res], ["45.155.205.233"])

    def test_parse_spamhaus_json_and_phishstats_json(self) -> None:
        sh_src = FeedSource("spamhaus_drop_v6", "https://example.test", "malware", "cidr", "spamhaus_json", "test")
        sh_payload = json.dumps({"cidr": "2a01:4f8:c17::/48", "sblid": "SBL123"}) + "\n"
        sh_res = parse_feed_payload(sh_src, sh_payload)
        self.assertEqual([r.value for r in sh_res], ["2a01:4f8:c17::/48"])

        ps_src = FeedSource("phishstats_recent", "https://example.test", "phishing", "mixed", "phishstats_json", "test")
        ps_payload = json.dumps(
            [
                {
                    "ip": "104.21.45.160",
                    "url": "https://fake-login.example/auth",
                    "host": "fake-login.example",
                    "score": 8.5,
                }
            ]
        )
        ps_res = parse_feed_payload(ps_src, ps_payload)
        vals = {(r.kind, r.value, r.category) for r in ps_res}
        self.assertIn(("ip", "104.21.45.160", "phishing"), vals)
        self.assertIn(("domain", "fake-login.example", "phishing"), vals)

    def test_parse_openphish_urls_extracts_ip_and_domain(self) -> None:
        src = FeedSource("openphish", "https://example.test", "phishing", "mixed", "urls_to_indicators", "test")
        payload = "https://phish-site.example/login\nhttp://45.155.205.12/steal\n"
        res = parse_feed_payload(src, payload)
        self.assertEqual({(r.kind, r.value) for r in res}, {("domain", "phish-site.example"), ("ip", "45.155.205.12")})

    def test_check_target_across_platforms_with_mocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(root_dir=Path(tmp))
            cfg.virustotal_api_key = "vt-test-key"
            cfg.abuseipdb_api_key = "ab-test-key"
            cfg.otx_api_key = "otx-test-key"
            cfg.vt_rate_limit_per_min = 0

            def fake_fetch_json(url, method="GET", headers=None, payload=None, timeout=25, retries=2):
                if "virustotal.com" in url:
                    return {
                        "data": {
                            "attributes": {
                                "country": "NL",
                                "as_owner": "BadHost",
                                "reputation": -50,
                                "last_analysis_stats": {"malicious": 12, "suspicious": 2, "harmless": 40, "undetected": 10},
                                "tags": ["botnet"],
                            }
                        }
                    }
                if "abuseipdb.com" in url:
                    return {"data": {"abuseConfidenceScore": 95, "totalReports": 40, "countryCode": "NL", "isp": "BadHost"}}
                if "otx.alienvault.com" in url:
                    return {"pulse_info": {"count": 4, "pulses": [{"tags": ["malware", "c2"]}]}, "country_code": "NL"}
                if "phishstats.info" in url:
                    return [{"score": 7.5, "countrycode": "NL", "isp": "BadHost"}]
                if "internetdb.shodan.io" in url:
                    return {"ports": [22, 4444], "vulns": ["CVE-2024-0001"], "tags": ["compromised"], "hostnames": []}
                return {}

            with patch("fireblock.platforms_intel.fetch_json", side_effect=fake_fetch_json):
                res = check_target_across_platforms("45.155.205.233", cfg, local_matches=["feodo_tracker"])

            self.assertEqual(res.overall_verdict, "malicious")
            platforms = {p.platform: p for p in res.platform_verdicts}
            self.assertEqual(platforms["virustotal"].verdict, "malicious")
            self.assertEqual(platforms["virustotal"].malicious_count, 12)
            self.assertEqual(platforms["abuseipdb"].verdict, "malicious")
            self.assertEqual(platforms["alienvault_otx"].verdict, "malicious")
            self.assertEqual(platforms["phishstats"].verdict, "malicious")
            self.assertEqual(platforms["shodan_internetdb"].verdict, "suspicious")

    def test_aggregate_threats_filters_allowlist_and_saves_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "allowlist.txt").write_text("1.1.1.1\nsafe.example\n", encoding="utf-8")
            cfg = load_config(root_dir=root)

            def fake_fetch_text(url, headers=None, timeout=25, retries=2):
                if "ipsum" in url:
                    return "1.1.1.1\t5\n45.155.205.233\t4\n192.168.1.5\t9\n"
                if "openphish" in url:
                    return "https://safe.example/ok\nhttps://evil-phish.example/login\n"
                return ""

            with patch("fireblock.aggregator.fetch_text", side_effect=fake_fetch_text):
                report = aggregate_threats(
                    cfg,
                    source_names={"ipsum", "openphish"},
                    include_platforms=False,
                    save_outputs=True,
                )

            self.assertEqual(report.ips_v4, ["45.155.205.233"])
            self.assertEqual(report.domains, ["evil-phish.example"])
            self.assertTrue((cfg.data_dir / "blocked_ips_v4.txt").is_file())
            self.assertTrue((cfg.data_dir / "blocked_domains.txt").is_file())
            self.assertTrue((cfg.data_dir / "report.json").is_file())

    def test_haikel_feeds_are_removed_and_never_loaded(self) -> None:
        names = {feed.name for feed in BUILTIN_FEEDS}
        self.assertNotIn("haikel_domains", names)
        self.assertNotIn("haikel_ip_ranges", names)
        self.assertFalse(any("haikel" in feed.name.lower() or "haikelfazzani" in feed.url.lower() for feed in BUILTIN_FEEDS))

        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(root_dir=Path(tmp))
            cfg.custom_feeds = [
                {"name": "haikel_domains", "url": "https://gitlab.com/haikelfazzani/blocklist/-/raw/master/hosts/_domains.txt"}
            ]
            with patch("fireblock.aggregator.fetch_text") as fetch_mock:
                agg = aggregate_threats(cfg, source_names={"haikel_domains"}, include_platforms=False, save_outputs=False)
            fetch_mock.assert_not_called()
            self.assertEqual(agg.domains, [])

            stale = AggregationReport(
                ips_v4=["45.155.205.233"],
                domains=["kept.example", "only-haikel.example"],
                source_stats={
                    "ipsum": {"status": "ok", "count": 1},
                    "haikel_domains": {"status": "ok", "count": 1},
                    "haikel_ip_ranges": {"status": "ok", "count": 1},
                },
                indicator_sources={
                    "45.155.205.233": ["ipsum"],
                    "kept.example": ["phishing_army", "haikel_domains"],
                    "only-haikel.example": ["haikel_domains"],
                },
            )
            write_aggregation_outputs(cfg.data_dir, stale)
            loaded = load_saved_indicators(cfg.data_dir)
            self.assertNotIn("haikel_domains", loaded.source_stats)
            self.assertNotIn("haikel_ip_ranges", loaded.source_stats)
            self.assertNotIn("only-haikel.example", loaded.domains)
            self.assertIn("kept.example", loaded.domains)
            self.assertEqual(loaded.indicator_sources["kept.example"], ["phishing_army"])

    def test_http_request_refreshes_windows_ca_on_ssl_verification_error(self) -> None:
        resp = Mock()
        resp.status = 200
        resp.read.return_value = b"0.0.0.0 bad.example\n"
        resp.__enter__ = Mock(return_value=resp)
        resp.__exit__ = Mock(return_value=False)

        ssl_err = urllib.error.URLError(ssl.SSLCertVerificationError("unable to get local issuer certificate"))
        with (
            patch("fireblock.http_client._refresh_windows_intermediate_certs", return_value=True) as refresh_mock,
            patch("fireblock.http_client.urllib.request.urlopen", side_effect=[ssl_err, resp]) as urlopen_mock,
        ):
            status, body = http_request("https://urlhaus-api.abuse.ch/v2/files/exports/key/hostfile.txt", retries=0)

        self.assertEqual(status, 200)
        self.assertEqual(body, b"0.0.0.0 bad.example\n")
        refresh_mock.assert_called_once()
        self.assertEqual(urlopen_mock.call_count, 2)


if __name__ == "__main__":
    unittest.main()
