"""Tests for validation and persistent local-rule management."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fireblock.aggregator import write_aggregation_outputs
from fireblock.config import FireblockConfig
from fireblock.models import AggregationReport, PlatformVerdict
from fireblock.web_api import (
    _entries,
    _find_local_matches,
    _import_list,
    _mutate_entry,
    _normalize_firewall_value,
    _normalize_host_entry,
    _fetch_import_text,
    _record_activity,
    read_local_rules,
    _set_blocked,
    _write_rules,
    dispatch,
    stream_check_targets,
)


class LocalWebApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.config = FireblockConfig(
            root_dir=root,
            data_dir=root / "data",
            cache_dir=root / "data" / "cache",
            allowlist_file=root / "allowlist.txt",
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_normalizes_and_validates_host_mappings(self) -> None:
        self.assertEqual(
            _normalize_host_entry({"domain": "Tracker.Example", "address": "127.0.0.1"}),
            {"domain": "tracker.example", "address": "127.0.0.1"},
        )
        with self.assertRaises(ValueError):
            _normalize_host_entry({"domain": "bad.example; 1.2.3.4", "address": "127.0.0.1"})
        with self.assertRaises(ValueError):
            _normalize_host_entry({"domain": "valid.example", "address": "not-an-ip"})

    def test_firewall_entries_accept_public_and_reject_private_ranges(self) -> None:
        self.assertEqual(_normalize_firewall_value("45.155.205.233"), "45.155.205.233")
        self.assertEqual(_normalize_firewall_value("185.220.101.4/24"), "185.220.101.0/24")
        with self.assertRaises(ValueError):
            _normalize_firewall_value("192.168.1.1")
        with self.assertRaises(ValueError):
            _normalize_firewall_value("10.0.0.0/8")

    def test_hosts_configuration_supports_add_edit_and_delete(self) -> None:
        _mutate_entry("POST", "hosts", {"domain": "bad.example", "address": "0.0.0.0"}, self.config)
        updated = _mutate_entry(
            "PUT",
            "hosts",
            {"oldValue": "bad.example", "entry": {"domain": "tracker.example", "address": "127.0.0.1"}},
            self.config,
        )
        self.assertEqual(updated["hosts"], [
            {"domain": "tracker.example", "address": "127.0.0.1", "source": "manual", "blocked": False}
        ])
        with patch(
            "fireblock.web_api.get_platform_adapter",
            return_value=Mock(status=Mock(return_value={"active_hosts_entries": []})),
        ):
            removed = _mutate_entry("DELETE", "hosts", {"oldValue": "tracker.example"}, self.config)
        self.assertEqual(removed["hosts"], [])

    def test_firewall_configuration_supports_add_edit_and_delete(self) -> None:
        _mutate_entry("POST", "firewall", {"value": "45.155.205.233"}, self.config)
        updated = _mutate_entry(
            "PUT",
            "firewall",
            {"oldValue": "45.155.205.233", "entry": {"value": "1.1.1.1"}},
            self.config,
        )
        self.assertEqual(updated["firewall"], [
            {"value": "1.1.1.1", "source": "manual", "kind": "ip", "blocked": False}
        ])
        with patch(
            "fireblock.web_api.get_platform_adapter",
            return_value=Mock(status=Mock(return_value={"active_firewall_rules": 0, "active_firewall_entries": []})),
        ):
            removed = _mutate_entry("DELETE", "firewall", {"oldValue": "1.1.1.1"}, self.config)
        self.assertEqual(removed["firewall"], [])

    def test_saved_candidates_are_not_reported_as_blocked_matches(self) -> None:
        _mutate_entry("POST", "hosts", {"domain": "tracker.example", "address": "0.0.0.0"}, self.config)
        _mutate_entry("POST", "firewall", {"value": "45.155.205.0/24"}, self.config)
        self.assertNotIn("local_hosts_mapping", _find_local_matches("tracker.example", self.config))
        self.assertNotIn("local_firewall_rule:45.155.205.0/24", _find_local_matches("45.155.205.233", self.config))

    def test_activity_logs_are_persistent_and_limited_to_recent_events(self) -> None:
        with patch("fireblock.web_api.MAX_ACTIVITY_EVENTS", 3):
            for index in range(5):
                _record_activity(self.config.data_dir, "check", {"value": str(index)})

        with patch("fireblock.web_api.load_config", return_value=self.config):
            status, response = dispatch("GET", "/api/logs")
        self.assertEqual(status, 200)
        events = response["events"]
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["value"], "2")
        self.assertEqual(events[-1]["value"], "4")

    def test_entries_api_paginates_large_saved_lists(self) -> None:
        for index in range(205):
            _mutate_entry("POST", "hosts", {"domain": f"host-{index:03}.example", "address": "0.0.0.0"}, self.config)

        page = _entries(self.config, resource="hosts", offset=100, limit=100)
        self.assertEqual(len(page["hosts"]), 100)
        self.assertEqual(page["hosts"][0]["domain"], "host-100.example")
        self.assertEqual(page["counts"]["hosts"], 205)
        self.assertEqual(page["firewall"], [])
        self.assertEqual(page["page"]["offset"], 100)
        first_page = _entries(self.config, resource="hosts", limit=10)
        self.assertEqual(len(first_page["hosts"]), 10)

    def test_import_only_stages_entries_for_review(self) -> None:
        with patch(
            "fireblock.web_api._fetch_import_text",
            return_value=("bad.example\n0.0.0.0 tracker.example\n", "lists.example.org"),
        ):
            result = _import_list({"resource": "hosts", "url": "https://lists.example.org/hosts.txt"}, self.config)
        self.assertEqual(result["added"], 2)
        self.assertEqual(result["skipped"], 0)
        self.assertEqual(result["entries"]["counts"]["hosts"], 2)
        self.assertEqual(result["entries"]["hosts"][0]["blocked"], False)

    def test_saving_candidate_never_touches_hosts_or_firewall(self) -> None:
        adapter = Mock(name="adapter")
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
        ):
            status, body = dispatch(
                "POST",
                "/api/entries/hosts",
                {"domain": "manual.example", "address": "0.0.0.0"},
            )
        self.assertEqual(status, 200)
        self.assertEqual(body["hosts"][0]["domain"], "manual.example")
        adapter.apply_hosts.assert_not_called()
        adapter.apply_firewall_blocks.assert_not_called()

    def test_block_action_applies_only_explicitly_selected_host(self) -> None:
        _mutate_entry("POST", "hosts", {"domain": "first.example", "address": "0.0.0.0"}, self.config)
        _mutate_entry("POST", "hosts", {"domain": "second.example", "address": "0.0.0.0"}, self.config)

        class Adapter:
            name = "test"

            def __init__(self):
                self.applied = None

            def status(self):
                return {"active_hosts_entries": [], "active_firewall_rules": 0, "active_firewall_entries": []}

            def apply_hosts(self, domains, mappings=None, dry_run=False):
                self.applied = (domains, mappings)
                return {"status": "applied"}

        adapter = Adapter()
        with patch("fireblock.web_api.get_platform_adapter", return_value=adapter):
            result = _set_blocked("hosts", "first.example", True, self.config)

        self.assertEqual(adapter.applied, (["first.example"], {"first.example": "0.0.0.0"}))
        self.assertTrue(result["entries"]["hosts"][0]["blocked"])
        self.assertFalse(result["entries"]["hosts"][1]["blocked"])

    def test_explicit_block_api_route_targets_only_requested_entry(self) -> None:
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=Mock(name="adapter")),
            patch("fireblock.web_api._set_blocked", return_value={"result": "applied"}) as set_blocked,
        ):
            status, body = dispatch(
                "POST",
                "/api/entries/hosts/block",
                {"value": "manual.example"},
            )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"result": "applied"})
        set_blocked.assert_called_once_with("hosts", "manual.example", True, self.config)

    def test_deleting_legacy_active_host_unblocks_it(self) -> None:
        _mutate_entry("POST", "hosts", {"domain": "legacy.example", "address": "0.0.0.0"}, self.config)
        adapter = Mock(name="adapter")
        adapter.status.return_value = {
            "active_hosts_entries": [{"domain": "legacy.example", "address": "0.0.0.0"}],
        }
        adapter.apply_hosts.return_value = {"status": "applied"}

        with patch("fireblock.web_api.get_platform_adapter", return_value=adapter):
            result = _mutate_entry("DELETE", "hosts", {"oldValue": "legacy.example"}, self.config)

        adapter.apply_hosts.assert_called_once_with([], mappings={})
        self.assertEqual(result["counts"]["hosts"], 0)

    def test_firewall_block_preserves_other_active_fireblock_entries(self) -> None:
        _mutate_entry("POST", "firewall", {"value": "45.155.205.233"}, self.config)
        adapter = Mock(name="adapter")
        adapter.status.return_value = {
            "active_firewall_rules": 2,
            "active_firewall_entries": ["1.1.1.1"],
        }
        adapter.apply_firewall_blocks.return_value = {"status": "applied"}

        with patch("fireblock.web_api.get_platform_adapter", return_value=adapter):
            _set_blocked("firewall", "45.155.205.233", True, self.config)

        adapter.apply_firewall_blocks.assert_called_once_with(
            ["1.1.1.1", "45.155.205.233"], [], [], []
        )

    def test_import_url_rejects_http_and_private_dns_targets(self) -> None:
        with self.assertRaisesRegex(ValueError, "public HTTPS"):
            _fetch_import_text("http://example.org/list.txt")

        private_result = (2, 1, 6, "", ("127.0.0.1", 443))
        with (
            patch("fireblock.web_api.socket.getaddrinfo", return_value=[private_result]),
            self.assertRaisesRegex(ValueError, "public IP"),
        ):
            _fetch_import_text("https://example.org/list.txt")

    def test_feed_update_only_saves_indicators_and_never_applies_them(self) -> None:
        report = AggregationReport(
            ips_v4=["45.155.205.233"],
            domains=["bad.example"],
        )
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=Mock(name="adapter")) as adapter_factory,
            patch("fireblock.web_api.aggregate_threats", return_value=report) as aggregate,
        ):
            status, body = dispatch("POST", "/api/update", {})

        self.assertEqual(status, 200)
        self.assertTrue(body["saved"])
        self.assertIn("no hosts or firewall", body["message"])
        aggregate.assert_called_once_with(self.config, save_outputs=True)
        adapter_factory.return_value.apply_hosts.assert_not_called()
        adapter_factory.return_value.apply_firewall_blocks.assert_not_called()

    def test_status_does_not_embed_entry_lists(self) -> None:
        class Adapter:
            def status(self):
                return {"os": "test", "is_admin": False}

            name = "test"

        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=Adapter()),
            patch("fireblock.web_api._entries", side_effect=AssertionError("status loaded entries")),
        ):
            status, response = dispatch("GET", "/api/status")

        self.assertEqual(status, 200)
        self.assertNotIn("entries", response)

    def test_hosts_status_api_uses_fast_hosts_only_adapter_method(self) -> None:
        adapter = Mock(name="adapter")
        adapter.hosts_status.return_value = {"os": "windows", "is_admin": False, "active_hosts_entries": []}
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
        ):
            status, body = dispatch("GET", "/api/hosts/status")
        self.assertEqual(status, 200)
        self.assertEqual(body["platform"]["os"], "windows")
        adapter.status.assert_not_called()
        adapter.hosts_status.assert_called_once_with()

    def test_bulk_apply_api_is_not_available(self) -> None:
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=Mock(name="adapter")),
        ):
            status, body = dispatch("POST", "/api/apply", {"dryRun": False})
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "Not found.")

    def test_restore_default_hosts_clears_active_state_but_keeps_candidates(self) -> None:
        _mutate_entry("POST", "hosts", {"domain": "saved.example", "address": "0.0.0.0"}, self.config)
        rules = read_local_rules(self.config.data_dir)
        rules["blocked_hosts"] = {"saved.example": "0.0.0.0"}
        _write_rules(self.config.data_dir, rules)

        adapter = Mock(name="windows-adapter")
        adapter.name = "windows"
        adapter.restore_default_hosts.return_value = {
            "status": "restored_default",
            "hosts_path": "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "backup_path": "C:\\Windows\\hosts.backup",
        }
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
        ):
            status, body = dispatch("POST", "/api/hosts/restore-default", {})

        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["status"], "restored_default")
        self.assertEqual(read_local_rules(self.config.data_dir)["blocked_hosts"], {})
        self.assertEqual(_entries(self.config, "hosts")["hosts"][0]["domain"], "saved.example")
        adapter.restore_default_hosts.assert_called_once_with()

    def test_clear_firewall_api_clears_active_rules_not_saved_candidates(self) -> None:
        _mutate_entry("POST", "firewall", {"value": "45.155.205.233"}, self.config)
        rules = read_local_rules(self.config.data_dir)
        rules["blocked_firewall"] = ["45.155.205.233"]
        _write_rules(self.config.data_dir, rules)

        adapter = Mock(name="adapter")
        adapter.name = "windows"
        adapter.apply_firewall_blocks.return_value = {"status": "applied", "total_entries": 0}
        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
        ):
            status, body = dispatch("POST", "/api/firewall/clear", {})

        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["total_entries"], 0)
        adapter.apply_firewall_blocks.assert_called_once_with([], [], [], [])
        self.assertEqual(read_local_rules(self.config.data_dir)["blocked_firewall"], [])
        self.assertEqual(read_local_rules(self.config.data_dir)["firewall"], ["45.155.205.233"])

    def test_stream_check_targets_emits_provider_results_incrementally(self) -> None:
        events = []

        def fake_tasks(target: str, kind: str, config: FireblockConfig):
            return [
                ("shodan_internetdb", lambda: PlatformVerdict(platform="shodan_internetdb", target=target, verdict="clean")),
                ("virustotal", lambda: PlatformVerdict(platform="virustotal", target=target, verdict="malicious", malicious_count=4)),
            ]

        with patch("fireblock.web_api.get_platform_tasks", side_effect=fake_tasks):
            stream_check_targets(
                {"targets": ["45.155.205.233", "malicious.example"]},
                self.config,
                lambda name, payload: events.append((name, payload)),
            )

        event_names = [name for name, _ in events]
        self.assertEqual(event_names[:2], ["target", "target"])
        self.assertEqual(event_names.count("platform"), 4)
        self.assertEqual(event_names.count("target_done"), 2)
        self.assertEqual(event_names[-1], "done")
        self.assertEqual(events[-1][1], {"checked": 2})

        target_done_payloads = {payload["target"]: payload for name, payload in events if name == "target_done"}
        self.assertEqual(target_done_payloads["45.155.205.233"]["overallVerdict"], "malicious")
        self.assertEqual(target_done_payloads["malicious.example"]["overallVerdict"], "malicious")

        with patch("fireblock.web_api.load_config", return_value=self.config):
            status, logs = dispatch("GET", "/api/logs")
        self.assertEqual(status, 200)
        self.assertEqual(len(logs["events"]), 2)

    def test_stream_check_targets_rejects_invalid_target_before_streaming(self) -> None:
        events = []
        with self.assertRaisesRegex(ValueError, "Reputation checks support"):
            stream_check_targets(
                {"targets": ["not a valid target"]},
                self.config,
                lambda name, payload: events.append((name, payload)),
            )
        self.assertEqual(events, [])

    def test_report_source_inspection_and_item_or_bulk_add(self) -> None:
        report = AggregationReport(
            ips_v4=["45.155.205.233", "1.2.3.4"],
            cidrs_v4=["185.220.101.0/24"],
            domains=["phish-one.example", "phish-two.example"],
            source_stats={
                "openphish": {"status": "ok", "count": 4},
                "haikel_domains": {"status": "ok", "count": 1},
            },
            indicator_sources={
                "45.155.205.233": ["openphish"],
                "1.2.3.4": ["openphish"],
                "185.220.101.0/24": ["openphish"],
                "phish-one.example": ["openphish"],
                "phish-two.example": ["openphish"],
                "blocked-haikel.example": ["haikel_domains"],
            },
        )
        write_aggregation_outputs(self.config.data_dir, report)
        adapter = Mock(name="adapter")
        adapter.status.return_value = {"active_hosts_entries": [], "active_firewall_rules": 0, "active_firewall_entries": []}
        adapter.apply_hosts.return_value = {"status": "applied"}
        adapter.apply_firewall_blocks.return_value = {"status": "applied"}

        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
        ):
            status_sources, body_sources = dispatch("GET", "/api/sources")
            self.assertEqual(status_sources, 200)
            self.assertFalse(any("haikel" in f["name"] for f in body_sources["feeds"]))

            status_report, body_report = dispatch("GET", "/api/report")
            self.assertEqual(status_report, 200)
            self.assertIsNotNone(body_report["updatedAt"])
            openphish_details = body_report["sources"]["openphish"]
            self.assertEqual(openphish_details["category"], "phishing")
            self.assertIn("OpenPhish", openphish_details["description"])
            self.assertEqual(openphish_details["breakdown"], {"ip": 2, "cidr": 1, "domain": 2})

            status_err, body_err = dispatch("GET", "/api/report/source", {"query": {"source": "haikel_domains"}})
            self.assertEqual(status_err, 400)
            self.assertIn("removed", body_err["error"])

            status_list, body_list = dispatch(
                "GET",
                "/api/report/source",
                {"query": {"source": "openphish", "offset": "0", "limit": "10"}},
            )
            self.assertEqual(status_list, 200)
            self.assertEqual(body_list["total"], 5)
            self.assertEqual(body_list["counts"], {"ip": 2, "cidr": 1, "domain": 2})

            # Single-item add to hosts (stage only)
            status_one, body_one = dispatch(
                "POST",
                "/api/report/add",
                {"source": "openphish", "resource": "hosts", "values": ["phish-one.example"], "applyBlock": False},
            )
            self.assertEqual(status_one, 200)
            self.assertEqual(body_one["added"], 1)
            self.assertFalse(body_one["blocked"])
            adapter.apply_hosts.assert_not_called()

            # Bulk add firewall entries from openphish and block immediately
            status_bulk, body_bulk = dispatch(
                "POST",
                "/api/report/add",
                {"source": "openphish", "resource": "firewall", "applyBlock": True},
            )
            self.assertEqual(status_bulk, 200)
            self.assertEqual(body_bulk["added"], 3)
            self.assertTrue(body_bulk["blocked"])
            self.assertEqual(body_bulk["blockedCount"], 3)
            adapter.apply_firewall_blocks.assert_called_once_with(
                ["1.2.3.4", "45.155.205.233"], [], ["185.220.101.0/24"], []
            )

    def test_curated_host_presets_preview_stage_and_explicit_block(self) -> None:
        _mutate_entry("POST", "hosts", {"domain": "already-saved.example", "address": "0.0.0.0"}, self.config)
        sample_text = (
            "# comment\n"
            "0.0.0.0 stalker-one.example\n"
            "127.0.0.1 already-saved.example\n"
            "stalker-two.example\n"
            "not a valid domain !!\n"
        )
        adapter = Mock(name="adapter")
        adapter.status.return_value = {"active_hosts_entries": []}
        adapter.apply_hosts.return_value = {"status": "applied"}

        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
            patch(
                "fireblock.web_api._fetch_import_text",
                return_value=(sample_text, "raw.githubusercontent.com"),
            ) as fetch_mock,
        ):
            status_list, body_list = dispatch("GET", "/api/hosts/presets")
            self.assertEqual(status_list, 200)
            self.assertTrue(len(body_list["presets"]) >= 10)
            self.assertEqual(body_list["limits"]["hosts"]["saved"], 1)

            status_err, _ = dispatch("GET", "/api/hosts/presets/preview", {"query": {"id": "nonexistent"}})
            self.assertEqual(status_err, 400)

            status_preview, body_preview = dispatch(
                "GET",
                "/api/hosts/presets/preview",
                {"query": {"id": "stalkerware_indicators", "offset": "0", "limit": "50"}},
            )
            self.assertEqual(status_preview, 200)
            self.assertEqual(body_preview["allTotal"], 3)
            self.assertEqual(
                [(item["domain"], item["saved"]) for item in body_preview["items"]],
                [
                    ("stalker-one.example", False),
                    ("already-saved.example", True),
                    ("stalker-two.example", False),
                ],
            )
            fetch_mock.assert_called_once()

            # Second preview within TTL uses cache instead of re-fetching
            status_filtered, body_filtered = dispatch(
                "GET",
                "/api/hosts/presets/preview",
                {"query": {"id": "stalkerware_indicators", "search": "two"}},
            )
            self.assertEqual(status_filtered, 200)
            self.assertEqual(body_filtered["total"], 1)
            self.assertEqual(body_filtered["items"][0]["domain"], "stalker-two.example")
            fetch_mock.assert_called_once()

            # Stage one selected domain only (no OS hosts write)
            status_stage, body_stage = dispatch(
                "POST",
                "/api/hosts/presets/add",
                {"id": "stalkerware_indicators", "values": ["stalker-one.example"], "applyBlock": False},
            )
            self.assertEqual(status_stage, 200)
            self.assertEqual(body_stage["added"], 1)
            self.assertFalse(body_stage["blocked"])
            adapter.apply_hosts.assert_not_called()

            # Explicit block for selected domain writes only that domain
            status_block, body_block = dispatch(
                "POST",
                "/api/hosts/presets/add",
                {"id": "stalkerware_indicators", "values": ["stalker-two.example"], "applyBlock": True},
            )
            self.assertEqual(status_block, 200)
            self.assertEqual(body_block["added"], 1)
            self.assertTrue(body_block["blocked"])
            self.assertEqual(body_block["blockedCount"], 1)
            adapter.apply_hosts.assert_called_once_with(
                ["stalker-two.example"],
                mappings={"stalker-two.example": "0.0.0.0"},
            )

    def test_batch_hosts_block_unblock_delete_and_large_import(self) -> None:
        large_payload = "\n".join(f"0.0.0.0 domain-{i:04}.example" for i in range(1200))
        adapter = Mock(name="adapter")
        adapter.status.return_value = {"active_hosts_entries": []}
        adapter.apply_hosts.return_value = {"status": "applied"}

        with (
            patch("fireblock.web_api.load_config", return_value=self.config),
            patch("fireblock.web_api.get_platform_adapter", return_value=adapter),
            patch(
                "fireblock.web_api._fetch_import_text",
                return_value=(large_payload, "lists.example.org"),
            ),
        ):
            status_import, body_import = dispatch(
                "POST",
                "/api/import",
                {"resource": "hosts", "url": "https://lists.example.org/large.txt"},
            )
            self.assertEqual(status_import, 200)
            self.assertEqual(body_import["added"], 1200)

            status_block, body_block = dispatch(
                "POST",
                "/api/entries/hosts/block",
                {"values": ["domain-0001.example", "domain-0002.example"]},
            )
            self.assertEqual(status_block, 200)
            self.assertEqual(body_block["count"], 2)
            adapter.apply_hosts.assert_called_with(
                ["domain-0001.example", "domain-0002.example"],
                mappings={"domain-0001.example": "0.0.0.0", "domain-0002.example": "0.0.0.0"},
            )

            adapter.status.return_value = {
                "active_hosts_entries": [
                    {"domain": "domain-0001.example", "address": "0.0.0.0"},
                    {"domain": "domain-0002.example", "address": "0.0.0.0"},
                ]
            }
            status_del, body_del = dispatch(
                "DELETE",
                "/api/entries/hosts",
                {"values": ["domain-0001.example"]},
            )
            self.assertEqual(status_del, 200)
            self.assertEqual(body_del["counts"]["hosts"], 1199)
            adapter.apply_hosts.assert_called_with(
                ["domain-0002.example"],
                mappings={"domain-0002.example": "0.0.0.0"},
            )


if __name__ == "__main__":
    unittest.main()
