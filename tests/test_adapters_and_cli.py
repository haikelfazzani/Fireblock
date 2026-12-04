"""Tests for Linux/Windows OS adapters, hosts file management, and CLI commands."""

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fireblock.cli import _cmd_update, main as cli_main
from fireblock.config import FireblockConfig
from fireblock.models import AggregationReport
from fireblock.os_adapters import get_platform_adapter
from fireblock.os_adapters.base import (
    FIREBLOCK_END,
    FIREBLOCK_START,
    count_hosts_blocked_domains,
    remove_hosts_block,
    render_hosts_content,
    read_managed_hosts_entries,
)
from fireblock.os_adapters.linux import LinuxAdapter
from fireblock.os_adapters.windows import WINDOWS_HOSTS_TEMPLATE, WindowsAdapter


class AdapterAndCliTests(unittest.TestCase):
    def test_cli_update_fetches_indicators_without_applying_system_rules(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = FireblockConfig(
                root_dir=root,
                data_dir=root / "data",
                cache_dir=root / "data" / "cache",
                allowlist_file=root / "allowlist.txt",
            )
            with (
                patch("fireblock.cli.aggregate_threats", return_value=AggregationReport()),
                patch("fireblock.cli.get_platform_adapter") as adapter_factory,
            ):
                result = _cmd_update(
                    SimpleNamespace(categories=None, sources=None, no_platforms=False, dry_run=False),
                    config,
                )
        self.assertEqual(result, 0)
        adapter_factory.assert_not_called()

    def test_managed_hosts_block_preserves_existing_entries(self) -> None:
        original = "127.0.0.1 localhost\n10.0.0.5 intranet.corp\n"
        updated = render_hosts_content(original, ["evil.example", "phish.example"], today="2026-12-04")
        self.assertIn("10.0.0.5 intranet.corp", updated)
        self.assertIn(FIREBLOCK_START, updated)
        self.assertIn("0.0.0.0       evil.example", updated)
        self.assertIn(FIREBLOCK_END, updated)
        self.assertEqual(count_hosts_blocked_domains(updated), 2)

        restored = remove_hosts_block(updated)
        self.assertEqual(restored, original)
        self.assertEqual(count_hosts_blocked_domains(restored), 0)
        self.assertEqual(
            read_managed_hosts_entries(updated),
            [
                {"domain": "evil.example", "address": "0.0.0.0"},
                {"domain": "phish.example", "address": "0.0.0.0"},
            ],
        )

    def test_linux_adapter_builds_ipset_and_nftables_scripts(self) -> None:
        adapter = LinuxAdapter()
        script, sets = adapter.build_ipset_restore_script(["45.155.205.233", "185.220.101.0/24"], "inet", "fireblock-v4")
        self.assertEqual(sets, ["fireblock-v4-0"])
        self.assertIn("create fireblock-v4-0 hash:net family inet", script)
        self.assertIn("add fireblock-v4-0 45.155.205.233 -exist", script)

        nft = adapter.build_nftables_script(["45.155.205.233"], ["2001:db8:abcd::/48"])
        self.assertIn("table inet fireblock", nft)
        self.assertIn("ip saddr @blocked_v4 drop", nft)
        self.assertIn("ip daddr @blocked_v4 drop", nft)
        self.assertIn("ip6 daddr @blocked_v6 drop", nft)

        dry = adapter.apply_firewall_blocks(["45.155.205.233"], [], ["185.220.101.0/24"], [], dry_run=True)
        self.assertEqual(dry["status"], "dry_run")
        self.assertEqual(dry["ipv4_entries"], 2)

    def test_linux_firewall_apply_removes_obsolete_ipset_chunks(self) -> None:
        adapter = LinuxAdapter()
        calls = []

        def fake_run(args, **kwargs):
            command = list(args)
            calls.append(command)
            output = "fireblock-v4-0\nfireblock-v4-1\nunrelated\n" if command[:3] == ["ipset", "list", "-n"] else ""
            return subprocess.CompletedProcess(command, 0, output, "")

        with (
            patch.object(adapter, "_backend", return_value="ipset_iptables"),
            patch.object(adapter, "is_admin", return_value=True),
            patch("fireblock.os_adapters.linux.shutil.which", side_effect=lambda name: name if name in {"ipset", "iptables"} else None),
            patch("fireblock.os_adapters.linux.subprocess.run", side_effect=fake_run),
        ):
            adapter.apply_firewall_blocks(["45.155.205.233"], [], [], [])

        self.assertIn(["ipset", "destroy", "fireblock-v4-1"], calls)
        self.assertNotIn(["ipset", "destroy", "fireblock-v4-0"], calls)

    def test_linux_status_reports_entries_only_for_active_ipset_rules(self) -> None:
        adapter = LinuxAdapter()
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text("", encoding="utf-8")

            def fake_run(args, **kwargs):
                command = list(args)
                if command == ["ipset", "list", "-n"]:
                    return subprocess.CompletedProcess(command, 0, "fireblock-v4-0\n", "")
                if command[0] == "iptables" and command[1] == "-C":
                    return subprocess.CompletedProcess(command, 0, "", "")
                if command[:2] == ["ipset", "save"]:
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        "create fireblock-v4-0 hash:net family inet\n"
                        "add fireblock-v4-0 45.155.205.233\n",
                        "",
                    )
                self.fail(f"Unexpected system command: {command}")

            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "_backend", return_value="ipset_iptables"),
                patch.object(adapter, "is_admin", return_value=False),
                patch("fireblock.os_adapters.linux.shutil.which", side_effect=lambda name: name if name in {"ipset", "iptables"} else None),
                patch("fireblock.os_adapters.linux.subprocess.run", side_effect=fake_run),
            ):
                status = adapter.status()

        self.assertEqual(status["active_firewall_rules"], 2)
        self.assertEqual(status["active_firewall_entries"], ["45.155.205.233"])

    def test_windows_adapter_builds_powershell_rules_and_dry_run(self) -> None:
        adapter = WindowsAdapter()
        ps = adapter.build_firewall_powershell_script(["45.155.205.233", "185.220.101.0/24"])
        self.assertIn("New-NetFirewallRule -DisplayName 'Fireblock-Block-In-0'", ps)
        self.assertIn("New-NetFirewallRule -DisplayName 'Fireblock-Block-Out-0'", ps)
        self.assertIn("'45.155.205.233','185.220.101.0/24'", ps)

        dry = adapter.apply_firewall_blocks(["45.155.205.233"], [], ["185.220.101.0/24"], [], dry_run=True)
        self.assertEqual(dry["status"], "dry_run")
        self.assertEqual(dry["backend"], "windows_defender_firewall")
        self.assertEqual(dry["planned_rule_pairs"], 1)

    def test_windows_hosts_apply_uses_microsoft_sample_when_file_is_empty(self) -> None:
        adapter = WindowsAdapter()
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text("", encoding="utf-8")
            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "is_admin", return_value=True),
                patch("fireblock.os_adapters.windows.shutil.which", return_value=None),
            ):
                adapter.apply_hosts(["tracker.example"])
            content = hosts_path.read_text(encoding="utf-8")

        self.assertTrue(content.startswith("# Copyright (c) 1993-2009 Microsoft Corp."))
        self.assertIn("# localhost name resolution is handled within DNS itself.", content)
        self.assertIn("0.0.0.0       tracker.example", content)

    def test_windows_restore_default_hosts_backs_up_existing_file(self) -> None:
        adapter = WindowsAdapter()
        original = "10.0.0.8 internal.example\n# custom comment\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text(original, encoding="utf-8")
            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "is_admin", return_value=True),
                patch("fireblock.os_adapters.windows.shutil.which", return_value=None),
            ):
                result = adapter.restore_default_hosts()

            self.assertEqual(hosts_path.read_text(encoding="utf-8"), WINDOWS_HOSTS_TEMPLATE)
            self.assertEqual(Path(result["backup_path"]).read_text(encoding="utf-8"), original)

    def test_windows_restore_default_requires_administrator(self) -> None:
        adapter = WindowsAdapter()
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text("custom content\n", encoding="utf-8")
            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "is_admin", return_value=False),
                self.assertRaises(PermissionError),
            ):
                adapter.restore_default_hosts()
            self.assertEqual(hosts_path.read_text(encoding="utf-8"), "custom content\n")

    def test_windows_hosts_status_does_not_inspect_firewall(self) -> None:
        adapter = WindowsAdapter()
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text(
                "# >>> FIREBLOCK START - MANAGED BLOCK\n"
                "0.0.0.0 tracker.example\n"
                "# <<< FIREBLOCK END\n",
                encoding="utf-8",
            )
            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "is_admin", return_value=False),
                patch.object(adapter, "_run_powershell_script", side_effect=AssertionError("firewall queried")),
            ):
                status = adapter.hosts_status()

        self.assertEqual(status["hosts_blocked_domains"], 1)
        self.assertEqual(status["active_hosts_entries"], [
            {"domain": "tracker.example", "address": "0.0.0.0"}
        ])

    def test_windows_firewall_status_reports_timeout_as_unknown(self) -> None:
        adapter = WindowsAdapter()
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text("", encoding="utf-8")
            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "is_admin", return_value=False),
                patch.object(
                    adapter,
                    "_run_powershell_script",
                    side_effect=subprocess.TimeoutExpired(["powershell"], 12),
                ),
            ):
                status = adapter.status()

        self.assertEqual(status["active_firewall_rules"], -1)
        self.assertIn("timed out", status["firewall_status_error"])

    def test_windows_status_reports_live_managed_host_and_firewall_entries(self) -> None:
        adapter = WindowsAdapter()
        with tempfile.TemporaryDirectory() as temp_dir:
            hosts_path = Path(temp_dir) / "hosts"
            hosts_path.write_text(
                "# >>> FIREBLOCK START - MANAGED BLOCK\n"
                "0.0.0.0 tracker.example\n"
                "# <<< FIREBLOCK END\n",
                encoding="utf-8",
            )
            powershell_result = subprocess.CompletedProcess(
                args=["powershell"],
                returncode=0,
                stdout=json.dumps(
                    [
                        {
                            "displayName": "Fireblock-Block-Out-0",
                            "direction": "Outbound",
                            "action": "Block",
                            "remoteAddresses": ["45.155.205.233"],
                        }
                    ]
                ),
                stderr="",
            )
            with (
                patch.object(adapter, "hosts_file_path", return_value=hosts_path),
                patch.object(adapter, "is_admin", return_value=False),
                patch.object(adapter, "_run_powershell_script", return_value=powershell_result),
            ):
                status = adapter.status()

        self.assertEqual(status["active_hosts_entries"], [
            {"domain": "tracker.example", "address": "0.0.0.0"}
        ])
        self.assertEqual(status["active_firewall_rules"], 1)
        self.assertEqual(status["active_firewall_entries"], ["45.155.205.233"])

    def test_adapter_factory(self) -> None:
        self.assertEqual(get_platform_adapter("linux").name, "linux")
        self.assertEqual(get_platform_adapter("windows").name, "windows")
        with self.assertRaises(NotImplementedError):
            get_platform_adapter("plan9")

    def test_cli_sources_and_status(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["sources", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        feed_names = {f["name"] for f in data["feeds"]}
        self.assertIn("ipsum", feed_names)
        self.assertIn("feodo_tracker", feed_names)
        self.assertIn("openphish", feed_names)
        plat_names = {p["name"] for p in data["security_platforms"]}
        self.assertIn("virustotal", plat_names)
        self.assertIn("abuseipdb", plat_names)

        buf2 = io.StringIO()
        with patch.object(LinuxAdapter, "status", return_value={"os": "linux", "is_admin": False}):
            with redirect_stdout(buf2):
                rc2 = cli_main(["--os", "linux", "status"])
        self.assertEqual(rc2, 0)
        self.assertEqual(json.loads(buf2.getvalue())["platform"]["os"], "linux")


if __name__ == "__main__":
    unittest.main()
