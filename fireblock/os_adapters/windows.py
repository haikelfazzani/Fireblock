"""Windows Defender Firewall and Windows hosts file adapter."""

import ctypes
import json
import os
import shutil
import subprocess
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from .base import (
    PlatformAdapter,
    count_hosts_blocked_domains,
    read_managed_hosts_entries,
    remove_hosts_block,
    render_hosts_content,
)


WINDOWS_RULE_GROUP = "Fireblock"
WINDOWS_HARDENING_GROUP = "Fireblock-Hardening"
WINDOWS_IP_CHUNK_SIZE = 500
WINDOWS_HOSTS_TEMPLATE = "\n".join(
    [
        "# Copyright (c) 1993-2009 Microsoft Corp.",
        "#",
        "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.",
        "#",
        "# This file contains the mappings of IP addresses to host names. Each",
        "# entry should be kept on an individual line. The IP address should",
        "# be placed in the first column followed by the corresponding host name.",
        "# The IP address and the host name should be separated by at least one",
        "# space.",
        "#",
        "# Additionally, comments (such as these) may be inserted on individual",
        "# lines or following the machine name denoted by a '#' symbol.",
        "#",
        "# For example:",
        "#",
        "#      102.54.94.97     rhino.acme.com          # source server",
        "#       38.25.63.10     x.acme.com              # x client host",
        "#",
        "# localhost name resolution is handled within DNS itself.",
        "#    127.0.0.1       localhost",
        "#    ::1             localhost",
    ]
) + "\n"


class WindowsAdapter(PlatformAdapter):
    """Windows implementation using PowerShell NetSecurity / netsh and Windows hosts."""

    name = "windows"

    def hosts_file_path(self) -> Path:
        sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        return Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"

    def is_admin(self) -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False

    def _powershell_exe(self) -> str:
        return shutil.which("powershell") or shutil.which("pwsh") or "powershell.exe"

    def _run_powershell_script(
        self,
        script_text: str,
        timeout: Optional[int] = None,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".ps1",
            encoding="utf-8",
            delete=False,
        ) as tmp:
            tmp.write(script_text)
            tmp_path = Path(tmp.name)

        try:
            return subprocess.run(
                [
                    self._powershell_exe(),
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(tmp_path),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=timeout,
            )
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def apply_hosts(
        self,
        domains: List[str],
        dry_run: bool = False,
        mappings: Optional[Dict[str, str]] = None,
    ) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        existing = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.is_file() else ""
        if not existing.strip():
            existing = WINDOWS_HOSTS_TEMPLATE
        new_content = render_hosts_content(existing, domains, mappings=mappings)

        if dry_run:
            return {
                "status": "dry_run",
                "hosts_path": str(hosts_path),
                "domains_count": len(domains),
            }

        if not self.is_admin():
            raise PermissionError(f"Administrator privileges required to update {hosts_path}")

        backup_path = hosts_path.with_suffix(".fireblock.bak")
        if hosts_path.is_file() and not backup_path.exists():
            backup_path.write_text(existing, encoding="utf-8")

        hosts_path.write_text(new_content, encoding="utf-8")
        if shutil.which("ipconfig"):
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, check=False)

        return {
            "status": "applied",
            "hosts_path": str(hosts_path),
            "domains_count": len(domains),
        }

    def remove_hosts(self, dry_run: bool = False) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        if not hosts_path.is_file():
            return {"status": "noop", "hosts_path": str(hosts_path)}
        existing = hosts_path.read_text(encoding="utf-8", errors="ignore")
        cleaned = remove_hosts_block(existing)
        if dry_run:
            return {"status": "dry_run", "hosts_path": str(hosts_path)}
        if not self.is_admin():
            raise PermissionError(f"Administrator privileges required to update {hosts_path}")
        hosts_path.write_text(cleaned, encoding="utf-8")
        if shutil.which("ipconfig"):
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, check=False)
        return {"status": "removed", "hosts_path": str(hosts_path)}

    def restore_default_hosts(self) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        if not self.is_admin():
            raise PermissionError(f"Administrator privileges required to restore {hosts_path}")

        had_file = hosts_path.is_file()
        existing = hosts_path.read_text(encoding="utf-8", errors="ignore") if had_file else ""
        backup_path = hosts_path.with_name(
            f"{hosts_path.name}.fireblock-reset-{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.bak"
        )
        if had_file:
            backup_path.write_text(existing, encoding="utf-8")
        hosts_path.write_text(WINDOWS_HOSTS_TEMPLATE, encoding="utf-8")
        if shutil.which("ipconfig"):
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, check=False)
        return {
            "status": "restored_default",
            "hosts_path": str(hosts_path),
            "backup_path": str(backup_path) if had_file else None,
        }

    def hosts_status(self) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        content = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.is_file() else ""
        return {
            "os": self.name,
            "is_admin": self.is_admin(),
            "backend": "windows_defender_firewall",
            "hosts_path": str(hosts_path),
            "hosts_blocked_domains": count_hosts_blocked_domains(content),
            "active_hosts_entries": read_managed_hosts_entries(content),
        }

    def build_firewall_powershell_script(self, entries: List[str]) -> str:
        """Build a PowerShell script to replace Fireblock Windows Defender Firewall rules."""
        lines = [
            "$ErrorActionPreference = 'Stop'",
            f"Remove-NetFirewallRule -Group '{WINDOWS_RULE_GROUP}' -ErrorAction SilentlyContinue",
            "Get-NetFirewallRule -DisplayName 'Fireblock-Block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        ]
        for idx in range(0, len(entries), WINDOWS_IP_CHUNK_SIZE):
            chunk = entries[idx : idx + WINDOWS_IP_CHUNK_SIZE]
            chunk_num = idx // WINDOWS_IP_CHUNK_SIZE
            ps_array = ",".join(f"'{item}'" for item in chunk)
            lines.append(f"$ips_{chunk_num} = @({ps_array})")
            lines.append(
                f"New-NetFirewallRule -DisplayName 'Fireblock-Block-In-{chunk_num}' "
                f"-Group '{WINDOWS_RULE_GROUP}' -Direction Inbound -Action Block "
                f"-RemoteAddress $ips_{chunk_num} -Profile Any -Enabled True | Out-Null"
            )
            lines.append(
                f"New-NetFirewallRule -DisplayName 'Fireblock-Block-Out-{chunk_num}' "
                f"-Group '{WINDOWS_RULE_GROUP}' -Direction Outbound -Action Block "
                f"-RemoteAddress $ips_{chunk_num} -Profile Any -Enabled True | Out-Null"
            )
        return "\n".join(lines) + "\n"

    def apply_firewall_blocks(
        self,
        ips_v4: List[str],
        ips_v6: List[str],
        cidrs_v4: List[str],
        cidrs_v6: List[str],
        dry_run: bool = False,
    ) -> Dict[str, object]:
        all_entries = cidrs_v4 + ips_v4 + cidrs_v6 + ips_v6
        rule_pairs = (len(all_entries) + WINDOWS_IP_CHUNK_SIZE - 1) // WINDOWS_IP_CHUNK_SIZE

        if dry_run:
            return {
                "status": "dry_run",
                "backend": "windows_defender_firewall",
                "total_entries": len(all_entries),
                "ipv4_entries": len(cidrs_v4) + len(ips_v4),
                "ipv6_entries": len(cidrs_v6) + len(ips_v6),
                "planned_rule_pairs": rule_pairs,
            }

        if not self.is_admin():
            raise PermissionError("Administrator privileges required to update Windows Defender Firewall.")

        script = self.build_firewall_powershell_script(all_entries)
        self._run_powershell_script(script)
        return {
            "status": "applied",
            "backend": "windows_defender_firewall",
            "total_entries": len(all_entries),
            "rule_pairs": rule_pairs,
        }

    def apply_common_rules(self, dry_run: bool = False) -> Dict[str, object]:
        """Enable Windows Defender Firewall profiles and add common inbound hardening rules."""
        script = "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
                f"Remove-NetFirewallRule -Group '{WINDOWS_HARDENING_GROUP}' -ErrorAction SilentlyContinue",
                f"New-NetFirewallRule -DisplayName 'Fireblock-Hardening-Block-Telnet-In' -Group '{WINDOWS_HARDENING_GROUP}' -Direction Inbound -Protocol TCP -LocalPort 23 -Action Block -Profile Any -Enabled True | Out-Null",
                f"New-NetFirewallRule -DisplayName 'Fireblock-Hardening-Block-SMB-Public-In' -Group '{WINDOWS_HARDENING_GROUP}' -Direction Inbound -Protocol TCP -LocalPort 135,137,138,139,445 -Action Block -Profile Public -Enabled True | Out-Null",
                f"New-NetFirewallRule -DisplayName 'Fireblock-Hardening-Block-RDP-Public-In' -Group '{WINDOWS_HARDENING_GROUP}' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Block -Profile Public -Enabled True | Out-Null",
            ]
        ) + "\n"
        if dry_run:
            return {"status": "dry_run", "rules_count": 3}
        if not self.is_admin():
            raise PermissionError("Administrator privileges required to apply Windows Firewall hardening.")
        self._run_powershell_script(script)
        return {"status": "applied", "rules_count": 3}

    def remove_firewall_blocks(self, dry_run: bool = False) -> Dict[str, object]:
        if dry_run:
            return {"status": "dry_run", "backend": "windows_defender_firewall"}
        if not self.is_admin():
            raise PermissionError("Administrator privileges required to remove Windows Firewall rules.")
        script = "\n".join(
            [
                f"Remove-NetFirewallRule -Group '{WINDOWS_RULE_GROUP}' -ErrorAction SilentlyContinue",
                f"Remove-NetFirewallRule -Group '{WINDOWS_HARDENING_GROUP}' -ErrorAction SilentlyContinue",
                "Get-NetFirewallRule -DisplayName 'Fireblock-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
            ]
        ) + "\n"
        self._run_powershell_script(script)
        return {"status": "removed", "backend": "windows_defender_firewall"}

    def status(self) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        hosts_count = 0
        hosts_entries: List[Dict[str, str]] = []
        if hosts_path.is_file():
            content = hosts_path.read_text(encoding="utf-8", errors="ignore")
            hosts_count = count_hosts_blocked_domains(content)
            hosts_entries = read_managed_hosts_entries(content)

        active_rules = 0
        active_firewall_entries: List[str] = []
        firewall_status_error = None
        try:
            res = self._run_powershell_script(
                "\n".join(
                    [
                        "$rules = @(Get-NetFirewallRule -Group 'Fireblock' -Enabled True -ErrorAction SilentlyContinue)",
                        "$items = @($rules | ForEach-Object {",
                        "  $rule = $_",
                        "  $filter = $rule | Get-NetFirewallAddressFilter",
                        "  [pscustomobject]@{",
                        "    displayName = $rule.DisplayName",
                        "    direction = $rule.Direction",
                        "    action = $rule.Action",
                        "    remoteAddresses = @($filter.RemoteAddress)",
                        "  }",
                        "})",
                        "ConvertTo-Json -InputObject $items -Depth 4 -Compress",
                    ]
                ),
                timeout=12,
            )
            payload = json.loads(res.stdout.strip() or "[]")
            if isinstance(payload, dict):
                payload = [payload]
            if not isinstance(payload, list):
                raise ValueError("Unexpected firewall status response from PowerShell.")
            for rule in payload:
                if not isinstance(rule, dict):
                    continue
                active_rules += 1
                if rule.get("action") != "Block":
                    continue
                addresses = rule.get("remoteAddresses", [])
                if isinstance(addresses, str):
                    addresses = [addresses]
                if isinstance(addresses, list):
                    active_firewall_entries.extend(
                        str(value) for value in addresses if value and str(value).lower() != "any"
                    )
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
            active_rules = -1
            firewall_status_error = str(exc)

        status: Dict[str, object] = {
            "os": self.name,
            "is_admin": self.is_admin(),
            "backend": "windows_defender_firewall",
            "hosts_path": str(hosts_path),
            "hosts_blocked_domains": hosts_count,
            "active_hosts_entries": hosts_entries,
            "active_firewall_rules": active_rules,
            "active_firewall_entries": sorted(set(active_firewall_entries)),
        }
        if firewall_status_error:
            status["firewall_status_error"] = firewall_status_error
        return status
