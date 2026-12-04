"""Base platform adapter and cross-platform managed hosts-file helpers."""

from abc import ABC, abstractmethod
from datetime import date
from pathlib import Path
from typing import Dict, List, Optional


FIREBLOCK_START = "# >>> FIREBLOCK START - MANAGED BLOCK"
FIREBLOCK_END = "# <<< FIREBLOCK END"


def render_hosts_content(
    existing_content: str,
    domains: List[str],
    today: str | None = None,
    mappings: Optional[Dict[str, str]] = None,
) -> str:
    """Update hosts file content while preserving user entries outside Fireblock's managed block."""
    cleaned_existing = remove_hosts_block(existing_content).rstrip("\n")
    stamp = today or date.today().isoformat()

    lines: List[str] = []
    if cleaned_existing:
        lines.append(cleaned_existing)
    else:
        lines.extend(
            [
                "127.0.0.1       localhost",
                "::1             localhost",
            ]
        )

    if domains:
        lines.append("")
        lines.append(FIREBLOCK_START)
        lines.append(f"# Last updated: {stamp} | Blocked domains: {len(domains)}")
        for dom in domains:
            address = (mappings or {}).get(dom, "0.0.0.0")
            lines.append(f"{address}       {dom}")
        lines.append(FIREBLOCK_END)

    return "\n".join(lines) + "\n"


def remove_hosts_block(existing_content: str) -> str:
    """Strip the Fireblock managed section from hosts file content."""
    output_lines: List[str] = []
    inside_block = False
    for line in existing_content.splitlines():
        stripped = line.strip()
        if stripped == FIREBLOCK_START:
            inside_block = True
            continue
        if stripped == FIREBLOCK_END:
            inside_block = False
            continue
        if not inside_block:
            output_lines.append(line)

    # Trim trailing blank lines created by removal
    while output_lines and not output_lines[-1].strip():
        output_lines.pop()
    return ("\n".join(output_lines) + "\n") if output_lines else ""


def count_hosts_blocked_domains(existing_content: str) -> int:
    """Count blocked domain entries currently inside the Fireblock managed hosts block."""
    inside_block = False
    count = 0
    for line in existing_content.splitlines():
        stripped = line.strip()
        if stripped == FIREBLOCK_START:
            inside_block = True
            continue
        if stripped == FIREBLOCK_END:
            break
        if inside_block and stripped and not stripped.startswith("#"):
            count += 1
    return count


def read_managed_hosts_entries(existing_content: str) -> List[Dict[str, str]]:
    """Return domain-to-address mappings inside the Fireblock managed hosts block."""
    entries: List[Dict[str, str]] = []
    inside_block = False
    for line in existing_content.splitlines():
        stripped = line.strip()
        if stripped == FIREBLOCK_START:
            inside_block = True
            continue
        if stripped == FIREBLOCK_END:
            break
        if not inside_block or not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            for domain in parts[1:]:
                entries.append({"domain": domain.lower().rstrip("."), "address": parts[0]})
    return entries


class PlatformAdapter(ABC):
    """OS-specific interface for hosts file and firewall management."""

    name: str

    @abstractmethod
    def hosts_file_path(self) -> Path:
        """Return OS hosts file path."""

    @abstractmethod
    def is_admin(self) -> bool:
        """Return True if running with root/Administrator privileges."""

    @abstractmethod
    def apply_hosts(
        self,
        domains: List[str],
        dry_run: bool = False,
        mappings: Optional[Dict[str, str]] = None,
    ) -> Dict[str, object]:
        """Write blocked domains to the system hosts file."""

    @abstractmethod
    def remove_hosts(self, dry_run: bool = False) -> Dict[str, object]:
        """Remove Fireblock managed entries from the system hosts file."""

    def restore_default_hosts(self) -> Dict[str, object]:
        """Restore the platform's default hosts file, if the adapter supports it."""
        raise NotImplementedError(f"{self.name} does not provide a default hosts file.")

    @abstractmethod
    def apply_firewall_blocks(
        self,
        ips_v4: List[str],
        ips_v6: List[str],
        cidrs_v4: List[str],
        cidrs_v6: List[str],
        dry_run: bool = False,
    ) -> Dict[str, object]:
        """Block malicious IPs and CIDR ranges in the OS firewall."""

    @abstractmethod
    def apply_common_rules(self, dry_run: bool = False) -> Dict[str, object]:
        """Apply baseline OS firewall hardening rules."""

    @abstractmethod
    def remove_firewall_blocks(self, dry_run: bool = False) -> Dict[str, object]:
        """Remove all Fireblock-managed firewall rules."""

    @abstractmethod
    def status(self) -> Dict[str, object]:
        """Inspect current Fireblock firewall and hosts status."""

    def hosts_status(self) -> Dict[str, object]:
        """Inspect hosts-file state without requiring firewall inspection."""
        status = self.status()
        return {
            key: status[key]
            for key in ("os", "is_admin", "hosts_path", "hosts_blocked_domains", "active_hosts_entries")
            if key in status
        }
