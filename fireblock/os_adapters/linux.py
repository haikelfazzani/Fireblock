"""Linux firewall (ipset/iptables and nftables) and /etc/hosts adapter."""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from .base import (
    PlatformAdapter,
    count_hosts_blocked_domains,
    read_managed_hosts_entries,
    remove_hosts_block,
    render_hosts_content,
)


IPSET_CHUNK_SIZE = 60000


class LinuxAdapter(PlatformAdapter):
    """Linux implementation using ipset+iptables (or nftables fallback) and /etc/hosts."""

    name = "linux"

    def hosts_file_path(self) -> Path:
        return Path("/etc/hosts")

    def is_admin(self) -> bool:
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid and geteuid() == 0)

    def apply_hosts(
        self,
        domains: List[str],
        dry_run: bool = False,
        mappings: Optional[Dict[str, str]] = None,
    ) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        existing = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.is_file() else ""
        new_content = render_hosts_content(existing, domains, mappings=mappings)

        if dry_run:
            return {
                "status": "dry_run",
                "hosts_path": str(hosts_path),
                "domains_count": len(domains),
            }

        if not self.is_admin():
            raise PermissionError(f"Root privileges required to update {hosts_path}")

        backup_path = hosts_path.with_suffix(".fireblock.bak")
        if hosts_path.is_file() and not backup_path.exists():
            backup_path.write_text(existing, encoding="utf-8")

        hosts_path.write_text(new_content, encoding="utf-8")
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
            raise PermissionError(f"Root privileges required to update {hosts_path}")
        hosts_path.write_text(cleaned, encoding="utf-8")
        return {"status": "removed", "hosts_path": str(hosts_path)}

    def hosts_status(self) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        content = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.is_file() else ""
        return {
            "os": self.name,
            "is_admin": self.is_admin(),
            "backend": self._backend(),
            "hosts_path": str(hosts_path),
            "hosts_blocked_domains": count_hosts_blocked_domains(content),
            "active_hosts_entries": read_managed_hosts_entries(content),
        }

    def _backend(self) -> str:
        if shutil.which("ipset") and shutil.which("iptables"):
            return "ipset_iptables"
        if shutil.which("nft"):
            return "nftables"
        return "none"

    def build_ipset_restore_script(
        self,
        entries: List[str],
        family: str,
        prefix: str,
    ) -> tuple[str, List[str]]:
        """Generate an atomic `ipset restore` script and list of set names."""
        lines: List[str] = []
        set_names: List[str] = []
        for idx in range(0, len(entries), IPSET_CHUNK_SIZE):
            chunk = entries[idx : idx + IPSET_CHUNK_SIZE]
            set_name = f"{prefix}-{idx // IPSET_CHUNK_SIZE}"
            set_names.append(set_name)
            lines.append(f"create {set_name} hash:net family {family} maxelem 131072 -exist")
            lines.append(f"flush {set_name}")
            for entry in chunk:
                lines.append(f"add {set_name} {entry} -exist")
        return ("\n".join(lines) + "\n") if lines else "", set_names

    def build_nftables_script(
        self,
        v4_entries: List[str],
        v6_entries: List[str],
    ) -> str:
        """Generate an atomic `nft -f -` script for IPv4 + IPv6 interval sets."""
        lines = [
            "table inet fireblock",
            "delete table inet fireblock",
            "table inet fireblock {",
        ]
        if v4_entries:
            elements = ", ".join(v4_entries)
            lines.extend(
                [
                    "    set blocked_v4 {",
                    "        type ipv4_addr",
                    "        flags interval",
                    "        auto-merge",
                    f"        elements = {{ {elements} }}",
                    "    }",
                ]
            )
        if v6_entries:
            elements = ", ".join(v6_entries)
            lines.extend(
                [
                    "    set blocked_v6 {",
                    "        type ipv6_addr",
                    "        flags interval",
                    "        auto-merge",
                    f"        elements = {{ {elements} }}",
                    "    }",
                ]
            )
        lines.extend(
            [
                "    chain input {",
                "        type filter hook input priority -10; policy accept;",
            ]
        )
        if v4_entries:
            lines.append("        ip saddr @blocked_v4 drop")
        if v6_entries:
            lines.append("        ip6 saddr @blocked_v6 drop")
        lines.extend(
            [
                "    }",
                "    chain output {",
                "        type filter hook output priority -10; policy accept;",
            ]
        )
        if v4_entries:
            lines.append("        ip daddr @blocked_v4 drop")
        if v6_entries:
            lines.append("        ip6 daddr @blocked_v6 drop")
        lines.extend(["    }", "}"])
        return "\n".join(lines) + "\n"

    def apply_firewall_blocks(
        self,
        ips_v4: List[str],
        ips_v6: List[str],
        cidrs_v4: List[str],
        cidrs_v6: List[str],
        dry_run: bool = False,
    ) -> Dict[str, object]:
        v4_all = cidrs_v4 + ips_v4
        v6_all = cidrs_v6 + ips_v6
        backend = self._backend()

        if dry_run:
            return {
                "status": "dry_run",
                "backend": backend if backend != "none" else "ipset_iptables",
                "ipv4_entries": len(v4_all),
                "ipv6_entries": len(v6_all),
            }

        if not self.is_admin():
            raise PermissionError("Root privileges required to update Linux firewall rules.")
        if backend == "none":
            raise RuntimeError("Neither ipset+iptables nor nftables (nft) is installed.")

        if backend == "nftables":
            nft_script = self.build_nftables_script(v4_all, v6_all)
            subprocess.run(["nft", "-f", "-"], input=nft_script, text=True, check=True)
            return {
                "status": "applied",
                "backend": "nftables",
                "ipv4_entries": len(v4_all),
                "ipv6_entries": len(v6_all),
            }

        # ipset + iptables backend
        v4_script, v4_sets = self.build_ipset_restore_script(v4_all, "inet", "fireblock-v4")
        if v4_script:
            subprocess.run(["ipset", "restore"], input=v4_script, text=True, check=True)
            for sname in v4_sets:
                self._ensure_iptables_set_rules("iptables", sname)

        v6_script, v6_sets = self.build_ipset_restore_script(v6_all, "inet6", "fireblock-v6")
        if v6_script and shutil.which("ip6tables"):
            subprocess.run(["ipset", "restore"], input=v6_script, text=True, check=True)
            for sname in v6_sets:
                self._ensure_iptables_set_rules("ip6tables", sname)

        expected_sets = set(v4_sets + v6_sets)
        if shutil.which("ipset"):
            result = subprocess.run(["ipset", "list", "-n"], capture_output=True, text=True, check=False)
            if result.returncode == 0:
                for name in result.stdout.splitlines():
                    set_name = name.strip()
                    if not set_name.startswith(("fireblock-v4-", "fireblock-v6-")) or set_name in expected_sets:
                        continue
                    bin_name = "ip6tables" if set_name.startswith("fireblock-v6-") else "iptables"
                    if shutil.which(bin_name):
                        for chain, direction in (("INPUT", "src"), ("OUTPUT", "dst")):
                            subprocess.run(
                                [
                                    bin_name,
                                    "-D",
                                    chain,
                                    "-m",
                                    "set",
                                    "--match-set",
                                    set_name,
                                    direction,
                                    "-j",
                                    "DROP",
                                ],
                                stderr=subprocess.DEVNULL,
                                check=False,
                            )
                    subprocess.run(["ipset", "destroy", set_name], stderr=subprocess.DEVNULL, check=False)

        self._persist_iptables()
        return {
            "status": "applied",
            "backend": "ipset_iptables",
            "ipv4_entries": len(v4_all),
            "ipv6_entries": len(v6_all),
            "sets": v4_sets + v6_sets,
        }

    def _ensure_iptables_set_rules(self, bin_name: str, set_name: str) -> None:
        # Remove existing references first to avoid duplicates, then insert at top.
        # Note: INPUT drops matching source (`src`), OUTPUT drops matching destination (`dst`).
        for chain, direction in (("INPUT", "src"), ("OUTPUT", "dst")):
            subprocess.run(
                [bin_name, "-D", chain, "-m", "set", "--match-set", set_name, direction, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            subprocess.run(
                [bin_name, "-I", chain, "-m", "set", "--match-set", set_name, direction, "-j", "DROP"],
                check=True,
            )

    def _persist_iptables(self) -> None:
        iptables_dir = Path("/etc/iptables")
        if iptables_dir.is_dir():
            res4 = subprocess.run(["iptables-save"], capture_output=True, text=True, check=False)
            if res4.returncode == 0:
                (iptables_dir / "rules.v4").write_text(res4.stdout, encoding="utf-8")
            if shutil.which("ip6tables-save"):
                res6 = subprocess.run(["ip6tables-save"], capture_output=True, text=True, check=False)
                if res6.returncode == 0:
                    (iptables_dir / "rules.v6").write_text(res6.stdout, encoding="utf-8")
        if shutil.which("ipset"):
            res_ipset = subprocess.run(["ipset", "save"], capture_output=True, text=True, check=False)
            if res_ipset.returncode == 0 and Path("/etc/iptables").is_dir():
                Path("/etc/iptables/ipset.rules").write_text(res_ipset.stdout, encoding="utf-8")

    def apply_common_rules(self, dry_run: bool = False) -> Dict[str, object]:
        """Apply baseline Linux iptables hardening rules in a dedicated chain."""
        rules = [
            ["iptables", "-N", "fireblock-hardening"],
            ["iptables", "-F", "fireblock-hardening"],
            ["iptables", "-A", "fireblock-hardening", "-i", "lo", "-j", "RETURN"],
            ["iptables", "-A", "fireblock-hardening", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
            ["iptables", "-A", "fireblock-hardening", "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"],
            ["iptables", "-A", "fireblock-hardening", "-p", "tcp", "--tcp-flags", "ALL", "NONE", "-j", "DROP"],
            ["iptables", "-A", "fireblock-hardening", "-p", "tcp", "--tcp-flags", "ALL", "ALL", "-j", "DROP"],
            ["iptables", "-A", "fireblock-hardening", "-p", "tcp", "--tcp-flags", "SYN,FIN", "SYN,FIN", "-j", "DROP"],
            ["iptables", "-A", "fireblock-hardening", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN,RST", "-j", "DROP"],
            ["iptables", "-A", "fireblock-hardening", "-p", "icmp", "-m", "limit", "--limit", "2/s", "--limit-burst", "4", "-j", "RETURN"],
            ["iptables", "-A", "fireblock-hardening", "-p", "icmp", "-j", "DROP"],
            ["iptables", "-A", "fireblock-hardening", "-j", "RETURN"],
        ]
        if dry_run:
            return {"status": "dry_run", "rules_count": len(rules)}
        if not self.is_admin():
            raise PermissionError("Root privileges required to apply Linux firewall hardening.")
        if not shutil.which("iptables"):
            raise RuntimeError("iptables is not installed.")

        # Ensure chain exists cleanly and is hooked once into INPUT
        subprocess.run(["iptables", "-D", "INPUT", "-j", "fireblock-hardening"], stderr=subprocess.DEVNULL, check=False)
        for cmd in rules:
            # `-N` returns 1 if chain already exists; ignore error on creation
            allow_fail = cmd[1] == "-N"
            subprocess.run(cmd, stderr=subprocess.DEVNULL if allow_fail else None, check=not allow_fail)
        subprocess.run(["iptables", "-I", "INPUT", "-j", "fireblock-hardening"], check=True)
        self._persist_iptables()
        return {"status": "applied", "rules_count": len(rules)}

    def remove_firewall_blocks(self, dry_run: bool = False) -> Dict[str, object]:
        backend = self._backend()
        if dry_run:
            return {"status": "dry_run", "backend": backend}
        if not self.is_admin():
            raise PermissionError("Root privileges required to remove Linux firewall rules.")

        removed_sets: List[str] = []
        if shutil.which("nft"):
            subprocess.run(["nft", "delete", "table", "inet", "fireblock"], stderr=subprocess.DEVNULL, check=False)

        if shutil.which("iptables"):
            subprocess.run(["iptables", "-D", "INPUT", "-j", "fireblock-hardening"], stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["iptables", "-F", "fireblock-hardening"], stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["iptables", "-X", "fireblock-hardening"], stderr=subprocess.DEVNULL, check=False)

        if shutil.which("ipset"):
            res = subprocess.run(["ipset", "list", "-n"], capture_output=True, text=True, check=False)
            for name in res.stdout.splitlines():
                sname = name.strip()
                if not sname.startswith("fireblock-"):
                    continue
                bin_name = "ip6tables" if sname.startswith("fireblock-v6") else "iptables"
                if shutil.which(bin_name):
                    for chain, direction in (("INPUT", "src"), ("OUTPUT", "dst")):
                        subprocess.run(
                            [bin_name, "-D", chain, "-m", "set", "--match-set", sname, direction, "-j", "DROP"],
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                subprocess.run(["ipset", "destroy", sname], stderr=subprocess.DEVNULL, check=False)
                removed_sets.append(sname)

        self._persist_iptables()
        return {"status": "removed", "removed_sets": removed_sets}

    def status(self) -> Dict[str, object]:
        hosts_path = self.hosts_file_path()
        hosts_count = 0
        hosts_entries: List[Dict[str, str]] = []
        if hosts_path.is_file():
            content = hosts_path.read_text(encoding="utf-8", errors="ignore")
            hosts_count = count_hosts_blocked_domains(content)
            hosts_entries = read_managed_hosts_entries(content)

        active_sets: List[str] = []
        active_firewall_entries: set[str] = set()
        active_firewall_rules = 0
        firewall_status_error: Optional[str] = None
        backend = self._backend()
        if shutil.which("ipset"):
            res = subprocess.run(["ipset", "list", "-n"], capture_output=True, text=True, check=False)
            if res.returncode == 0:
                active_sets = [
                    line.strip()
                    for line in res.stdout.splitlines()
                    if line.strip().startswith(("fireblock-v4-", "fireblock-v6-"))
                ]
                for set_name in active_sets:
                    bin_name = "ip6tables" if set_name.startswith("fireblock-v6-") else "iptables"
                    if not shutil.which(bin_name):
                        continue
                    directions = (("INPUT", "src"), ("OUTPUT", "dst"))
                    if not all(
                        subprocess.run(
                            [
                                bin_name,
                                "-C",
                                chain,
                                "-m",
                                "set",
                                "--match-set",
                                set_name,
                                direction,
                                "-j",
                                "DROP",
                            ],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        ).returncode == 0
                        for chain, direction in directions
                    ):
                        continue
                    active_firewall_rules += 2
                    set_result = subprocess.run(
                        ["ipset", "save", set_name],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if set_result.returncode == 0:
                        for line in set_result.stdout.splitlines():
                            match = re.match(rf"^add\s+{re.escape(set_name)}\s+(\S+)", line.strip())
                            if match:
                                active_firewall_entries.add(match.group(1))
            else:
                firewall_status_error = res.stderr.strip() or "Unable to list Fireblock IP sets."

        if backend == "nftables" and shutil.which("nft"):
            result = subprocess.run(
                ["nft", "list", "table", "inet", "fireblock"],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode == 0:
                active_firewall_rules = len(re.findall(r"\bdrop\b", result.stdout))
                for block in re.findall(r"elements\s*=\s*\{([^}]*)\}", result.stdout, re.DOTALL):
                    active_firewall_entries.update(
                        value.strip() for value in block.replace("\n", " ").split(",") if value.strip()
                    )
            else:
                firewall_status_error = result.stderr.strip() or "Unable to inspect the Fireblock nftables table."
        elif backend == "none":
            active_firewall_rules = -1
            firewall_status_error = "No supported Linux firewall backend is installed."

        status: Dict[str, object] = {
            "os": self.name,
            "is_admin": self.is_admin(),
            "backend": backend,
            "hosts_path": str(hosts_path),
            "hosts_blocked_domains": hosts_count,
            "active_hosts_entries": hosts_entries,
            "active_ipsets": active_sets,
            "active_firewall_entries": sorted(active_firewall_entries),
            "active_firewall_rules": active_firewall_rules,
        }
        if firewall_status_error:
            status["firewall_status_error"] = firewall_status_error
        return status
