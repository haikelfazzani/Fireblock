"""Command-line interface for Fireblock (works on both Linux and Windows)."""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set

from . import __version__
from .aggregator import aggregate_threats, find_local_matches, load_saved_indicators
from .config import FireblockConfig, load_config
from .models import CheckResult
from .os_adapters import get_platform_adapter
from .platforms_intel import check_target_across_platforms
from .sources import BUILTIN_FEEDS, build_custom_feed_sources
from .web_api import firewall_parts, read_local_rules


def _parse_csv_set(value: Optional[str]) -> Optional[Set[str]]:
    if not value:
        return None
    items = {part.strip().lower() for part in value.split(",") if part.strip()}
    return items or None


def _cmd_sources(cfg: FireblockConfig, as_json: bool) -> int:
    feeds = list(BUILTIN_FEEDS) + build_custom_feed_sources(cfg.custom_feeds)
    platforms = [
        {
            "name": "virustotal",
            "category": "malware/phishing/reputation",
            "auth": "VIRUSTOTAL_API_KEY",
            "configured": bool(cfg.virustotal_api_key),
            "mode": "check + optional VT Intelligence feed",
        },
        {
            "name": "abuseipdb",
            "category": "malware/suspicious",
            "auth": "ABUSEIPDB_API_KEY",
            "configured": bool(cfg.abuseipdb_api_key),
            "mode": "blacklist feed + IP check",
        },
        {
            "name": "alienvault_otx",
            "category": "malware/phishing",
            "auth": "OTX_API_KEY (optional for check)",
            "configured": bool(cfg.otx_api_key),
            "mode": "subscribed pulses feed + IP/domain check",
        },
        {
            "name": "threatfox_api",
            "category": "malware/c2",
            "auth": "ABUSECH_AUTH_KEY",
            "configured": bool(cfg.abusech_auth_key),
            "mode": "recent IOC feed",
        },
        {
            "name": "urlhaus_hostfile",
            "category": "malware",
            "auth": "ABUSECH_AUTH_KEY",
            "configured": bool(cfg.abusech_auth_key),
            "mode": "malware domain hostfile",
        },
        {
            "name": "phishstats",
            "category": "phishing",
            "auth": "PHISHSTATS_API_KEY (optional)",
            "configured": True,
            "mode": "recent phishing feed + IP check",
        },
        {
            "name": "shodan_internetdb",
            "category": "suspicious/vulns",
            "auth": "none",
            "configured": True,
            "mode": "IP check",
        },
    ]

    if as_json:
        print(
            json.dumps(
                {
                    "feeds": [
                        {
                            "name": f.name,
                            "category": f.category,
                            "kind": f.kind,
                            "url": f.url,
                            "description": f.description,
                        }
                        for f in feeds
                    ],
                    "security_platforms": platforms,
                },
                indent=2,
            )
        )
        return 0

    print("=== Online Threat Directories & Feeds ===")
    for f in feeds:
        print(f"  - {f.name:<30} [{f.category:<10}] ({f.kind:<5}) {f.description}")
    print("\n=== Security Platform Integrations ===")
    for p in platforms:
        state = "CONFIGURED" if p["configured"] else f"set {p['auth']}"
        print(f"  - {p['name']:<20} [{p['mode']}] -> {state}")
    return 0


def _cmd_fetch(args: argparse.Namespace, cfg: FireblockConfig) -> int:
    categories = _parse_csv_set(args.categories)
    sources = _parse_csv_set(args.sources)
    report = aggregate_threats(
        cfg,
        categories=categories,
        source_names=sources,
        include_platforms=not args.no_platforms,
        save_outputs=not args.no_save,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "counts": {
                        "ips_v4": len(report.ips_v4),
                        "ips_v6": len(report.ips_v6),
                        "cidrs_v4": len(report.cidrs_v4),
                        "cidrs_v6": len(report.cidrs_v6),
                        "domains": len(report.domains),
                    },
                    "sources": report.source_stats,
                    "errors": report.errors,
                    "output_dir": str(cfg.data_dir),
                },
                indent=2,
            )
        )
        return 0

    print("=== Fireblock Threat Fetch Summary ===")
    for name, st in report.source_stats.items():
        status = st.get("status")
        count = st.get("count", 0)
        note = st.get("note") or st.get("error") or ""
        suffix = f" ({note})" if note else ""
        print(f"  {name:<30} {status:<8} {count:>7} indicators{suffix}")
    print("\nAggregated & Deduplicated Totals:")
    print(f"  IPv4 addresses : {len(report.ips_v4)}")
    print(f"  IPv6 addresses : {len(report.ips_v6)}")
    print(f"  IPv4 CIDRs     : {len(report.cidrs_v4)}")
    print(f"  IPv6 CIDRs     : {len(report.cidrs_v6)}")
    print(f"  Domains        : {len(report.domains)}")
    if not args.no_save:
        print(f"  Saved to       : {cfg.data_dir}")
    return 0


def _cmd_check(args: argparse.Namespace, cfg: FireblockConfig) -> int:
    targets: List[str] = list(args.targets or [])
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            print(f"Error: target file not found: {path}", file=sys.stderr)
            return 1
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            item = line.split("#", 1)[0].strip()
            if item:
                targets.append(item)

    if not targets:
        print("Error: specify at least one IP or domain (or --file).", file=sys.stderr)
        return 1

    results: List[CheckResult] = []
    for target in targets:
        local = find_local_matches(target, cfg.data_dir)
        results.append(check_target_across_platforms(target, cfg, local_matches=local))

    if args.json:
        payload = [
            {
                "target": r.target,
                "kind": r.kind,
                "overall_verdict": r.overall_verdict,
                "local_matches": r.local_matches,
                "platforms": [
                    {
                        "platform": p.platform,
                        "verdict": p.verdict,
                        "malicious_count": p.malicious_count,
                        "suspicious_count": p.suspicious_count,
                        "confidence_score": p.confidence_score,
                        "country": p.country,
                        "asn_owner": p.asn_owner,
                        "tags": p.tags,
                        "details": p.details,
                        "error": p.error,
                    }
                    for p in r.platform_verdicts
                ],
            }
            for r in results
        ]
        print(json.dumps(payload, indent=2))
        return 0

    for r in results:
        print(f"Target: {r.target} ({r.kind}) -> OVERALL: {r.overall_verdict.upper()}")
        if r.local_matches:
            print(f"  Local blocklists : {', '.join(r.local_matches)}")
        for p in r.platform_verdicts:
            extra = []
            if p.malicious_count:
                extra.append(f"malicious={p.malicious_count}")
            if p.suspicious_count:
                extra.append(f"suspicious={p.suspicious_count}")
            if p.confidence_score is not None:
                extra.append(f"score={p.confidence_score}")
            if p.country:
                extra.append(f"country={p.country}")
            if p.asn_owner:
                extra.append(f"asn={p.asn_owner}")
            if p.tags:
                extra.append(f"tags={','.join(p.tags[:5])}")
            if p.error:
                extra.append(f"note={p.error}")
            detail_str = f" ({'; '.join(extra)})" if extra else ""
            print(f"  - {p.platform:<18}: {p.verdict}{detail_str}")
    return 0


def _apply_from_saved(args: argparse.Namespace, cfg: FireblockConfig) -> int:
    adapter = get_platform_adapter(args.os)
    local_rules = read_local_rules(cfg.data_dir)
    blocked_hosts = local_rules["blocked_hosts"]
    blocked_firewall = local_rules["blocked_firewall"]
    assert isinstance(blocked_hosts, dict)
    assert isinstance(blocked_firewall, list)
    if not any([blocked_hosts, blocked_firewall]) and not args.common_rules:
        print("No explicitly blocked entries are saved. Review indicators and block targets individually first.", file=sys.stderr)
        return 1

    apply_ips = args.all or args.ips
    apply_ranges = args.all or args.ranges
    apply_hosts = args.all or args.hosts
    apply_common = args.all or args.common_rules
    if not any([apply_ips, apply_ranges, apply_hosts, apply_common]):
        apply_ips = apply_ranges = apply_hosts = True

    results: Dict[str, object] = {"os": adapter.name}
    if apply_hosts and blocked_hosts:
        domains = sorted(str(domain) for domain in blocked_hosts)
        mappings = {str(domain): str(address) for domain, address in blocked_hosts.items()}
        results["hosts"] = adapter.apply_hosts(domains, dry_run=args.dry_run, mappings=mappings)
    if apply_ips or apply_ranges:
        selected_firewall = [
            str(value) for value in blocked_firewall
            if ("/" not in str(value) and apply_ips) or ("/" in str(value) and apply_ranges)
        ]
        if selected_firewall:
            results["firewall"] = adapter.apply_firewall_blocks(
                *firewall_parts(selected_firewall),
                dry_run=args.dry_run,
            )
    if apply_common:
        results["common_rules"] = adapter.apply_common_rules(dry_run=args.dry_run)

    print(json.dumps(results, indent=2))
    return 0


def _cmd_update(args: argparse.Namespace, cfg: FireblockConfig) -> int:
    categories = _parse_csv_set(args.categories)
    sources = _parse_csv_set(args.sources)
    report = aggregate_threats(
        cfg,
        categories=categories,
        source_names=sources,
        include_platforms=not args.no_platforms,
        save_outputs=not args.dry_run,
    )
    out: Dict[str, object] = {
        "fetched": {
            "ips_v4": len(report.ips_v4),
            "ips_v6": len(report.ips_v6),
            "cidrs_v4": len(report.cidrs_v4),
            "cidrs_v6": len(report.cidrs_v6),
            "domains": len(report.domains),
            "errors": report.errors,
        },
        "saved": not args.dry_run,
        "message": "Feed indicators are for review only; update never modifies hosts or firewall rules.",
    }

    print(json.dumps(out, indent=2))
    return 0


def _cmd_status(args: argparse.Namespace, cfg: FireblockConfig) -> int:
    adapter = get_platform_adapter(args.os)
    saved = load_saved_indicators(cfg.data_dir)
    info = {
        "version": __version__,
        "platform": adapter.status(),
        "saved_data_dir": str(cfg.data_dir),
        "saved_counts": {
            "ips_v4": len(saved.ips_v4),
            "ips_v6": len(saved.ips_v6),
            "cidrs_v4": len(saved.cidrs_v4),
            "cidrs_v6": len(saved.cidrs_v6),
            "domains": len(saved.domains),
        },
        "configured_api_keys": {
            "virustotal": bool(cfg.virustotal_api_key),
            "abuseipdb": bool(cfg.abuseipdb_api_key),
            "alienvault_otx": bool(cfg.otx_api_key),
            "abusech": bool(cfg.abusech_auth_key),
            "phishstats": bool(cfg.phishstats_api_key),
        },
    }
    print(json.dumps(info, indent=2))
    return 0


def _cmd_unblock(args: argparse.Namespace) -> int:
    adapter = get_platform_adapter(args.os)
    do_hosts = args.all or args.hosts or (not args.hosts and not args.firewall)
    do_fw = args.all or args.firewall or (not args.hosts and not args.firewall)
    out: Dict[str, object] = {"os": adapter.name}
    if do_hosts:
        out["hosts"] = adapter.remove_hosts(dry_run=args.dry_run)
    if do_fw:
        out["firewall"] = adapter.remove_firewall_blocks(dry_run=args.dry_run)
    print(json.dumps(out, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fireblock",
        description="Fireblock: Cross-platform (Linux & Windows) threat-intelligence blocker & IP/domain scanner.",
    )
    parser.add_argument("--version", action="version", version=f"Fireblock {__version__}")
    parser.add_argument("--config", help="Path to optional fireblock.json configuration file")
    parser.add_argument("--os", choices=["linux", "windows"], help="Override OS adapter (for testing/dry-run)")

    sub = parser.add_subparsers(dest="command", required=True)

    # sources
    p_sources = sub.add_parser("sources", help="List online threat directories & security platform integrations")
    p_sources.add_argument("--json", action="store_true", help="Output JSON")

    # fetch
    p_fetch = sub.add_parser("fetch", help="Fetch and aggregate suspicious, malware, and phishing indicators")
    p_fetch.add_argument("--categories", help="Comma-separated categories: malware,phishing,c2,bruteforce,suspicious")
    p_fetch.add_argument("--sources", help="Comma-separated feed names")
    p_fetch.add_argument("--no-platforms", action="store_true", help="Skip API-backed security platforms")
    p_fetch.add_argument("--no-save", action="store_true", help="Do not write data/ output files")
    p_fetch.add_argument("--json", action="store_true", help="Output JSON")

    # check
    p_check = sub.add_parser("check", help="Check IP(s) or domain(s) against VirusTotal, AbuseIPDB, OTX, PhishStats & Shodan")
    p_check.add_argument("targets", nargs="*", help="IP addresses or domains to inspect")
    p_check.add_argument("--file", help="File containing IPs/domains (one per line)")
    p_check.add_argument("--json", action="store_true", help="Output JSON")

    # apply
    p_apply = sub.add_parser("apply", help="Apply saved threat lists to Linux or Windows firewall and hosts file")
    p_apply.add_argument("--ips", action="store_true", help="Block single IPs in firewall")
    p_apply.add_argument("--ranges", action="store_true", help="Block CIDR ranges in firewall")
    p_apply.add_argument("--hosts", action="store_true", help="Block phishing/malware domains in hosts file")
    p_apply.add_argument("--common-rules", action="store_true", help="Apply baseline OS firewall hardening rules")
    p_apply.add_argument("--all", action="store_true", help="Apply IPs, ranges, hosts, and common rules")
    p_apply.add_argument("--dry-run", action="store_true", help="Preview changes without modifying system")

    # update
    p_update = sub.add_parser("update", help="Fetch threat indicators for review; does not change hosts or firewall")
    p_update.add_argument("--categories", help="Comma-separated categories: malware,phishing,c2,bruteforce,suspicious")
    p_update.add_argument("--sources", help="Comma-separated feed names")
    p_update.add_argument("--no-platforms", action="store_true", help="Skip API-backed security platforms")
    p_update.add_argument("--dry-run", action="store_true", help="Fetch indicators without saving the report")

    # status
    sub.add_parser("status", help="Show OS adapter, active firewall/hosts state, and saved counts")

    # unblock
    p_unblock = sub.add_parser("unblock", help="Remove Fireblock rules from firewall and hosts file")
    p_unblock.add_argument("--hosts", action="store_true", help="Remove Fireblock hosts entries")
    p_unblock.add_argument("--firewall", action="store_true", help="Remove Fireblock firewall rules")
    p_unblock.add_argument("--all", action="store_true", help="Remove both hosts and firewall entries")
    p_unblock.add_argument("--dry-run", action="store_true", help="Preview removal without modifying system")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(config_path=Path(args.config) if args.config else None)

    try:
        if args.command == "sources":
            return _cmd_sources(cfg, args.json)
        if args.command == "fetch":
            return _cmd_fetch(args, cfg)
        if args.command == "check":
            return _cmd_check(args, cfg)
        if args.command == "apply":
            return _apply_from_saved(args, cfg)
        if args.command == "update":
            return _cmd_update(args, cfg)
        if args.command == "status":
            return _cmd_status(args, cfg)
        if args.command == "unblock":
            return _cmd_unblock(args)
    except PermissionError as exc:
        print(f"Permission error: {exc}", file=sys.stderr)
        return 13
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0
