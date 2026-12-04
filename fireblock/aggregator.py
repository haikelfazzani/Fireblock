"""Threat intelligence aggregation, deduplication, CIDR collapsing, and persistence."""

import ipaddress
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .config import FireblockConfig
from .http_client import fetch_text
from .models import AggregationReport, FeedSource, ThreatIndicator
from .platforms_intel import (
    fetch_abuseipdb_blacklist,
    fetch_otx_subscribed_pulses,
    fetch_threatfox_api,
    fetch_urlhaus_hostfile,
    fetch_virustotal_intelligence,
)
from .sources import BUILTIN_FEEDS, build_custom_feed_sources, parse_feed_payload
from .validators import collapse_networks, is_allowlisted, parse_domain, parse_ip, parse_network


EXCLUDED_FEED_PREFIXES = ("haikel_",)
EXCLUDED_FEED_URL_MARKERS = ("haikelfazzani",)


def is_excluded_source(name: str, url: str = "") -> bool:
    """Return True for deprecated haikel feed sources/URLs that must never be loaded."""
    lowered_name = name.strip().lower()
    lowered_url = url.strip().lower()
    return any(lowered_name.startswith(prefix) for prefix in EXCLUDED_FEED_PREFIXES) or any(
        marker in lowered_url for marker in EXCLUDED_FEED_URL_MARKERS
    )


def _fetch_single_feed(
    feed: FeedSource,
    timeout: int,
    ipsum_min_score: int,
) -> Tuple[str, List[ThreatIndicator], Optional[str]]:
    try:
        payload = fetch_text(feed.url, timeout=timeout)
        indicators = parse_feed_payload(feed, payload, ipsum_min_score=ipsum_min_score)
        return feed.name, indicators, None
    except Exception as exc:
        return feed.name, [], f"{feed.name}: {exc}"


def aggregate_threats(
    config: FireblockConfig,
    categories: Optional[Set[str]] = None,
    source_names: Optional[Set[str]] = None,
    include_platforms: bool = True,
    save_outputs: bool = True,
) -> AggregationReport:
    """Fetch all enabled directories and security platform feeds and normalize them."""
    feeds = list(BUILTIN_FEEDS) + build_custom_feed_sources(config.custom_feeds)
    selected_feeds = [
        f
        for f in feeds
        if f.enabled_by_default
        and not is_excluded_source(f.name, f.url)
        and (not categories or f.category in categories)
        and (not source_names or f.name in source_names)
    ]

    all_indicators: List[ThreatIndicator] = []
    source_stats: Dict[str, Dict[str, object]] = {}
    errors: List[str] = []

    with ThreadPoolExecutor(max_workers=config.max_workers) as pool:
        feed_futures = [
            pool.submit(_fetch_single_feed, feed, config.request_timeout, config.ipsum_min_score)
            for feed in selected_feeds
        ]
        platform_futures = {}
        if include_platforms and not source_names:
            platform_futures = {
                pool.submit(fetch_abuseipdb_blacklist, config): "abuseipdb_blacklist",
                pool.submit(fetch_otx_subscribed_pulses, config): "alienvault_otx",
                pool.submit(fetch_threatfox_api, config): "threatfox_api",
                pool.submit(fetch_urlhaus_hostfile, config): "urlhaus_hostfile",
                pool.submit(fetch_virustotal_intelligence, config): "virustotal_intel",
            }

        for fut in as_completed(feed_futures):
            name, indicators, err = fut.result()
            if err:
                errors.append(err)
                source_stats[name] = {"status": "error", "count": 0, "error": err}
            else:
                all_indicators.extend(indicators)
                source_stats[name] = {"status": "ok", "count": len(indicators)}

        for fut, pname in platform_futures.items():
            indicators, msg = fut.result()
            if msg:
                status = "skipped" if msg.startswith("skipped:") else "error"
                if status == "error":
                    errors.append(msg)
                source_stats[pname] = {"status": status, "count": len(indicators), "note": msg}
            else:
                all_indicators.extend(indicators)
                source_stats[pname] = {"status": "ok", "count": len(indicators)}

    v4_ips: Set[ipaddress.IPv4Address] = set()
    v6_ips: Set[ipaddress.IPv6Address] = set()
    v4_nets: Set[ipaddress.IPv4Network] = set()
    v6_nets: Set[ipaddress.IPv6Network] = set()
    domains: Set[str] = set()
    indicator_sources: Dict[str, List[str]] = {}

    for ind in all_indicators:
        if categories and ind.category not in categories:
            continue
        if is_allowlisted(ind.value, ind.kind, config.allowlist_ips, config.allowlist_domains):
            continue

        indicator_sources.setdefault(ind.value, [])
        if ind.source not in indicator_sources[ind.value]:
            indicator_sources[ind.value].append(ind.source)

        if ind.kind == "ip":
            ip_obj = parse_ip(ind.value)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                v4_ips.add(ip_obj)
            elif isinstance(ip_obj, ipaddress.IPv6Address):
                v6_ips.add(ip_obj)
        elif ind.kind == "cidr":
            net = parse_network(ind.value)
            if isinstance(net, ipaddress.IPv4Network):
                v4_nets.add(net)
            elif isinstance(net, ipaddress.IPv6Network):
                v6_nets.add(net)
        elif ind.kind == "domain":
            dom = parse_domain(ind.value)
            if dom:
                domains.add(dom)

    ips_v4, ips_v6, cidrs_v4, cidrs_v6 = collapse_networks(v4_ips, v4_nets, v6_ips, v6_nets)
    sorted_domains = sorted(domains)

    report = AggregationReport(
        ips_v4=ips_v4,
        ips_v6=ips_v6,
        cidrs_v4=cidrs_v4,
        cidrs_v6=cidrs_v6,
        domains=sorted_domains,
        source_stats=dict(sorted(source_stats.items())),
        errors=errors,
        indicator_sources=indicator_sources,
    )

    if save_outputs:
        write_aggregation_outputs(config.data_dir, report)

    return report


def write_aggregation_outputs(data_dir: Path, report: AggregationReport) -> None:
    """Persist aggregated threat indicators and summary JSON into data_dir."""
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "blocked_ips_v4.txt").write_text("\n".join(report.ips_v4) + ("\n" if report.ips_v4 else ""), encoding="utf-8")
    (data_dir / "blocked_ips_v6.txt").write_text("\n".join(report.ips_v6) + ("\n" if report.ips_v6 else ""), encoding="utf-8")
    (data_dir / "blocked_ranges_v4.txt").write_text("\n".join(report.cidrs_v4) + ("\n" if report.cidrs_v4 else ""), encoding="utf-8")
    (data_dir / "blocked_ranges_v6.txt").write_text("\n".join(report.cidrs_v6) + ("\n" if report.cidrs_v6 else ""), encoding="utf-8")
    (data_dir / "blocked_domains.txt").write_text("\n".join(report.domains) + ("\n" if report.domains else ""), encoding="utf-8")

    summary = {
        "counts": {
            "ips_v4": len(report.ips_v4),
            "ips_v6": len(report.ips_v6),
            "cidrs_v4": len(report.cidrs_v4),
            "cidrs_v6": len(report.cidrs_v6),
            "domains": len(report.domains),
        },
        "sources": report.source_stats,
        "errors": report.errors,
        "indicator_sources": report.indicator_sources,
    }
    (data_dir / "report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def load_saved_indicators(data_dir: Path) -> AggregationReport:
    """Load previously fetched threat lists from data_dir."""
    def _read_lines(filename: str) -> List[str]:
        path = data_dir / filename
        if not path.is_file():
            return []
        return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    report_path = data_dir / "report.json"
    source_stats: Dict[str, Dict[str, object]] = {}
    errors: List[str] = []
    indicator_sources: Dict[str, List[str]] = {}
    had_excluded = False
    if report_path.is_file():
        try:
            meta = json.loads(report_path.read_text(encoding="utf-8"))
            raw_stats = meta.get("sources", {}) or {}
            had_excluded = any(is_excluded_source(str(name)) for name in raw_stats)
            source_stats = {
                name: stat
                for name, stat in raw_stats.items()
                if not is_excluded_source(str(name))
            }
            raw_errors = meta.get("errors", []) or []
            errors = [
                err for err in raw_errors
                if not any(str(err).lower().startswith(f"{prefix}") for prefix in EXCLUDED_FEED_PREFIXES)
            ]
            raw_indicator_sources = meta.get("indicator_sources", {}) or {}
            for value, sources in raw_indicator_sources.items():
                if not isinstance(sources, list):
                    continue
                kept = [src for src in sources if not is_excluded_source(str(src))]
                if kept:
                    indicator_sources[str(value)] = kept
                elif len(sources) > 0:
                    had_excluded = True
        except (OSError, json.JSONDecodeError):
            pass

    ips_v4 = _read_lines("blocked_ips_v4.txt")
    ips_v6 = _read_lines("blocked_ips_v6.txt")
    cidrs_v4 = _read_lines("blocked_ranges_v4.txt")
    cidrs_v6 = _read_lines("blocked_ranges_v6.txt")
    domains = _read_lines("blocked_domains.txt")
    if had_excluded:
        valid_values = set(indicator_sources.keys())
        ips_v4 = [v for v in ips_v4 if v in valid_values]
        ips_v6 = [v for v in ips_v6 if v in valid_values]
        cidrs_v4 = [v for v in cidrs_v4 if v in valid_values]
        cidrs_v6 = [v for v in cidrs_v6 if v in valid_values]
        domains = [v for v in domains if v in valid_values]

    return AggregationReport(
        ips_v4=ips_v4,
        ips_v6=ips_v6,
        cidrs_v4=cidrs_v4,
        cidrs_v6=cidrs_v6,
        domains=domains,
        source_stats=source_stats,
        errors=errors,
        indicator_sources=indicator_sources,
    )


def find_local_matches(target: str, data_dir: Path) -> List[str]:
    """Check whether a target IP or domain exists in locally aggregated Fireblock feeds."""
    report = load_saved_indicators(data_dir)
    cleaned = target.strip().lower()
    if cleaned in report.indicator_sources:
        return list(report.indicator_sources[cleaned])

    matches: List[str] = []
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.version == 4:
            if cleaned in report.ips_v4:
                matches.append("local_blocked_ips_v4")
            for cidr in report.cidrs_v4:
                if ip_obj in ipaddress.ip_network(cidr, strict=False):
                    matches.append(f"local_cidr:{cidr}")
        else:
            if cleaned in report.ips_v6:
                matches.append("local_blocked_ips_v6")
            for cidr in report.cidrs_v6:
                if ip_obj in ipaddress.ip_network(cidr, strict=False):
                    matches.append(f"local_cidr:{cidr}")
    except ValueError:
        if cleaned in report.domains:
            matches.append("local_blocked_domains")
    return matches
