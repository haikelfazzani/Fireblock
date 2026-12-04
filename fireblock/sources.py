"""Catalog and parsers for online malware, phishing, C2, and suspicious IP/domain directories."""

import json
from typing import Dict, List

from .models import FeedSource, ThreatIndicator
from .validators import (
    extract_from_url,
    parse_adblock_or_hosts_line,
    parse_ip,
    parse_network,
    strip_comment,
)

BUILTIN_FEEDS: List[FeedSource] = [
    FeedSource(
        name="ipsum",
        url="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        category="suspicious",
        kind="ip",
        parser="ipsum",
        description="IPsum aggregated threat intelligence IPs ranked by blacklist hit count",
    ),
    FeedSource(
        name="feodo_tracker",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        category="c2",
        kind="ip",
        parser="plain_ip",
        description="abuse.ch Feodo Tracker recommended botnet C2 IP blocklist",
    ),
    FeedSource(
        name="threatfox_ips",
        url="https://raw.githubusercontent.com/elliotwutingfeng/ThreatFox-IOC-IPs/main/ips.txt",
        category="malware",
        kind="ip",
        parser="plain_ip",
        description="abuse.ch ThreatFox malware IOC IP mirror",
    ),
    FeedSource(
        name="firehol_level1",
        url="https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        category="malware",
        kind="mixed",
        parser="netset",
        description="FireHOL Level 1 aggregated high-confidence attacker & malware IP/CIDR list",
    ),
    FeedSource(
        name="spamhaus_drop_v4",
        url="https://www.spamhaus.org/drop/drop.txt",
        category="malware",
        kind="cidr",
        parser="spamhaus_drop",
        description="Spamhaus DROP hijacked/cybercrime IPv4 netblocks",
    ),
    FeedSource(
        name="spamhaus_drop_v6",
        url="https://www.spamhaus.org/drop/drop_v6.json",
        category="malware",
        kind="cidr",
        parser="spamhaus_json",
        description="Spamhaus DROP IPv6 malicious netblocks (JSON)",
    ),
    FeedSource(
        name="emerging_threats_compromised",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        category="malware",
        kind="ip",
        parser="plain_ip",
        description="Proofpoint Emerging Threats known compromised host IPs",
    ),
    FeedSource(
        name="blocklist_de",
        url="https://lists.blocklist.de/lists/all.txt",
        category="bruteforce",
        kind="ip",
        parser="plain_ip",
        description="Blocklist.de active attackers (SSH, mail, Apache, FTP, bots)",
    ),
    FeedSource(
        name="cins_army",
        url="https://cinsscore.com/list/ci-badguys.txt",
        category="suspicious",
        kind="ip",
        parser="plain_ip",
        description="CINS Army active malicious & scanning IP addresses",
    ),
    FeedSource(
        name="binary_defense",
        url="https://www.binarydefense.com/banlist.txt",
        category="suspicious",
        kind="ip",
        parser="plain_ip",
        description="Binary Defense Artillery Threat Intelligence banlist",
    ),
    FeedSource(
        name="greensnow",
        url="https://blocklist.greensnow.co/greensnow.txt",
        category="bruteforce",
        kind="ip",
        parser="plain_ip",
        description="GreenSnow real-time port-scan and brute-force IP blocklist",
    ),
    FeedSource(
        name="threatview_ips",
        url="https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
        category="c2",
        kind="ip",
        parser="plain_ip",
        description="ThreatView high-confidence C2 and malicious IP feed",
    ),
    FeedSource(
        name="openphish",
        url="https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        category="phishing",
        kind="mixed",
        parser="urls_to_indicators",
        description="OpenPhish community phishing URL feed (extracts phishing IPs & domains)",
    ),
    FeedSource(
        name="phishstats_recent",
        url="https://api.phishstats.info/api/phishing?_where=(score,gt,5)&_sort=-id&_size=100",
        category="phishing",
        kind="mixed",
        parser="phishstats_json",
        description="PhishStats high-score active phishing IPs & domains",
    ),
    FeedSource(
        name="phishing_army",
        url="https://phishing.army/download/phishing_army_blocklist.txt",
        category="phishing",
        kind="domain",
        parser="hosts_file",
        description="Phishing Army curated phishing domains blocklist",
    ),
]


def parse_feed_payload(
    source: FeedSource,
    payload: str,
    ipsum_min_score: int = 2,
) -> List[ThreatIndicator]:
    """Parse raw feed text or JSON into normalized ThreatIndicator objects."""
    parser = source.parser
    if parser == "ipsum":
        return _parse_ipsum(source, payload, ipsum_min_score)
    if parser in ("plain_ip", "netset", "spamhaus_drop"):
        return _parse_ip_or_netset(source, payload)
    if parser == "spamhaus_json":
        return _parse_spamhaus_json(source, payload)
    if parser == "urls_to_indicators":
        return _parse_urls(source, payload)
    if parser == "hosts_file":
        return _parse_hosts(source, payload)
    if parser == "phishstats_json":
        return _parse_phishstats_json(source, payload)
    return _parse_ip_or_netset(source, payload)


def _parse_ipsum(source: FeedSource, payload: str, min_score: int) -> List[ThreatIndicator]:
    results: List[ThreatIndicator] = []
    for raw_line in payload.splitlines():
        line = strip_comment(raw_line)
        if not line:
            continue
        parts = line.split()
        ip_obj = parse_ip(parts[0])
        if ip_obj is None:
            continue
        score = None
        if len(parts) >= 2:
            try:
                score = int(parts[1])
            except ValueError:
                score = None
        if score is not None and score < min_score:
            continue
        results.append(
            ThreatIndicator(
                value=str(ip_obj),
                kind="ip",
                category=source.category,
                source=source.name,
                confidence=min(100, score * 15) if score is not None else None,
                tags=[f"ipsum_hits:{score}"] if score is not None else [],
            )
        )
    return results


def _parse_ip_or_netset(source: FeedSource, payload: str) -> List[ThreatIndicator]:
    results: List[ThreatIndicator] = []
    for raw_line in payload.splitlines():
        line = strip_comment(raw_line)
        if not line:
            continue
        token = line.split()[0]
        net = parse_network(token)
        if net is not None:
            # Collapse /32 IPv4 and /128 IPv6 to plain IP indicators
            if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
                ip_obj = parse_ip(str(net.network_address))
                if ip_obj is not None:
                    results.append(
                        ThreatIndicator(
                            value=str(ip_obj),
                            kind="ip",
                            category=source.category,
                            source=source.name,
                        )
                    )
            else:
                results.append(
                    ThreatIndicator(
                        value=str(net),
                        kind="cidr",
                        category=source.category,
                        source=source.name,
                    )
                )
            continue

        ip_obj = parse_ip(token)
        if ip_obj is not None:
            results.append(
                ThreatIndicator(
                    value=str(ip_obj),
                    kind="ip",
                    category=source.category,
                    source=source.name,
                )
            )
    return results


def _parse_spamhaus_json(source: FeedSource, payload: str) -> List[ThreatIndicator]:
    """Parse Spamhaus NDJSON or JSON array containing 'cidr' keys."""
    results: List[ThreatIndicator] = []
    for raw_line in payload.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        entries = obj if isinstance(obj, list) else [obj]
        for item in entries:
            if not isinstance(item, dict):
                continue
            cidr_val = item.get("cidr")
            if not isinstance(cidr_val, str):
                continue
            net = parse_network(cidr_val)
            if net is not None:
                results.append(
                    ThreatIndicator(
                        value=str(net),
                        kind="cidr",
                        category=source.category,
                        source=source.name,
                        tags=[str(item.get("sblid", ""))] if item.get("sblid") else [],
                    )
                )
    return results


def _parse_urls(source: FeedSource, payload: str) -> List[ThreatIndicator]:
    results: List[ThreatIndicator] = []
    for raw_line in payload.splitlines():
        line = strip_comment(raw_line)
        if not line:
            continue
        kind, val = extract_from_url(line)
        if kind and val:
            results.append(
                ThreatIndicator(
                    value=val,
                    kind=kind,
                    category=source.category,
                    source=source.name,
                )
            )
    return results


def _parse_hosts(source: FeedSource, payload: str) -> List[ThreatIndicator]:
    results: List[ThreatIndicator] = []
    for raw_line in payload.splitlines():
        domain = parse_adblock_or_hosts_line(raw_line)
        if domain:
            results.append(
                ThreatIndicator(
                    value=domain,
                    kind="domain",
                    category=source.category,
                    source=source.name,
                )
            )
    return results


def _parse_phishstats_json(source: FeedSource, payload: str) -> List[ThreatIndicator]:
    results: List[ThreatIndicator] = []
    try:
        records = json.loads(payload)
    except json.JSONDecodeError:
        return results
    if not isinstance(records, list):
        return results

    for rec in records:
        if not isinstance(rec, dict):
            continue
        score = rec.get("score")
        confidence = int(min(100, float(score) * 10)) if isinstance(score, (int, float)) else None
        raw_ip = rec.get("ip")
        if isinstance(raw_ip, str):
            ip_obj = parse_ip(raw_ip)
            if ip_obj is not None:
                results.append(
                    ThreatIndicator(
                        value=str(ip_obj),
                        kind="ip",
                        category="phishing",
                        source=source.name,
                        confidence=confidence,
                        tags=["phishstats"],
                    )
                )
        for key in ("host", "domain", "url"):
            raw_val = rec.get(key)
            if not isinstance(raw_val, str) or not raw_val.strip():
                continue
            kind, extracted = extract_from_url(raw_val)
            if kind and extracted:
                results.append(
                    ThreatIndicator(
                        value=extracted,
                        kind=kind,
                        category="phishing",
                        source=source.name,
                        confidence=confidence,
                        tags=["phishstats"],
                    )
                )
                break
    return results


def build_custom_feed_sources(custom_defs: List[Dict[str, str]]) -> List[FeedSource]:
    """Convert user-defined JSON feed dictionaries into FeedSource objects."""
    feeds: List[FeedSource] = []
    for idx, item in enumerate(custom_defs):
        url = str(item.get("url", "")).strip()
        if not url:
            continue
        feeds.append(
            FeedSource(
                name=str(item.get("name") or f"custom_{idx}"),
                url=url,
                category=str(item.get("category") or "suspicious"),
                kind=str(item.get("kind") or "mixed"),
                parser=str(item.get("parser") or "netset"),
                description=str(item.get("description") or "User-configured custom threat feed"),
            )
        )
    return feeds
