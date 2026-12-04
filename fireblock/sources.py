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


PLATFORM_FEED_METADATA: Dict[str, Dict[str, str]] = {
    "abuseipdb_blacklist": {
        "category": "suspicious",
        "kind": "ip",
        "description": "AbuseIPDB high-confidence malicious & abusive IP blacklist",
        "url": "https://api.abuseipdb.com/api/v2/blacklist",
    },
    "alienvault_otx": {
        "category": "threat",
        "kind": "mixed",
        "description": "AlienVault OTX subscribed threat intelligence pulses (IPs, CIDRs & domains)",
        "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
    },
    "threatfox_api": {
        "category": "malware",
        "kind": "mixed",
        "description": "abuse.ch ThreatFox recent malware & botnet C2 IOC export",
        "url": "https://threatfox-api.abuse.ch/api/v1/",
    },
    "urlhaus_hostfile": {
        "category": "malware",
        "kind": "domain",
        "description": "abuse.ch URLhaus active malware distribution hostfile",
        "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
    },
    "virustotal_intel": {
        "category": "malware",
        "kind": "mixed",
        "description": "VirusTotal Intelligence live hunt / threat feed (Enterprise API key)",
        "url": "https://www.virustotal.com/api/v3/intelligence/search",
    },
}


CURATED_HOST_LISTS: List[Dict[str, object]] = [
    {
        "id": "stalkerware_indicators",
        "name": "AssoEchap Stalkerware Indicators",
        "category": "threat",
        "description": "Known stalkerware and spyware command-and-control and distribution domains.",
        "url": "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts",
        "approx_count": 929,
        "size_label": "19.7 KB",
    },
    {
        "id": "phishing_new_today",
        "name": "Phishing.Database — Fresh Today",
        "category": "threat",
        "description": "Newly verified active phishing domains updated continuously throughout the day.",
        "url": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-NEW-today.txt",
        "approx_count": 50,
        "size_label": "< 5 KB",
    },
    {
        "id": "blocklistproject_ransomware",
        "name": "Blocklist Project — Ransomware",
        "category": "threat",
        "description": "Domains linked to ransomware distribution, payment portals, and infrastructure.",
        "url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt",
        "approx_count": 1904,
        "size_label": "66.8 KB",
    },
    {
        "id": "disconnect_malvertising",
        "name": "Disconnect.me — Malvertising",
        "category": "threat",
        "description": "Malicious advertising networks and drive-by redirect domains.",
        "url": "https://s3.amazonaws.com/lists.disconnect.me/simple_malvertising.txt",
        "approx_count": 2735,
        "size_label": "44.2 KB",
    },
    {
        "id": "anudeep_coinminer",
        "name": "Anudeep — CoinMiner",
        "category": "threat",
        "description": "In-browser cryptojacking scripts and unauthorized mining pool domains.",
        "url": "https://raw.githubusercontent.com/anudeepND/blacklist/master/CoinMiner.txt",
        "approx_count": 5830,
        "size_label": "147.5 KB",
    },
    {
        "id": "spam404_blacklist",
        "name": "Spam404 — Main Blacklist",
        "category": "threat",
        "description": "Curated malware, phishing, scam, and malicious service domains.",
        "url": "https://raw.githubusercontent.com/Spam404/lists/master/main-blacklist.txt",
        "approx_count": 8140,
        "size_label": "146.6 KB",
    },
    {
        "id": "dandelionsprout_antimalware",
        "name": "DandelionSprout — Anti-Malware",
        "category": "threat",
        "description": "Community-curated malware, PUP, fake tech-support, and scam domains.",
        "url": "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
        "approx_count": 11686,
        "size_label": "394.4 KB",
    },
    {
        "id": "stamparm_blackbook",
        "name": "Stamparm — Blackbook Malware",
        "category": "threat",
        "description": "Malware-linked domains aggregated from open threat intelligence feeds.",
        "url": "https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt",
        "approx_count": 18146,
        "size_label": "312.4 KB",
    },
    {
        "id": "antipopads",
        "name": "AntiPopAds — Pop-up & Adware Hosts",
        "category": "scam",
        "description": "Deceptive pop-up networks, adware redirects, and aggressive ad domains.",
        "url": "https://raw.githubusercontent.com/yhonay/antipopads/master/hosts",
        "approx_count": 755,
        "size_label": "18.1 KB",
    },
    {
        "id": "fademind_spam",
        "name": "FadeMind — Spam Hosts",
        "category": "scam",
        "description": "Compact list of known spam and unwanted promotional domains.",
        "url": "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Spam/hosts",
        "approx_count": 57,
        "size_label": "1.6 KB",
    },
    {
        "id": "fademind_risk",
        "name": "FadeMind — Risk Hosts",
        "category": "scam",
        "description": "Suspicious, high-risk, and potentially unwanted domains.",
        "url": "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Risk/hosts",
        "approx_count": 2189,
        "size_label": "58.2 KB",
    },
    {
        "id": "blocklistproject_crypto",
        "name": "Blocklist Project — Crypto",
        "category": "scam",
        "description": "Cryptojacking and fraudulent cryptocurrency-related domains.",
        "url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/crypto.txt",
        "approx_count": 1274,
        "size_label": "27.8 KB",
    },
    {
        "id": "blocklistproject_scam",
        "name": "Blocklist Project — Scam",
        "category": "scam",
        "description": "Known fraud, phishing-adjacent, and online scam domains.",
        "url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/scam.txt",
        "approx_count": 8527,
        "size_label": "223.7 KB",
    },
    {
        "id": "hagezi_native_winoffice",
        "name": "HaGeZi — Windows & Office Telemetry",
        "category": "telemetry",
        "description": "Microsoft Windows and Office native telemetry and diagnostics endpoints.",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
        "approx_count": 411,
        "size_label": "13.6 KB",
    },
    {
        "id": "windowsspyblocker_spy",
        "name": "WindowsSpyBlocker — Spy Telemetry",
        "category": "telemetry",
        "description": "Windows diagnostics, telemetry, and background tracking domains.",
        "url": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
        "approx_count": 347,
        "size_label": "12.4 KB",
    },
    {
        "id": "windowsspyblocker_extra",
        "name": "WindowsSpyBlocker — Extra Telemetry",
        "category": "telemetry",
        "description": "Extended Windows and third-party telemetry hosts.",
        "url": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/extra.txt",
        "approx_count": 399,
        "size_label": "15.5 KB",
    },
    {
        "id": "windowsspyblocker_update",
        "name": "WindowsSpyBlocker — Update Hosts",
        "category": "telemetry",
        "description": "Microsoft Windows Update endpoints (optional).",
        "url": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/update.txt",
        "approx_count": 538,
        "size_label": "21.5 KB",
        "caution": "Blocking Windows Update domains can prevent OS and Defender definition updates.",
    },
    {
        "id": "hagezi_doh",
        "name": "HaGeZi — DoH Bypass Resolvers",
        "category": "telemetry",
        "description": "Public DNS-over-HTTPS servers used by apps or malware to bypass local DNS/hosts blocking.",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt",
        "approx_count": 3627,
        "size_label": "65.4 KB",
        "caution": "May break browsers configured to require DNS-over-HTTPS.",
    },
    {
        "id": "disconnect_tracking",
        "name": "Disconnect.me — Simple Tracking",
        "category": "telemetry",
        "description": "Core web analytics and cross-site tracking domains.",
        "url": "https://s3.amazonaws.com/lists.disconnect.me/simple_tracking.txt",
        "approx_count": 34,
        "size_label": "613 B",
    },
    {
        "id": "hagezi_native_tiktok",
        "name": "HaGeZi — TikTok Native",
        "category": "telemetry",
        "description": "TikTok native app tracking, analytics, and telemetry domains.",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.tiktok-onlydomains.txt",
        "approx_count": 547,
        "size_label": "16.7 KB",
        "caution": "Breaks TikTok app and website functionality if blocked.",
    },
    {
        "id": "hagezi_native_apple",
        "name": "HaGeZi — Apple Native",
        "category": "telemetry",
        "description": "Apple telemetry, metrics, and diagnostics endpoints.",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.apple-onlydomains.txt",
        "approx_count": 99,
        "size_label": "3.3 KB",
    },
    {
        "id": "hagezi_native_samsung",
        "name": "HaGeZi — Samsung Native",
        "category": "telemetry",
        "description": "Samsung device and Smart TV telemetry and ad endpoints.",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
        "approx_count": 200,
        "size_label": "6.3 KB",
    },
    {
        "id": "hagezi_native_amazon",
        "name": "HaGeZi — Amazon Native",
        "category": "telemetry",
        "description": "Amazon devices, Alexa, and Fire TV telemetry endpoints.",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.amazon-onlydomains.txt",
        "approx_count": 381,
        "size_label": "11.7 KB",
    },
]
