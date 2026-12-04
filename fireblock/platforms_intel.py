"""Security platform integrations: VirusTotal, AbuseIPDB, AlienVault OTX, ThreatFox, URLhaus, PhishStats, Shodan InternetDB."""

import json
import threading
import time
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import FireblockConfig
from .http_client import fetch_json, fetch_text
from .models import CheckResult, PlatformVerdict, ThreatIndicator
from .validators import (
    classify_target,
    extract_from_url,
    parse_adblock_or_hosts_line,
    parse_domain,
    parse_ip,
    parse_network,
)

_VT_LOCK = threading.Lock()
_VT_LAST_CALL = 0.0
_CACHE_TTL_SECONDS = 24 * 3600


def _read_cache(cache_dir: Path, key: str) -> Optional[Dict[str, Any]]:
    safe_key = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in key)
    path = cache_dir / f"{safe_key}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if time.time() - float(data.get("_cached_at", 0)) <= _CACHE_TTL_SECONDS:
            return data.get("payload")
    except (OSError, ValueError, TypeError):
        return None
    return None


def _write_cache(cache_dir: Path, key: str, payload: Dict[str, Any]) -> None:
    safe_key = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in key)
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        path = cache_dir / f"{safe_key}.json"
        path.write_text(
            json.dumps({"_cached_at": time.time(), "payload": payload}),
            encoding="utf-8",
        )
    except OSError:
        pass


def _respect_vt_rate_limit(rate_per_min: int) -> None:
    global _VT_LAST_CALL
    if rate_per_min <= 0:
        return
    min_interval = 60.0 / float(rate_per_min)
    with _VT_LOCK:
        now = time.monotonic()
        elapsed = now - _VT_LAST_CALL
        if _VT_LAST_CALL > 0 and elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        _VT_LAST_CALL = time.monotonic()


def check_virustotal(target: str, kind: str, config: FireblockConfig) -> PlatformVerdict:
    """Query VirusTotal API v3 for an IP address or domain report."""
    if not config.virustotal_api_key:
        return PlatformVerdict(
            platform="virustotal",
            target=target,
            verdict="skipped",
            error="VIRUSTOTAL_API_KEY not configured",
        )
    if kind not in ("ip", "domain"):
        return PlatformVerdict(
            platform="virustotal",
            target=target,
            verdict="skipped",
            error=f"Unsupported target kind for VirusTotal: {kind}",
        )

    cache_key = f"vt_{kind}_{target}"
    data = _read_cache(config.cache_dir, cache_key)
    if data is None:
        endpoint = "ip_addresses" if kind == "ip" else "domains"
        url = f"https://www.virustotal.com/api/v3/{endpoint}/{urllib.parse.quote(target)}"
        _respect_vt_rate_limit(config.vt_rate_limit_per_min)
        try:
            data = fetch_json(
                url,
                headers={"x-apikey": config.virustotal_api_key},
                timeout=config.request_timeout,
            )
            _write_cache(config.cache_dir, cache_key, data)
        except urllib.error.HTTPError as exc:
            return PlatformVerdict(
                platform="virustotal",
                target=target,
                verdict="error",
                error=f"HTTP {exc.code}",
            )
        except Exception as exc:
            return PlatformVerdict(
                platform="virustotal",
                target=target,
                verdict="error",
                error=str(exc),
            )

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    reputation = int(attrs.get("reputation", 0) or 0)

    if malicious >= 2 or (malicious >= 1 and reputation < 0):
        verdict = "malicious"
    elif malicious >= 1 or suspicious >= 2 or reputation < -10:
        verdict = "suspicious"
    elif harmless > 0:
        verdict = "clean"
    else:
        verdict = "unknown"

    tags = [str(t) for t in (attrs.get("tags") or [])]
    categories = attrs.get("categories") or {}
    if isinstance(categories, dict):
        for cat in set(categories.values()):
            if cat and str(cat) not in tags:
                tags.append(str(cat))

    total = max(1, malicious + suspicious + harmless + int(stats.get("undetected", 0) or 0))
    confidence = int(min(100, round(((malicious * 1.0 + suspicious * 0.5) / total) * 100)))

    return PlatformVerdict(
        platform="virustotal",
        target=target,
        verdict=verdict,
        malicious_count=malicious,
        suspicious_count=suspicious,
        harmless_count=harmless,
        confidence_score=confidence,
        country=attrs.get("country"),
        asn_owner=attrs.get("as_owner"),
        tags=tags[:10],
        details={"reputation": reputation, "last_analysis_stats": stats},
    )


def check_abuseipdb(ip_addr: str, config: FireblockConfig) -> PlatformVerdict:
    """Query AbuseIPDB API v2 /check for IP reputation."""
    if not config.abuseipdb_api_key:
        return PlatformVerdict(
            platform="abuseipdb",
            target=ip_addr,
            verdict="skipped",
            error="ABUSEIPDB_API_KEY not configured",
        )

    cache_key = f"abuseipdb_{ip_addr}"
    data = _read_cache(config.cache_dir, cache_key)
    if data is None:
        query = urllib.parse.urlencode({"ipAddress": ip_addr, "maxAgeInDays": "90"})
        url = f"https://api.abuseipdb.com/api/v2/check?{query}"
        try:
            data = fetch_json(
                url,
                headers={"Key": config.abuseipdb_api_key},
                timeout=config.request_timeout,
            )
            _write_cache(config.cache_dir, cache_key, data)
        except urllib.error.HTTPError as exc:
            return PlatformVerdict(
                platform="abuseipdb",
                target=ip_addr,
                verdict="error",
                error=f"HTTP {exc.code}",
            )
        except Exception as exc:
            return PlatformVerdict(
                platform="abuseipdb",
                target=ip_addr,
                verdict="error",
                error=str(exc),
            )

    rec = data.get("data", {}) or {}
    score = int(rec.get("abuseConfidenceScore", 0) or 0)
    reports = int(rec.get("totalReports", 0) or 0)
    if score >= 50:
        verdict = "malicious"
    elif score >= 15 or reports >= 3:
        verdict = "suspicious"
    else:
        verdict = "clean"

    tags: List[str] = []
    if rec.get("usageType"):
        tags.append(str(rec["usageType"]))
    if rec.get("isTor"):
        tags.append("tor")

    return PlatformVerdict(
        platform="abuseipdb",
        target=ip_addr,
        verdict=verdict,
        malicious_count=reports if score >= 50 else 0,
        suspicious_count=reports if 15 <= score < 50 else 0,
        confidence_score=score,
        country=rec.get("countryCode"),
        asn_owner=rec.get("isp"),
        tags=tags,
        details={"totalReports": reports, "abuseConfidenceScore": score},
    )


def check_otx(target: str, kind: str, config: FireblockConfig) -> PlatformVerdict:
    """Query AlienVault OTX API v1 indicator general endpoint."""
    if kind not in ("ip", "domain"):
        return PlatformVerdict(
            platform="alienvault_otx",
            target=target,
            verdict="skipped",
            error=f"Unsupported target kind: {kind}",
        )

    section = "IPv4" if kind == "ip" and ":" not in target else ("IPv6" if kind == "ip" else "domain")
    cache_key = f"otx_{kind}_{target}"
    data = _read_cache(config.cache_dir, cache_key)
    if data is None:
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{urllib.parse.quote(target)}/general"
        headers = {"X-OTX-API-KEY": config.otx_api_key} if config.otx_api_key else {}
        try:
            data = fetch_json(url, headers=headers, timeout=config.request_timeout)
            _write_cache(config.cache_dir, cache_key, data)
        except urllib.error.HTTPError as exc:
            status_verdict = "skipped" if exc.code in (401, 403) and not config.otx_api_key else "error"
            return PlatformVerdict(
                platform="alienvault_otx",
                target=target,
                verdict=status_verdict,
                error=f"HTTP {exc.code}",
            )
        except Exception as exc:
            return PlatformVerdict(
                platform="alienvault_otx",
                target=target,
                verdict="error",
                error=str(exc),
            )

    pulse_info = data.get("pulse_info", {}) or {}
    pulse_count = int(pulse_info.get("count", 0) or 0)
    pulses = pulse_info.get("pulses", []) or []
    tags: List[str] = []
    for pulse in pulses[:5]:
        if isinstance(pulse, dict):
            for t in pulse.get("tags") or []:
                if str(t) not in tags:
                    tags.append(str(t))

    if pulse_count >= 3:
        verdict = "malicious"
    elif pulse_count >= 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return PlatformVerdict(
        platform="alienvault_otx",
        target=target,
        verdict=verdict,
        malicious_count=pulse_count if pulse_count >= 3 else 0,
        suspicious_count=pulse_count if 1 <= pulse_count < 3 else 0,
        confidence_score=min(100, pulse_count * 20),
        country=data.get("country_code"),
        asn_owner=data.get("asn"),
        tags=tags[:10],
        details={"pulse_count": pulse_count},
    )


def check_phishstats(ip_addr: str, config: FireblockConfig) -> PlatformVerdict:
    """Query PhishStats API v2 for phishing reports tied to an IP address."""
    cache_key = f"phishstats_{ip_addr}"
    cached = _read_cache(config.cache_dir, cache_key)
    if cached is None:
        query = urllib.parse.urlencode(
            {
                "_where": f"(ip,eq,{ip_addr})~and(score,gt,3)",
                "_sort": "-id",
                "_size": "10",
            }
        )
        url = f"https://api.phishstats.info/api/phishing?{query}"
        headers = {"X-API-Key": config.phishstats_api_key} if config.phishstats_api_key else {}
        try:
            records = fetch_json(url, headers=headers, timeout=config.request_timeout)
            cached = {"records": records if isinstance(records, list) else []}
            _write_cache(config.cache_dir, cache_key, cached)
        except urllib.error.HTTPError as exc:
            return PlatformVerdict(
                platform="phishstats",
                target=ip_addr,
                verdict="error",
                error=f"HTTP {exc.code}",
            )
        except Exception as exc:
            return PlatformVerdict(
                platform="phishstats",
                target=ip_addr,
                verdict="error",
                error=str(exc),
            )

    records = cached.get("records", [])
    if not records:
        return PlatformVerdict(platform="phishstats", target=ip_addr, verdict="clean")

    max_score = max(float(r.get("score", 0) or 0) for r in records if isinstance(r, dict))
    first = records[0] if isinstance(records[0], dict) else {}
    return PlatformVerdict(
        platform="phishstats",
        target=ip_addr,
        verdict="malicious" if max_score >= 6 else "suspicious",
        malicious_count=len(records) if max_score >= 6 else 0,
        suspicious_count=len(records) if max_score < 6 else 0,
        confidence_score=int(min(100, max_score * 10)),
        country=first.get("countrycode"),
        asn_owner=first.get("isp"),
        tags=["phishing"],
        details={"hits": len(records), "max_score": max_score},
    )


def check_shodan_internetdb(ip_addr: str, config: FireblockConfig) -> PlatformVerdict:
    """Query Shodan's keyless InternetDB endpoint for open ports, vulns, and tags."""
    cache_key = f"internetdb_{ip_addr}"
    data = _read_cache(config.cache_dir, cache_key)
    if data is None:
        url = f"https://internetdb.shodan.io/{urllib.parse.quote(ip_addr)}"
        try:
            data = fetch_json(url, timeout=config.request_timeout)
            _write_cache(config.cache_dir, cache_key, data)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return PlatformVerdict(platform="shodan_internetdb", target=ip_addr, verdict="clean")
            return PlatformVerdict(
                platform="shodan_internetdb",
                target=ip_addr,
                verdict="error",
                error=f"HTTP {exc.code}",
            )
        except Exception as exc:
            return PlatformVerdict(
                platform="shodan_internetdb",
                target=ip_addr,
                verdict="error",
                error=str(exc),
            )

    vulns = data.get("vulns") or []
    tags = [str(t) for t in (data.get("tags") or [])]
    ports = data.get("ports") or []
    bad_tags = {"compromised", "malware", "doublepulsar", "self-signed", "honeypot"}
    verdict = "suspicious" if (vulns or any(t.lower() in bad_tags for t in tags)) else "clean"

    return PlatformVerdict(
        platform="shodan_internetdb",
        target=ip_addr,
        verdict=verdict,
        suspicious_count=len(vulns),
        tags=tags[:10],
        details={"ports": ports[:20], "vulns_count": len(vulns), "hostnames": (data.get("hostnames") or [])[:5]},
    )


def get_platform_tasks(
    target: str,
    kind: str,
    config: FireblockConfig,
) -> List[Tuple[str, Callable[[], PlatformVerdict]]]:
    """Build per-provider lookup callables for an IP address or domain target."""
    if kind not in ("ip", "domain"):
        return []
    tasks: List[Tuple[str, Callable[[], PlatformVerdict]]] = [
        ("virustotal", lambda t=target, k=kind, c=config: check_virustotal(t, k, c)),
        ("alienvault_otx", lambda t=target, k=kind, c=config: check_otx(t, k, c)),
    ]
    if kind == "ip":
        tasks.extend(
            [
                ("abuseipdb", lambda t=target, c=config: check_abuseipdb(t, c)),
                ("phishstats", lambda t=target, c=config: check_phishstats(t, c)),
                ("shodan_internetdb", lambda t=target, c=config: check_shodan_internetdb(t, c)),
            ]
        )
    return tasks


def compute_overall_verdict(verdicts: List[PlatformVerdict], local_matches: Optional[List[str]] = None) -> str:
    """Compute the aggregated verdict from platform results and local blocklist matches."""
    matches = local_matches or []
    malicious_hits = sum(1 for v in verdicts if v.verdict == "malicious")
    suspicious_hits = sum(1 for v in verdicts if v.verdict == "suspicious")
    clean_hits = sum(1 for v in verdicts if v.verdict == "clean")

    if malicious_hits >= 1 or (matches and suspicious_hits >= 1) or len(matches) >= 2:
        return "malicious"
    if suspicious_hits >= 1 or len(matches) == 1:
        return "suspicious"
    if clean_hits >= 1:
        return "clean"
    return "unknown"


def check_target_across_platforms(
    target: str,
    config: FireblockConfig,
    local_matches: Optional[List[str]] = None,
) -> CheckResult:
    """Check a single IP or domain against all integrated security platforms and local blocklists."""
    kind = classify_target(target)
    verdicts: List[PlatformVerdict] = []
    tasks = get_platform_tasks(target, kind, config)
    if tasks:
        with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
            futures = [pool.submit(fn) for _, fn in tasks]
            for fut in as_completed(futures):
                verdicts.append(fut.result())

    verdicts.sort(key=lambda v: v.platform)
    matches = local_matches or []
    overall = compute_overall_verdict(verdicts, matches)

    return CheckResult(
        target=target,
        kind=kind,
        overall_verdict=overall,
        local_matches=matches,
        platform_verdicts=verdicts,
    )


# ---------------------------------------------------------------------------
# Authenticated bulk threat-intelligence harvesting from security platforms
# ---------------------------------------------------------------------------

def fetch_abuseipdb_blacklist(config: FireblockConfig) -> Tuple[List[ThreatIndicator], Optional[str]]:
    """Fetch AbuseIPDB API v2 blacklist of high-confidence malicious IPs."""
    if not config.abuseipdb_api_key:
        return [], "skipped: ABUSEIPDB_API_KEY not set"
    query = urllib.parse.urlencode(
        {
            "confidenceMinimum": str(config.abuseipdb_min_confidence),
            "limit": str(config.abuseipdb_limit),
        }
    )
    url = f"https://api.abuseipdb.com/api/v2/blacklist?{query}"
    try:
        data = fetch_json(
            url,
            headers={"Key": config.abuseipdb_api_key},
            timeout=config.request_timeout,
        )
    except Exception as exc:
        return [], f"abuseipdb error: {exc}"

    indicators: List[ThreatIndicator] = []
    for item in data.get("data", []) or []:
        if not isinstance(item, dict):
            continue
        ip_obj = parse_ip(str(item.get("ipAddress", "")))
        if ip_obj is None:
            continue
        score = item.get("abuseConfidenceScore")
        indicators.append(
            ThreatIndicator(
                value=str(ip_obj),
                kind="ip",
                category="malware" if (score or 0) >= 90 else "suspicious",
                source="abuseipdb_blacklist",
                confidence=int(score) if isinstance(score, (int, float)) else None,
            )
        )
    return indicators, None


def fetch_otx_subscribed_pulses(config: FireblockConfig) -> Tuple[List[ThreatIndicator], Optional[str]]:
    """Harvest malicious/phishing IPs, CIDRs, and domains from AlienVault OTX subscribed pulses."""
    if not config.otx_api_key:
        return [], "skipped: OTX_API_KEY not set"
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&page=1"
    try:
        data = fetch_json(
            url,
            headers={"X-OTX-API-KEY": config.otx_api_key},
            timeout=config.request_timeout,
        )
    except Exception as exc:
        return [], f"otx error: {exc}"

    indicators: List[ThreatIndicator] = []
    for pulse in data.get("results", []) or []:
        if not isinstance(pulse, dict):
            continue
        tags = [str(t).lower() for t in (pulse.get("tags") or [])]
        category = "phishing" if any("phish" in t for t in tags) else "malware"
        for ioc in pulse.get("indicators", []) or []:
            if not isinstance(ioc, dict):
                continue
            ioc_type = str(ioc.get("type", ""))
            raw_val = str(ioc.get("indicator", "")).strip()
            if not raw_val:
                continue
            if ioc_type in ("IPv4", "IPv6"):
                ip_obj = parse_ip(raw_val)
                if ip_obj is not None:
                    indicators.append(
                        ThreatIndicator(
                            value=str(ip_obj),
                            kind="ip",
                            category=category,
                            source="alienvault_otx",
                            tags=tags[:5],
                        )
                    )
            elif ioc_type == "CIDR":
                net = parse_network(raw_val)
                if net is not None:
                    indicators.append(
                        ThreatIndicator(
                            value=str(net),
                            kind="cidr",
                            category=category,
                            source="alienvault_otx",
                            tags=tags[:5],
                        )
                    )
            elif ioc_type in ("domain", "hostname"):
                dom = parse_domain(raw_val)
                if dom is not None:
                    indicators.append(
                        ThreatIndicator(
                            value=dom,
                            kind="domain",
                            category=category,
                            source="alienvault_otx",
                            tags=tags[:5],
                        )
                    )
            elif ioc_type == "URL":
                kind, val = extract_from_url(raw_val)
                if kind and val:
                    indicators.append(
                        ThreatIndicator(
                            value=val,
                            kind=kind,
                            category=category,
                            source="alienvault_otx",
                            tags=tags[:5],
                        )
                    )
    return indicators, None


def fetch_threatfox_api(config: FireblockConfig, days: int = 3) -> Tuple[List[ThreatIndicator], Optional[str]]:
    """Fetch recent malware/C2 IOCs from abuse.ch ThreatFox JSON API (requires Auth-Key)."""
    if not config.abusech_auth_key:
        return [], "skipped: ABUSECH_AUTH_KEY not set"
    try:
        data = fetch_json(
            "https://threatfox-api.abuse.ch/api/v1/",
            method="POST",
            headers={"Auth-Key": config.abusech_auth_key},
            payload={"query": "get_iocs", "days": days},
            timeout=config.request_timeout,
        )
    except Exception as exc:
        return [], f"threatfox api error: {exc}"

    if data.get("query_status") != "ok":
        return [], f"threatfox status: {data.get('query_status')}"

    indicators: List[ThreatIndicator] = []
    for item in data.get("data", []) or []:
        if not isinstance(item, dict):
            continue
        ioc_type = str(item.get("ioc_type", ""))
        raw_ioc = str(item.get("ioc", "")).strip()
        threat_type = str(item.get("threat_type", "")).lower()
        cat = "c2" if "botnet" in threat_type else ("phishing" if "phish" in threat_type else "malware")
        confidence = item.get("confidence_level")

        if ioc_type in ("ip:port", "ip"):
            ip_obj = parse_ip(raw_ioc)
            if ip_obj is not None:
                indicators.append(
                    ThreatIndicator(
                        value=str(ip_obj),
                        kind="ip",
                        category=cat,
                        source="threatfox_api",
                        confidence=int(confidence) if isinstance(confidence, (int, float)) else None,
                    )
                )
        elif ioc_type == "domain":
            dom = parse_domain(raw_ioc)
            if dom is not None:
                indicators.append(
                    ThreatIndicator(
                        value=dom,
                        kind="domain",
                        category=cat,
                        source="threatfox_api",
                        confidence=int(confidence) if isinstance(confidence, (int, float)) else None,
                    )
                )
        elif ioc_type == "url":
            kind, val = extract_from_url(raw_ioc)
            if kind and val:
                indicators.append(
                    ThreatIndicator(
                        value=val,
                        kind=kind,
                        category=cat,
                        source="threatfox_api",
                        confidence=int(confidence) if isinstance(confidence, (int, float)) else None,
                    )
                )
    return indicators, None


def fetch_urlhaus_hostfile(config: FireblockConfig) -> Tuple[List[ThreatIndicator], Optional[str]]:
    """Fetch URLhaus malware distribution hostfile using abuse.ch Auth-Key."""
    if not config.abusech_auth_key:
        return [], "skipped: ABUSECH_AUTH_KEY not set"
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{urllib.parse.quote(config.abusech_auth_key)}/hostfile.txt"
    try:
        text = fetch_text(url, timeout=config.request_timeout)
    except Exception as exc:
        return [], f"urlhaus error: {exc}"

    indicators: List[ThreatIndicator] = []
    for line in text.splitlines():
        dom = parse_adblock_or_hosts_line(line)
        if dom:
            indicators.append(
                ThreatIndicator(
                    value=dom,
                    kind="domain",
                    category="malware",
                    source="urlhaus_hostfile",
                )
            )
    return indicators, None


def fetch_virustotal_intelligence(
    config: FireblockConfig,
    query: str = "entity:ip positives:5+",
    limit: int = 40,
) -> Tuple[List[ThreatIndicator], Optional[str]]:
    """Optional VirusTotal Intelligence search (requires VT Enterprise/TI privileges)."""
    if not config.virustotal_api_key:
        return [], "skipped: VIRUSTOTAL_API_KEY not set"
    qs = urllib.parse.urlencode({"query": query, "limit": str(limit)})
    url = f"https://www.virustotal.com/api/v3/intelligence/search?{qs}"
    try:
        data = fetch_json(
            url,
            headers={"x-apikey": config.virustotal_api_key},
            timeout=config.request_timeout,
        )
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return [], "skipped: VirusTotal Intelligence requires Enterprise/TI API key"
        return [], f"virustotal intelligence error: HTTP {exc.code}"
    except Exception as exc:
        return [], f"virustotal intelligence error: {exc}"

    indicators: List[ThreatIndicator] = []
    for item in data.get("data", []) or []:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        item_id = str(item.get("id", ""))
        if item_type == "ip_address":
            ip_obj = parse_ip(item_id)
            if ip_obj is not None:
                indicators.append(
                    ThreatIndicator(
                        value=str(ip_obj),
                        kind="ip",
                        category="malware",
                        source="virustotal_intel",
                    )
                )
        elif item_type == "domain":
            dom = parse_domain(item_id)
            if dom is not None:
                indicators.append(
                    ThreatIndicator(
                        value=dom,
                        kind="domain",
                        category="malware",
                        source="virustotal_intel",
                    )
                )
    return indicators, None
