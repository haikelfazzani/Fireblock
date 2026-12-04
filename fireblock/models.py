"""Core data models for Fireblock."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class FeedSource:
    """Definition of an online threat-intelligence directory or feed."""

    name: str
    url: str
    category: str  # malware, phishing, c2, bruteforce, suspicious, mixed
    kind: str  # ip, cidr, domain, mixed
    parser: str  # plain_ip, ipsum, netset, urls_to_indicators, hosts_file, phishstats_json, spamhaus_drop
    description: str
    requires_auth: bool = False
    auth_env_var: Optional[str] = None
    enabled_by_default: bool = True
    min_score: int = 2


@dataclass
class ThreatIndicator:
    """Normalized indicator of compromise extracted from a directory or security platform."""

    value: str
    kind: str  # ip, cidr, domain
    category: str  # malware, phishing, c2, bruteforce, suspicious, mixed
    source: str
    confidence: Optional[int] = None
    tags: List[str] = field(default_factory=list)


@dataclass
class PlatformVerdict:
    """Reputation lookup result from a single security platform."""

    platform: str
    target: str
    verdict: str  # malicious, suspicious, clean, unknown, error, skipped
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    confidence_score: Optional[int] = None
    country: Optional[str] = None
    asn_owner: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    details: Dict[str, object] = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class CheckResult:
    """Aggregated lookup result across security platforms and local blocklists."""

    target: str
    kind: str  # ip, cidr, domain
    overall_verdict: str  # malicious, suspicious, clean, unknown
    local_matches: List[str] = field(default_factory=list)
    platform_verdicts: List[PlatformVerdict] = field(default_factory=list)


@dataclass
class AggregationReport:
    """Summary produced after fetching and normalizing threat intelligence."""

    ips_v4: List[str] = field(default_factory=list)
    ips_v6: List[str] = field(default_factory=list)
    cidrs_v4: List[str] = field(default_factory=list)
    cidrs_v6: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    source_stats: Dict[str, Dict[str, object]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    indicator_sources: Dict[str, List[str]] = field(default_factory=dict)
