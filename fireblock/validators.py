"""Validation, normalization, safety filtering, and parsing helpers for IPs, CIDRs, and domains."""

import ipaddress
import re
from typing import Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HOST_PREFIX_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1|::)\s+")

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def is_public_routable_ip(ip_obj: IpAddress) -> bool:
    """Return True only if an IP is globally routable (excludes private, loopback, reserved, etc.)."""
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    # Exclude IPv4-mapped IPv6 if inner is non-public
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_public_routable_ip(ip_obj.ipv4_mapped)
    return True


def is_public_routable_network(net: IpNetwork) -> bool:
    """Return True if a CIDR network is safe to block (not overlapping private/loopback/reserved ranges)."""
    if net.prefixlen == 0:
        return False
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or net.is_unspecified
    ):
        return False
    # Guard against supernets containing RFC1918/loopback (e.g. 0.0.0.0/1 or 192.0.0.0/2)
    if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 8:
        return False
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen < 16:
        return False
    return is_public_routable_ip(net.network_address) and is_public_routable_ip(net.broadcast_address)


def parse_ip(token: str) -> Optional[IpAddress]:
    """Parse a single IPv4 or IPv6 address (strips optional :port for IPv4 or [ip]:port for IPv6)."""
    cleaned = token.strip()
    if not cleaned:
        return None
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1 and "." in cleaned:
        # IPv4:port format (e.g., ThreatFox ioc_value "1.2.3.4:4444")
        cleaned = cleaned.split(":", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if not is_public_routable_ip(ip_obj):
        return None
    return ip_obj


def parse_network(token: str) -> Optional[IpNetwork]:
    """Parse a CIDR range (must contain '/') and verify it is publicly routable."""
    cleaned = token.strip()
    if "/" not in cleaned:
        return None
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError:
        return None
    if not is_public_routable_network(net):
        return None
    return net


def parse_domain(token: str) -> Optional[str]:
    """Validate and normalize a domain/hostname (rejects IPs, URLs, comments, and localhost)."""
    cleaned = token.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253:
        return None
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    if any(ch in cleaned for ch in ("/", "\\", " ", "\t", "@", ":")):
        return None
    # Reject raw IP addresses
    try:
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        pass
    if "." not in cleaned:
        return None
    labels = cleaned.split(".")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        return None
    if not all(DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    return cleaned


def extract_from_url(url_text: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract either a public IP or a valid domain from a URL string.

    Returns:
        (kind, normalized_value) where kind is 'ip', 'domain', or None.
    """
    text = url_text.strip()
    if not text:
        return None, None
    if "://" not in text:
        text = "http://" + text
    try:
        parsed = urlparse(text)
    except ValueError:
        return None, None
    host = parsed.hostname
    if not host:
        return None, None
    ip_obj = parse_ip(host)
    if ip_obj is not None:
        return "ip", str(ip_obj)
    domain = parse_domain(host)
    if domain is not None:
        return "domain", domain
    return None, None


def strip_comment(line: str) -> str:
    """Remove inline # or ; comments and surrounding whitespace."""
    for marker in ("#", ";"):
        if marker in line:
            line = line.split(marker, 1)[0]
    return line.strip()


def collapse_networks(
    v4_ips: Iterable[ipaddress.IPv4Address],
    v4_nets: Iterable[ipaddress.IPv4Network],
    v6_ips: Iterable[ipaddress.IPv6Address],
    v6_nets: Iterable[ipaddress.IPv6Network],
) -> Tuple[List[str], List[str], List[str], List[str]]:
    """Deduplicate IPs/CIDRs and collapse redundant overlapping CIDRs.

    Single IPs already covered by a blocked CIDR are removed to keep firewall tables compact.
    """
    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets))
    collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets))

    # Filter out single IPs that fall inside any collapsed CIDR range
    unique_v4_ips = sorted(
        {ip for ip in v4_ips if not any(ip in net for net in collapsed_v4)},
        key=int,
    )
    unique_v6_ips = sorted(
        {ip for ip in v6_ips if not any(ip in net for net in collapsed_v6)},
        key=int,
    )

    return (
        [str(ip) for ip in unique_v4_ips],
        [str(ip) for ip in unique_v6_ips],
        [str(net) for net in collapsed_v4],
        [str(net) for net in collapsed_v6],
    )


def classify_target(target: str) -> str:
    """Classify user-supplied check target as 'ip', 'cidr', 'domain', or 'unknown'."""
    cleaned = target.strip()
    if "/" in cleaned:
        try:
            ipaddress.ip_network(cleaned, strict=False)
            return "cidr"
        except ValueError:
            return "unknown"
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if parse_domain(cleaned):
        return "domain"
    return "unknown"


def is_allowlisted(
    value: str,
    kind: str,
    allowlist_ips: Set[str],
    allowlist_domains: Set[str],
) -> bool:
    """Check whether an IP, CIDR, or domain matches the user allowlist."""
    val_lower = value.strip().lower()
    if kind == "domain":
        if val_lower in allowlist_domains:
            return True
        return any(val_lower.endswith("." + d) for d in allowlist_domains)

    if val_lower in allowlist_ips:
        return True
    try:
        target_net = ipaddress.ip_network(val_lower, strict=False)
    except ValueError:
        return False
    for entry in allowlist_ips:
        try:
            allow_net = ipaddress.ip_network(entry, strict=False)
            if target_net.version == allow_net.version and (
                target_net.subnet_of(allow_net) or allow_net.subnet_of(target_net)
            ):
                return True
        except ValueError:
            continue
    return False


def parse_adblock_or_hosts_line(raw_line: str) -> Optional[str]:
    """Extract a domain from hosts-format (`0.0.0.0 domain`), adblock (`||domain^`), or plain line."""
    line = strip_comment(raw_line)
    if not line:
        return None
    line = HOST_PREFIX_RE.sub("", line).strip()
    if line.startswith("||") and "^" in line:
        line = line[2 : line.index("^")]
    elif line.startswith("|") or line.endswith("^"):
        line = line.strip("|^")
    # Handle multi-column hosts lines like "0.0.0.0 foo.com bar.com" -> first host
    parts = line.split()
    if not parts:
        return None
    return parse_domain(parts[0])
