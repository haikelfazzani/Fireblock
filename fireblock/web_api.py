"""Local JSON API used by the Next.js control panel."""

import http.client
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .aggregator import (
    aggregate_threats,
    find_local_matches,
    is_excluded_source,
    load_saved_indicators,
)
from .config import FireblockConfig, load_config
from .models import PlatformVerdict
from .os_adapters import get_platform_adapter
from .platforms_intel import (
    check_target_across_platforms,
    compute_overall_verdict,
    get_platform_tasks,
)
from .sources import BUILTIN_FEEDS, CURATED_HOST_LISTS, PLATFORM_FEED_METADATA, build_custom_feed_sources
from .validators import (
    classify_target,
    is_public_routable_ip,
    is_public_routable_network,
    parse_domain,
)


LOCAL_RULES_FILE = "local_rules.json"
MAX_MANUAL_HOSTS = 25000
MAX_MANUAL_FIREWALL_ENTRIES = 10000
MAX_IMPORTED_ENTRIES = 5000
MAX_IMPORTED_HOSTS = 25000
MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_ACTIVITY_EVENTS = 500
PRESET_CACHE_TTL_SECONDS = 900


def read_local_rules(data_dir: Path) -> Dict[str, object]:
    path = data_dir / LOCAL_RULES_FILE
    if not path.exists():
        return {
            "hosts": {},
            "firewall": [],
            "blocked_hosts": {},
            "blocked_firewall": [],
            "host_sources": {},
            "firewall_sources": {},
        }
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to read local rules file {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"Invalid local rules file: {path}")
    hosts_value = value.get("hosts", {})
    firewall_value = value.get("firewall", [])
    blocked_hosts_value = value.get("blocked_hosts", {})
    blocked_firewall_value = value.get("blocked_firewall", [])
    host_sources_value = value.get("host_sources", {})
    firewall_sources_value = value.get("firewall_sources", {})
    if (
        not isinstance(hosts_value, dict)
        or not isinstance(firewall_value, list)
        or not isinstance(blocked_hosts_value, dict)
        or not isinstance(blocked_firewall_value, list)
        or not isinstance(host_sources_value, dict)
        or not isinstance(firewall_sources_value, dict)
    ):
        raise RuntimeError(f"Invalid local rules file: {path}")
    try:
        hosts = {
            entry["domain"]: entry["address"]
            for entry in (
                _normalize_host_entry({"domain": domain, "address": address})
                for domain, address in hosts_value.items()
            )
        }
        firewall = sorted({_normalize_firewall_value(item) for item in firewall_value})
        blocked_hosts = {
            entry["domain"]: entry["address"]
            for entry in (
                _normalize_host_entry({"domain": domain, "address": address})
                for domain, address in blocked_hosts_value.items()
            )
        }
        blocked_firewall = sorted({_normalize_firewall_value(item) for item in blocked_firewall_value})
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"Invalid local rules file: {path}: {exc}") from exc
    return {
        "hosts": hosts,
        "firewall": firewall,
        "blocked_hosts": blocked_hosts,
        "blocked_firewall": blocked_firewall,
        "host_sources": {str(key): str(source) for key, source in host_sources_value.items()},
        "firewall_sources": {str(key): str(source) for key, source in firewall_sources_value.items()},
    }


def _write_rules(data_dir: Path, rules: Dict[str, object]) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    target = data_dir / LOCAL_RULES_FILE
    fd, temp_name = tempfile.mkstemp(prefix="local-rules-", suffix=".tmp", dir=str(data_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(rules, file, indent=2)
            file.write("\n")
        os.replace(temp_name, target)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _record_activity(data_dir: Path, action: str, details: Dict[str, object]) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = data_dir / "activity.jsonl"
    events: List[Dict[str, object]] = []
    if log_path.is_file():
        with log_path.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(event, dict):
                    events.append(event)
    events.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        **details,
    })
    events = events[-MAX_ACTIVITY_EVENTS:]
    fd, temp_name = tempfile.mkstemp(prefix="activity-", suffix=".tmp", dir=str(data_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            for event in events:
                file.write(json.dumps(event, ensure_ascii=True) + "\n")
        os.replace(temp_name, log_path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _normalize_host_entry(value: object) -> Dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("Host entry must include a domain and address.")
    domain = parse_domain(str(value.get("domain", "")))
    if not domain:
        raise ValueError("Enter a valid fully-qualified domain name.")
    try:
        address = str(ipaddress.ip_address(str(value.get("address", ""))))
    except ValueError as exc:
        raise ValueError("Host address must be a valid IPv4 or IPv6 address.") from exc
    return {"domain": domain, "address": address}


def _normalize_firewall_value(value: object) -> str:
    text = str(value).strip()
    try:
        address = ipaddress.ip_address(text)
        if not is_public_routable_ip(address):
            raise ValueError("Private, reserved, and non-routable addresses cannot be added.")
        return str(address)
    except ValueError:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError("Enter a valid public IP address or CIDR range.") from exc
        if not is_public_routable_network(network):
            raise ValueError("Private, reserved, and non-routable ranges cannot be added.")
        return str(network)


def firewall_parts(values: List[str]) -> Tuple[List[str], List[str], List[str], List[str]]:
    v4_ips: List[str] = []
    v6_ips: List[str] = []
    v4_cidrs: List[str] = []
    v6_cidrs: List[str] = []
    for value in values:
        if "/" in value:
            network = ipaddress.ip_network(value, strict=False)
            (v4_cidrs if network.version == 4 else v6_cidrs).append(value)
        else:
            address = ipaddress.ip_address(value)
            (v4_ips if address.version == 4 else v6_ips).append(value)
    return v4_ips, v6_ips, v4_cidrs, v6_cidrs


def _entries(
    config: FireblockConfig,
    resource: Optional[str] = None,
    offset: int = 0,
    limit: int = 10,
    search: str = "",
) -> Dict[str, object]:
    rules = read_local_rules(config.data_dir)
    hosts = rules["hosts"]
    firewall_values = rules["firewall"]
    blocked_hosts = rules["blocked_hosts"]
    blocked_firewall = rules["blocked_firewall"]
    host_sources = rules["host_sources"]
    firewall_sources = rules["firewall_sources"]
    assert isinstance(hosts, dict) and isinstance(firewall_values, list)
    assert isinstance(blocked_hosts, dict) and isinstance(blocked_firewall, list)
    assert isinstance(host_sources, dict) and isinstance(firewall_sources, dict)

    needle = search.strip().casefold()
    host_domains = sorted(
        domain for domain, address in hosts.items()
        if not needle or needle in domain.casefold() or needle in str(address).casefold()
    )
    selected_firewall_values = sorted(
        value for value in firewall_values
        if not needle or needle in str(value).casefold()
    )
    selected_offset = max(0, offset)
    selected_limit = max(1, min(200, limit))
    selected_hosts = host_domains[selected_offset : selected_offset + selected_limit]
    selected_firewall = selected_firewall_values[selected_offset : selected_offset + selected_limit]
    host_rows = [
        {
            "domain": domain,
            "address": str(hosts[domain]),
            "source": str(host_sources.get(domain, "manual")),
            "blocked": domain in blocked_hosts,
        }
        for domain in selected_hosts
    ]

    firewall_rows = [
        {
            "value": value,
            "source": str(firewall_sources.get(value, "manual")),
            "kind": "cidr" if "/" in value else "ip",
            "blocked": value in blocked_firewall,
        }
        for value in selected_firewall
    ]
    if resource == "hosts":
        firewall_rows = []
    elif resource == "firewall":
        host_rows = []
    return {
        "hosts": host_rows,
        "firewall": firewall_rows,
        "counts": {"hosts": len(host_domains), "firewall": len(selected_firewall_values)},
        "page": {"offset": selected_offset, "limit": selected_limit, "resource": resource or "all"},
    }


def _find_local_matches(target: str, config: FireblockConfig) -> List[str]:
    matches = find_local_matches(target, config.data_dir)
    rules = read_local_rules(config.data_dir)
    blocked_hosts = rules["blocked_hosts"]
    blocked_firewall = rules["blocked_firewall"]
    assert isinstance(blocked_hosts, dict)
    assert isinstance(blocked_firewall, list)
    normalized_target = target.strip().lower().rstrip(".")

    if normalized_target in blocked_hosts:
        matches.append("local_hosts_mapping")

    try:
        address = ipaddress.ip_address(normalized_target)
    except ValueError:
        return list(dict.fromkeys(matches))

    for value in blocked_firewall:
        if "/" in value:
            if address in ipaddress.ip_network(value, strict=False):
                matches.append(f"local_firewall_rule:{value}")
        elif normalized_target == value:
            matches.append(f"local_firewall_rule:{value}")
    return list(dict.fromkeys(matches))


def _entry_is_live(resource: str, target: str) -> bool:
    status = get_platform_adapter().status()
    if resource == "hosts":
        active_entries = status.get("active_hosts_entries", [])
        if not isinstance(active_entries, list):
            raise RuntimeError("Unable to verify the active hosts entries before deletion.")
        return any(
            isinstance(item, dict)
            and parse_domain(str(item.get("domain", ""))) == target
            for item in active_entries
        )
    active_rules = status.get("active_firewall_rules", -1)
    if not isinstance(active_rules, int) or active_rules < 0:
        raise RuntimeError(str(status.get("firewall_status_error") or "Unable to verify active firewall entries before deletion."))
    active_entries = status.get("active_firewall_entries", [])
    if not isinstance(active_entries, list):
        raise RuntimeError("Unable to verify the active firewall entries before deletion.")
    return target in {str(item) for item in active_entries}


def _mutate_entry(
    method: str,
    resource: str,
    body: Dict[str, object],
    config: FireblockConfig,
) -> Dict[str, object]:
    rules = read_local_rules(config.data_dir)

    if resource == "hosts":
        hosts = rules["hosts"]
        blocked_hosts = rules["blocked_hosts"]
        sources = rules["host_sources"]
        assert isinstance(hosts, dict) and isinstance(blocked_hosts, dict) and isinstance(sources, dict)
        if method == "DELETE" and isinstance(body.get("values"), list):
            raw_values = body["values"]
            assert isinstance(raw_values, list)
            targets: List[str] = []
            for raw_item in raw_values:
                domain = parse_domain(str(raw_item))
                if domain and domain in hosts and domain not in targets:
                    targets.append(domain)
            if not targets:
                raise ValueError("Select at least one saved domain to remove.")
            live_targets = [
                domain for domain in targets
                if domain in blocked_hosts or _entry_is_live("hosts", domain)
            ]
            if live_targets:
                adapter = get_platform_adapter()
                status = adapter.status()
                _apply_block_targets("hosts", live_targets, rules, adapter, status, blocked=False)
                hosts = rules["hosts"]
                sources = rules["host_sources"]
                assert isinstance(hosts, dict) and isinstance(sources, dict)
            for domain in targets:
                hosts.pop(domain, None)
                sources.pop(domain, None)
            rules["hosts"] = hosts
            rules["host_sources"] = sources
            _write_rules(config.data_dir, rules)
            _record_activity(
                config.data_dir,
                "delete_hosts",
                {"value": f"{len(targets)} domains", "count": len(targets)},
            )
            return _entries(config, resource, 0, 10)
        old_domain = parse_domain(str(body.get("oldValue", body.get("domain", ""))))
        if method in ("PUT", "DELETE") and not old_domain:
            raise ValueError("A valid existing domain is required.")
        if method == "DELETE":
            if old_domain not in hosts:
                raise ValueError("That domain is not in the saved list.")
            if old_domain in blocked_hosts or _entry_is_live("hosts", old_domain):
                _set_blocked("hosts", old_domain, False, config)
                rules = read_local_rules(config.data_dir)
                hosts = rules["hosts"]
                sources = rules["host_sources"]
                assert isinstance(hosts, dict) and isinstance(sources, dict)
            hosts.pop(old_domain, None)
            sources.pop(old_domain, None)
        else:
            entry = _normalize_host_entry(body.get("entry", body))
            if method == "POST":
                if entry["domain"] in hosts:
                    raise ValueError("That domain is already in the saved list.")
                if len(hosts) >= MAX_MANUAL_HOSTS:
                    raise ValueError(f"At most {MAX_MANUAL_HOSTS} custom hosts entries are allowed.")
                hosts[entry["domain"]] = entry["address"]
                sources[entry["domain"]] = "manual"
            else:
                if old_domain not in hosts:
                    raise ValueError("That domain is not in the saved list.")
                if old_domain in blocked_hosts:
                    raise ValueError("Unblock this domain before editing it.")
                if entry["domain"] != old_domain and entry["domain"] in hosts:
                    raise ValueError("That domain is already in the saved list.")
                source = sources.pop(old_domain, "manual")
                hosts.pop(old_domain, None)
                hosts[entry["domain"]] = entry["address"]
                sources[entry["domain"]] = source
        rules["hosts"] = hosts
        rules["host_sources"] = sources
    elif resource == "firewall":
        values = rules["firewall"]
        blocked_values = rules["blocked_firewall"]
        sources = rules["firewall_sources"]
        assert isinstance(values, list) and isinstance(blocked_values, list) and isinstance(sources, dict)
        old_value = ""
        if method in ("PUT", "DELETE"):
            old_value = _normalize_firewall_value(body.get("oldValue", body.get("value", "")))
        if method == "DELETE":
            if old_value not in values:
                raise ValueError("That address is not in the saved list.")
            if old_value in blocked_values or _entry_is_live("firewall", old_value):
                _set_blocked("firewall", old_value, False, config)
                rules = read_local_rules(config.data_dir)
                values = rules["firewall"]
                sources = rules["firewall_sources"]
                assert isinstance(values, list) and isinstance(sources, dict)
            rules["firewall"] = [value for value in values if value != old_value]
            sources.pop(old_value, None)
        else:
            raw_entry = body.get("entry", body)
            value = _normalize_firewall_value(
                raw_entry.get("value", "") if isinstance(raw_entry, dict) else raw_entry
            )
            if method == "POST":
                if value in values:
                    raise ValueError("That address is already in the saved list.")
                if len(values) >= MAX_MANUAL_FIREWALL_ENTRIES:
                    raise ValueError(f"At most {MAX_MANUAL_FIREWALL_ENTRIES} custom firewall entries are allowed.")
                values.append(value)
                sources[value] = "manual"
            else:
                if old_value not in values:
                    raise ValueError("That address is not in the saved list.")
                if old_value in blocked_values:
                    raise ValueError("Unblock this address before editing it.")
                if value != old_value and value in values:
                    raise ValueError("That address is already in the saved list.")
                source = sources.pop(old_value, "manual")
                values = [item for item in values if item != old_value]
                values.append(value)
                sources[value] = source
            rules["firewall"] = values
            rules["firewall_sources"] = sources
    else:
        raise ValueError("Unknown entry type.")

    _write_rules(config.data_dir, rules)
    log_value = old_domain if resource == "hosts" and method == "DELETE" else (
        old_value if resource == "firewall" and method == "DELETE" else (
            entry["domain"] if resource == "hosts" else value
        )
    )
    _record_activity(
        config.data_dir,
        f"{method.lower()}_{resource}",
        {"value": log_value},
    )
    return _entries(config, resource, 0, 10)


def _apply_block_targets(
    resource: str,
    targets: List[str],
    rules: Dict[str, object],
    adapter: object,
    status: Dict[str, object],
    blocked: bool = True,
) -> Dict[str, object]:
    if resource == "hosts":
        hosts = rules["hosts"]
        assert isinstance(hosts, dict)
        active_entries = status.get("active_hosts_entries", [])
        if not isinstance(active_entries, list):
            raise RuntimeError("Unable to read active Fireblock hosts entries.")
        desired: Dict[str, str] = {}
        for item in active_entries:
            if isinstance(item, dict):
                try:
                    normalized = _normalize_host_entry(item)
                except ValueError:
                    continue
                desired[normalized["domain"]] = normalized["address"]
        for target in targets:
            domain = parse_domain(target)
            if not domain or domain not in hosts:
                raise ValueError("Choose a saved domain before changing its block status.")
            if blocked:
                desired[domain] = str(hosts[domain])
            else:
                desired.pop(domain, None)
        result = adapter.apply_hosts(  # type: ignore[attr-defined]
            sorted(desired),
            mappings=desired,
        )
        rules["blocked_hosts"] = desired
        return result

    if resource == "firewall":
        candidates = rules["firewall"]
        assert isinstance(candidates, list)
        active_rules = status.get("active_firewall_rules", -1)
        if not isinstance(active_rules, int) or active_rules < 0:
            raise RuntimeError(str(status.get("firewall_status_error") or "Unable to safely inspect current firewall rules."))
        active_values = status.get("active_firewall_entries", [])
        if not isinstance(active_values, list):
            raise RuntimeError("Unable to safely inspect current firewall entries.")
        desired_firewall = {str(item) for item in active_values if str(item).lower() != "any"}
        for target in targets:
            value = _normalize_firewall_value(target)
            if value not in candidates:
                raise ValueError("Choose a saved IP or CIDR before changing its block status.")
            if blocked:
                desired_firewall.add(value)
            else:
                desired_firewall.discard(value)
        result = adapter.apply_firewall_blocks(*firewall_parts(sorted(desired_firewall)))  # type: ignore[attr-defined]
        rules["blocked_firewall"] = sorted(desired_firewall)
        return result

    raise ValueError("Unknown entry type.")


def _set_blocked(resource: str, target: str, blocked: bool, config: FireblockConfig) -> Dict[str, object]:
    rules = read_local_rules(config.data_dir)
    adapter = get_platform_adapter()
    status = adapter.status()
    result = _apply_block_targets(resource, [target], rules, adapter, status, blocked=blocked)

    _write_rules(config.data_dir, rules)
    _record_activity(
        config.data_dir,
        f"{'block' if blocked else 'unblock'}_{resource}",
        {"value": target, "status": "success"},
    )
    return {"result": result, "entries": _entries(config, resource, 0, 10)}


def _set_blocked_many(
    resource: str,
    raw_targets: List[object],
    blocked: bool,
    config: FireblockConfig,
) -> Dict[str, object]:
    """Block or unblock multiple saved entries in a single explicit OS update."""
    targets: List[str] = []
    seen = set()
    for raw_item in raw_targets:
        text = str(raw_item).strip()
        if not text:
            continue
        normalized = parse_domain(text) if resource == "hosts" else _normalize_firewall_value(text)
        if normalized and normalized not in seen:
            seen.add(normalized)
            targets.append(normalized)
    if not targets:
        raise ValueError("Select at least one valid saved entry first.")
    rules = read_local_rules(config.data_dir)
    adapter = get_platform_adapter()
    status = adapter.status()
    result = _apply_block_targets(resource, targets, rules, adapter, status, blocked=blocked)
    _write_rules(config.data_dir, rules)
    _record_activity(
        config.data_dir,
        f"{'block' if blocked else 'unblock'}_{resource}",
        {"value": f"{len(targets)} entries", "count": len(targets), "status": "success"},
    )
    return {"result": result, "count": len(targets), "entries": _entries(config, resource, 0, 10)}


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str, port: int, timeout: int) -> None:
        super().__init__(hostname, port=port, timeout=timeout, context=ssl.create_default_context())
        self._resolved_address = address

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolved_address, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def _fetch_import_text(url: str) -> Tuple[str, str]:
    parsed = urlsplit(url.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.fragment
    ):
        raise ValueError("Import URL must be a public HTTPS .txt URL on port 443.")
    hostname = parsed.hostname.rstrip(".").lower()
    try:
        literal_address = ipaddress.ip_address(hostname)
        resolved = [str(literal_address)]
    except ValueError:
        try:
            resolved = sorted({
                result[4][0]
                for result in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
            })
        except OSError as exc:
            raise ValueError(f"Unable to resolve import host: {exc}") from exc
    if not resolved or any(not ipaddress.ip_address(address).is_global for address in resolved):
        raise ValueError("Import URL must resolve only to public IP addresses.")

    connection = _PinnedHTTPSConnection(hostname, resolved[0], 443, timeout=20)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    try:
        connection.request(
            "GET",
            path,
            headers={"Host": parsed.netloc, "Accept": "text/plain", "User-Agent": "Fireblock/3.0"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Import download failed with HTTP {response.status}; redirects are not followed.")
        content = response.read(MAX_IMPORT_BYTES + 1)
    finally:
        connection.close()
    if len(content) > MAX_IMPORT_BYTES:
        raise ValueError("Import text file exceeds the 2 MiB size limit.")
    try:
        return content.decode("utf-8-sig"), hostname
    except UnicodeDecodeError as exc:
        raise ValueError("Import file must be UTF-8 encoded text.") from exc


def _extract_domains_from_text(text: str) -> Tuple[List[str], int]:
    """Parse unique valid domains from hosts-file or domain-per-line text."""
    domains_out: List[str] = []
    seen = set()
    skipped = 0
    for raw_line in text.splitlines():
        tokens = raw_line.split("#", 1)[0].split()
        if not tokens:
            continue
        try:
            ipaddress.ip_address(tokens[0])
            candidates = tokens[1:]
        except ValueError:
            candidates = tokens
        for token in candidates:
            domain = parse_domain(token)
            if not domain or domain in seen:
                skipped += 1
                continue
            seen.add(domain)
            domains_out.append(domain)
    return domains_out, skipped


def _get_host_preset(preset_id: str) -> Dict[str, object]:
    target_id = preset_id.strip()
    for item in CURATED_HOST_LISTS:
        if item["id"] == target_id:
            return item
    raise ValueError("Unknown curated hosts blocklist.")


def _fetch_preset_text(preset: Dict[str, object], config: FireblockConfig, refresh: bool = False) -> str:
    """Fetch a curated blocklist text file, using a short-lived cache for pagination."""
    preset_id = str(preset["id"])
    cache_dir = config.cache_dir / "presets"
    cache_path = cache_dir / f"{preset_id}.txt"
    if not refresh and cache_path.is_file():
        try:
            age = time.time() - cache_path.stat().st_mtime
            if age < PRESET_CACHE_TTL_SECONDS:
                return cache_path.read_text(encoding="utf-8")
        except OSError:
            pass

    text, _ = _fetch_import_text(str(preset["url"]))
    cache_dir.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f"{preset_id}-", suffix=".tmp", dir=str(cache_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(text)
        os.replace(temp_name, cache_path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
    return text


def _host_presets(config: FireblockConfig) -> Dict[str, object]:
    """Return curated hosts blocklist metadata and current saved-hosts capacity."""
    rules = read_local_rules(config.data_dir)
    saved_hosts = rules["hosts"]
    assert isinstance(saved_hosts, dict)
    return {
        "presets": CURATED_HOST_LISTS,
        "limits": {"hosts": {"saved": len(saved_hosts), "max": MAX_MANUAL_HOSTS}},
    }


def _preview_host_preset(
    config: FireblockConfig,
    preset_id: str,
    offset: int = 0,
    limit: int = 50,
    search: str = "",
    refresh: bool = False,
) -> Dict[str, object]:
    """Fetch and paginate domains from a curated blocklist without saving anything."""
    preset = _get_host_preset(preset_id)
    text = _fetch_preset_text(preset, config, refresh=refresh)
    all_domains, _ = _extract_domains_from_text(text)

    rules = read_local_rules(config.data_dir)
    saved_hosts = rules["hosts"]
    blocked_hosts = rules["blocked_hosts"]
    host_sources = rules["host_sources"]
    assert isinstance(saved_hosts, dict) and isinstance(blocked_hosts, dict) and isinstance(host_sources, dict)

    search_cf = search.strip().casefold()
    matched = [domain for domain in all_domains if not search_cf or search_cf in domain]
    selected_offset = max(0, offset)
    selected_limit = max(1, min(200, limit))
    page_domains = matched[selected_offset : selected_offset + selected_limit]
    return {
        "preset": preset,
        "total": len(matched),
        "allTotal": len(all_domains),
        "offset": selected_offset,
        "limit": selected_limit,
        "limits": {"saved": len(saved_hosts), "max": MAX_MANUAL_HOSTS},
        "items": [
            {
                "domain": domain,
                "saved": domain in saved_hosts,
                "blocked": domain in blocked_hosts,
                "source": host_sources.get(domain, ""),
            }
            for domain in page_domains
        ],
    }


def _add_host_preset(body: Dict[str, object], config: FireblockConfig) -> Dict[str, object]:
    """Stage or explicitly block selected or all domains from a curated hosts list."""
    preset_id = str(body.get("id", "")).strip()
    preset = _get_host_preset(preset_id)
    raw_values = body.get("values")
    search = str(body.get("search", "")).strip().casefold()
    apply_block = body.get("applyBlock", False)
    if not isinstance(apply_block, bool):
        raise ValueError("applyBlock must be true or false.")
    if raw_values is not None and not isinstance(raw_values, list):
        raise ValueError("values must be a list of domain names.")

    skipped_invalid = 0
    candidates: List[str] = []
    if raw_values is not None:
        seen = set()
        for raw_item in raw_values:
            domain = parse_domain(str(raw_item))
            if not domain:
                skipped_invalid += 1
                continue
            if domain not in seen:
                seen.add(domain)
                candidates.append(domain)
    else:
        text = _fetch_preset_text(preset, config)
        all_domains, _ = _extract_domains_from_text(text)
        candidates = [d for d in all_domains if not search or search in d]

    if not candidates:
        raise ValueError("No valid domains matched this curated list.")

    rules = read_local_rules(config.data_dir)
    entries = rules["hosts"]
    sources_map = rules["host_sources"]
    assert isinstance(entries, dict) and isinstance(sources_map, dict)

    source_tag = f"preset:{preset_id}"
    added: List[str] = []
    skipped_existing = 0
    capped_remaining = 0
    target_values: List[str] = []

    for domain in candidates:
        if domain in entries:
            skipped_existing += 1
            if raw_values is not None:
                target_values.append(domain)
            continue
        if len(entries) >= MAX_MANUAL_HOSTS:
            capped_remaining += 1
            continue
        entries[domain] = "0.0.0.0"
        sources_map[domain] = source_tag
        added.append(domain)
        target_values.append(domain)

    rules["hosts"] = entries
    rules["host_sources"] = sources_map

    if not target_values and capped_remaining > 0:
        raise ValueError(f"The saved hosts list has reached its {MAX_MANUAL_HOSTS:,}-entry limit.")

    if apply_block and target_values:
        adapter = get_platform_adapter()
        status = adapter.status()
        _apply_block_targets("hosts", target_values, rules, adapter, status, blocked=True)

    if added or (apply_block and target_values):
        _write_rules(config.data_dir, rules)
        _record_activity(
            config.data_dir,
            "preset_block_hosts" if apply_block else "preset_add_hosts",
            {
                "value": preset_id,
                "count": len(target_values) if apply_block else len(added),
                "status": "blocked" if apply_block else "staged",
            },
        )

    return {
        "id": preset_id,
        "name": preset["name"],
        "added": len(added),
        "skippedExisting": skipped_existing,
        "skippedInvalid": skipped_invalid,
        "cappedRemaining": capped_remaining,
        "blocked": apply_block,
        "blockedCount": len(target_values) if apply_block else 0,
        "totalSaved": len(entries),
    }


def _import_list(body: Dict[str, object], config: FireblockConfig) -> Dict[str, object]:
    resource = str(body.get("resource", ""))
    if resource not in ("hosts", "firewall"):
        raise ValueError("Import resource must be hosts or firewall.")
    url = str(body.get("url", "")).strip()
    if not url:
        raise ValueError("Enter an HTTPS URL for a plain-text list.")
    text, hostname = _fetch_import_text(url)
    rules = read_local_rules(config.data_dir)
    added: List[str] = []
    skipped = 0
    source = f"imported:{hostname}"

    if resource == "hosts":
        entries = rules["hosts"]
        sources = rules["host_sources"]
        assert isinstance(entries, dict) and isinstance(sources, dict)
        parsed_domains, skipped = _extract_domains_from_text(text)
        for domain in parsed_domains:
            if domain in entries:
                skipped += 1
                continue
            if len(entries) >= MAX_MANUAL_HOSTS or len(added) >= MAX_IMPORTED_HOSTS:
                raise ValueError(f"Import exceeds the {min(MAX_MANUAL_HOSTS, MAX_IMPORTED_HOSTS):,} host-entry limit.")
            entries[domain] = "0.0.0.0"
            sources[domain] = source
            added.append(domain)
        rules["hosts"] = entries
        rules["host_sources"] = sources
    else:
        entries = rules["firewall"]
        sources = rules["firewall_sources"]
        assert isinstance(entries, list) and isinstance(sources, dict)
        for raw_line in text.splitlines():
            tokens = raw_line.split("#", 1)[0].split()
            if not tokens:
                continue
            try:
                value = _normalize_firewall_value(tokens[0])
            except ValueError:
                skipped += 1
                continue
            if value in entries:
                skipped += 1
                continue
            if len(entries) >= MAX_MANUAL_FIREWALL_ENTRIES or len(added) >= MAX_IMPORTED_ENTRIES:
                raise ValueError(f"Import exceeds the {MAX_IMPORTED_ENTRIES} entry limit.")
            entries.append(value)
            sources[value] = source
            added.append(value)
        rules["firewall"] = sorted(entries)
        rules["firewall_sources"] = sources

    if not added:
        raise ValueError("No new valid entries were found in the text file.")
    _write_rules(config.data_dir, rules)
    _record_activity(
        config.data_dir,
        f"import_{resource}",
        {"value": hostname, "status": "staged", "count": len(added)},
    )
    return {"added": len(added), "skipped": skipped, "source": source, "entries": _entries(config, resource)}


def _serialize_platform_verdict(item: PlatformVerdict) -> Dict[str, object]:
    return {
        "platform": item.platform,
        "verdict": item.verdict,
        "maliciousCount": item.malicious_count,
        "suspiciousCount": item.suspicious_count,
        "confidenceScore": item.confidence_score,
        "country": item.country,
        "asnOwner": item.asn_owner,
        "tags": item.tags,
        "details": item.details,
        "error": item.error,
    }


def _prepare_check_targets(body: Dict[str, object], config: FireblockConfig) -> List[Dict[str, object]]:
    targets = body.get("targets")
    if not isinstance(targets, list):
        raise ValueError("Provide a targets array.")
    cleaned = list(dict.fromkeys(str(target).strip() for target in targets if str(target).strip()))
    if not cleaned or len(cleaned) > 10:
        raise ValueError("Provide between 1 and 10 targets.")
    prepared: List[Dict[str, object]] = []
    for target in cleaned:
        kind = classify_target(target)
        if kind not in ("ip", "domain"):
            raise ValueError(f"Reputation checks support IP addresses and domains, not: {target}")
        firewall_eligible = False
        if kind == "ip":
            try:
                _normalize_firewall_value(target)
                firewall_eligible = True
            except ValueError:
                pass
        local = _find_local_matches(target, config)
        prepared.append(
            {
                "target": target,
                "kind": kind,
                "firewallEligible": firewall_eligible,
                "localMatches": local,
            }
        )
    return prepared


def _check_targets(body: Dict[str, object], config: FireblockConfig) -> Dict[str, object]:
    prepared = _prepare_check_targets(body, config)
    results = []
    for entry in prepared:
        target = str(entry["target"])
        local = entry["localMatches"]
        assert isinstance(local, list)
        result = check_target_across_platforms(target, config, local_matches=local)
        results.append(
            {
                "target": result.target,
                "kind": result.kind,
                "firewallEligible": bool(entry["firewallEligible"]),
                "overallVerdict": result.overall_verdict,
                "localMatches": result.local_matches,
                "platforms": [_serialize_platform_verdict(item) for item in result.platform_verdicts],
            }
        )
    return {"results": results}


def stream_check_targets(
    body: Dict[str, object],
    config: FireblockConfig,
    emit: Callable[[str, Dict[str, object]], None],
) -> None:
    """Run reputation checks and emit per-target and per-provider events incrementally."""
    prepared = _prepare_check_targets(body, config)
    tasks_by_target: Dict[str, List[Tuple[str, Callable[[], PlatformVerdict]]]] = {}
    local_matches_by_target: Dict[str, List[str]] = {}
    verdicts_by_target: Dict[str, List[PlatformVerdict]] = {}

    all_tasks: List[Tuple[str, str, Callable[[], PlatformVerdict]]] = []
    for entry in prepared:
        target = str(entry["target"])
        kind = str(entry["kind"])
        local = entry["localMatches"]
        assert isinstance(local, list)
        tasks = get_platform_tasks(target, kind, config)
        tasks_by_target[target] = tasks
        local_matches_by_target[target] = local
        verdicts_by_target[target] = []
        emit(
            "target",
            {
                "target": target,
                "kind": kind,
                "firewallEligible": bool(entry["firewallEligible"]),
                "localMatches": local,
                "expectedPlatforms": [name for name, _ in tasks],
            },
        )
        for platform_name, fn in tasks:
            all_tasks.append((target, platform_name, fn))

    if all_tasks:
        with ThreadPoolExecutor(max_workers=min(8, len(all_tasks))) as pool:
            future_map = {
                pool.submit(fn): (target, platform_name)
                for target, platform_name, fn in all_tasks
            }
            for future in as_completed(future_map):
                target, platform_name = future_map[future]
                try:
                    verdict = future.result()
                except Exception as exc:
                    verdict = PlatformVerdict(
                        platform=platform_name,
                        target=target,
                        verdict="error",
                        error=str(exc),
                    )
                emit(
                    "platform",
                    {
                        "target": target,
                        "platform": _serialize_platform_verdict(verdict),
                    },
                )
                verdicts_by_target[target].append(verdict)
                if len(verdicts_by_target[target]) == len(tasks_by_target[target]):
                    overall = compute_overall_verdict(
                        verdicts_by_target[target],
                        local_matches_by_target[target],
                    )
                    _record_activity(
                        config.data_dir,
                        "check",
                        {"value": target, "verdict": overall},
                    )
                    emit(
                        "target_done",
                        {
                            "target": target,
                            "overallVerdict": overall,
                        },
                    )

    emit("done", {"checked": len(prepared)})


def _classify_indicator_for_report(value: str) -> Tuple[str, Optional[str]]:
    if "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
            return "cidr", "firewall" if is_public_routable_network(network) else None
        except ValueError:
            return "unknown", None
    try:
        address = ipaddress.ip_address(value)
        return "ip", "firewall" if is_public_routable_ip(address) else None
    except ValueError:
        pass
    if parse_domain(value):
        return "domain", "hosts"
    return "unknown", None


def _enrich_report_sources(report: object, config: FireblockConfig) -> Dict[str, Dict[str, object]]:
    """Attach feed metadata and per-kind indicator breakdowns to saved report source stats."""
    from .models import AggregationReport

    assert isinstance(report, AggregationReport)
    meta_by_name: Dict[str, Dict[str, str]] = dict(PLATFORM_FEED_METADATA)
    for feed in list(BUILTIN_FEEDS) + build_custom_feed_sources(config.custom_feeds):
        meta_by_name[feed.name] = {
            "category": feed.category,
            "kind": feed.kind,
            "description": feed.description,
            "url": feed.url,
        }

    breakdowns: Dict[str, Dict[str, int]] = {}
    for indicator, sources in report.indicator_sources.items():
        ind_kind, _ = _classify_indicator_for_report(indicator)
        if ind_kind not in ("ip", "cidr", "domain"):
            continue
        for src in sources:
            counts = breakdowns.setdefault(src, {"ip": 0, "cidr": 0, "domain": 0})
            counts[ind_kind] += 1

    enriched: Dict[str, Dict[str, object]] = {}
    for name, raw_stats in report.source_stats.items():
        entry = dict(raw_stats)
        meta = meta_by_name.get(name)
        if meta:
            entry.setdefault("description", meta["description"])
            entry.setdefault("category", meta["category"])
            entry.setdefault("kind", meta["kind"])
            entry.setdefault("url", meta["url"])
        if name in breakdowns:
            entry["breakdown"] = breakdowns[name]
        enriched[name] = entry
    return enriched


def _report_source_items(
    config: FireblockConfig,
    source: str,
    offset: int = 0,
    limit: int = 50,
    search: str = "",
    kind: str = "",
) -> Dict[str, object]:
    cleaned_source = source.strip()
    if not cleaned_source:
        raise ValueError("Provide a feed source name.")
    if is_excluded_source(cleaned_source):
        raise ValueError(f"Feed source '{cleaned_source}' has been removed.")
    cleaned_kind = kind.strip().lower()
    if cleaned_kind not in ("", "all", "ip", "cidr", "domain"):
        raise ValueError("Indicator kind filter must be all, ip, cidr, or domain.")

    report = load_saved_indicators(config.data_dir)
    rules = read_local_rules(config.data_dir)
    saved_hosts = rules["hosts"]
    blocked_hosts = rules["blocked_hosts"]
    saved_firewall_list = rules["firewall"]
    blocked_firewall_list = rules["blocked_firewall"]
    assert isinstance(saved_hosts, dict) and isinstance(blocked_hosts, dict)
    assert isinstance(saved_firewall_list, list) and isinstance(blocked_firewall_list, list)
    saved_firewall = set(saved_firewall_list)
    blocked_firewall = set(blocked_firewall_list)

    needle = search.strip().casefold()
    kind_counts = {"ip": 0, "cidr": 0, "domain": 0}
    matched: List[Tuple[str, str, Optional[str], List[str]]] = []

    for value, sources in report.indicator_sources.items():
        if cleaned_source not in sources:
            continue
        ind_kind, resource = _classify_indicator_for_report(value)
        if ind_kind in kind_counts:
            kind_counts[ind_kind] += 1
        if cleaned_kind not in ("", "all") and ind_kind != cleaned_kind:
            continue
        if needle and needle not in value.casefold():
            continue
        matched.append((value, ind_kind, resource, sources))

    matched.sort(key=lambda item: item[0])
    selected_offset = max(0, offset)
    selected_limit = max(1, min(200, limit))
    page_items = matched[selected_offset : selected_offset + selected_limit]

    return {
        "source": cleaned_source,
        "total": len(matched),
        "counts": kind_counts,
        "offset": selected_offset,
        "limit": selected_limit,
        "limits": {
            "hosts": {"saved": len(saved_hosts), "max": MAX_MANUAL_HOSTS},
            "firewall": {"saved": len(saved_firewall), "max": MAX_MANUAL_FIREWALL_ENTRIES},
        },
        "items": [
            {
                "value": value,
                "kind": ind_kind,
                "resource": resource,
                "saved": (
                    value in saved_hosts
                    if resource == "hosts"
                    else (value in saved_firewall if resource == "firewall" else False)
                ),
                "blocked": (
                    value in blocked_hosts
                    if resource == "hosts"
                    else (value in blocked_firewall if resource == "firewall" else False)
                ),
                "sources": sources,
            }
            for value, ind_kind, resource, sources in page_items
        ],
    }


def _add_report_items(body: Dict[str, object], config: FireblockConfig) -> Dict[str, object]:
    source = str(body.get("source", "")).strip()
    if not source or is_excluded_source(source):
        raise ValueError("Provide a valid feed source.")
    resource = str(body.get("resource", "")).strip()
    if resource not in ("hosts", "firewall"):
        raise ValueError("Target resource must be hosts or firewall.")
    apply_block = body.get("applyBlock", False)
    if not isinstance(apply_block, bool):
        raise ValueError("applyBlock must be true or false.")

    raw_values = body.get("values")
    search = str(body.get("search", "")).strip().casefold()
    candidates: List[str] = []
    skipped_invalid = 0

    if raw_values is not None:
        if not isinstance(raw_values, list) or not raw_values:
            raise ValueError("Provide one or more indicator values.")
        seen = set()
        for raw_item in raw_values:
            text = str(raw_item).strip()
            if not text:
                skipped_invalid += 1
                continue
            try:
                if resource == "hosts":
                    normalized = parse_domain(text)
                    if not normalized:
                        raise ValueError("Invalid domain")
                else:
                    normalized = _normalize_firewall_value(text)
            except ValueError:
                skipped_invalid += 1
                continue
            if normalized not in seen:
                seen.add(normalized)
                candidates.append(normalized)
    else:
        report = load_saved_indicators(config.data_dir)
        for value, sources in sorted(report.indicator_sources.items()):
            if source not in sources:
                continue
            if search and search not in value.casefold():
                continue
            ind_kind, item_resource = _classify_indicator_for_report(value)
            if item_resource != resource:
                continue
            if resource == "hosts" and ind_kind == "domain":
                candidates.append(value)
            elif resource == "firewall" and ind_kind in ("ip", "cidr"):
                candidates.append(value)

    if not candidates:
        raise ValueError(f"No valid {resource} indicators matched the request.")

    rules = read_local_rules(config.data_dir)
    source_tag = f"feed:{source}"
    added: List[str] = []
    skipped_existing = 0
    capped_remaining = 0
    target_values: List[str] = []

    if resource == "hosts":
        entries = rules["hosts"]
        sources_map = rules["host_sources"]
        assert isinstance(entries, dict) and isinstance(sources_map, dict)
        limit = MAX_MANUAL_HOSTS
        for domain in candidates:
            if domain in entries:
                skipped_existing += 1
                if raw_values is not None:
                    target_values.append(domain)
                continue
            if len(entries) >= limit:
                capped_remaining += 1
                continue
            entries[domain] = "0.0.0.0"
            sources_map[domain] = source_tag
            added.append(domain)
            target_values.append(domain)
        rules["hosts"] = entries
        rules["host_sources"] = sources_map
        total_saved = len(entries)
    else:
        entries_list = rules["firewall"]
        sources_map = rules["firewall_sources"]
        assert isinstance(entries_list, list) and isinstance(sources_map, dict)
        existing_set = set(entries_list)
        limit = MAX_MANUAL_FIREWALL_ENTRIES
        for value in candidates:
            if value in existing_set:
                skipped_existing += 1
                if raw_values is not None:
                    target_values.append(value)
                continue
            if len(entries_list) >= limit:
                capped_remaining += 1
                continue
            entries_list.append(value)
            existing_set.add(value)
            sources_map[value] = source_tag
            added.append(value)
            target_values.append(value)
        rules["firewall"] = sorted(entries_list)
        rules["firewall_sources"] = sources_map
        total_saved = len(entries_list)

    if not target_values and capped_remaining > 0:
        raise ValueError(f"The saved {resource} list has reached its {limit:,}-entry limit.")

    if apply_block and target_values:
        adapter = get_platform_adapter()
        status = adapter.status()
        _apply_block_targets(resource, target_values, rules, adapter, status, blocked=True)

    if added or (apply_block and target_values):
        _write_rules(config.data_dir, rules)
        _record_activity(
            config.data_dir,
            f"report_{'block' if apply_block else 'add'}_{resource}",
            {
                "value": source,
                "count": len(target_values) if apply_block else len(added),
                "status": "blocked" if apply_block else "staged",
            },
        )

    return {
        "source": source,
        "resource": resource,
        "added": len(added),
        "skippedExisting": skipped_existing,
        "skippedInvalid": skipped_invalid,
        "cappedRemaining": capped_remaining,
        "blocked": apply_block,
        "blockedCount": len(target_values) if apply_block else 0,
        "totalSaved": total_saved,
    }


def dispatch(method: str, path: str, body: Optional[Dict[str, object]] = None) -> Tuple[int, object]:
    """Dispatch one local API request and return its HTTP status and JSON payload."""
    data = body or {}
    config = load_config()
    adapter = get_platform_adapter()
    try:
        if path == "/api/health" and method == "GET":
            return 200, {"service": "fireblock-local", "status": "healthy", "os": adapter.name}
        if path == "/api/status" and method == "GET":
            return 200, {
                "platform": adapter.status(),
                "configuredApiKeys": {
                    "virustotal": bool(config.virustotal_api_key),
                    "abuseipdb": bool(config.abuseipdb_api_key),
                    "otx": bool(config.otx_api_key),
                    "abusech": bool(config.abusech_auth_key),
                    "phishstats": bool(config.phishstats_api_key),
                },
            }
        if path == "/api/hosts/status" and method == "GET":
            return 200, {"platform": adapter.hosts_status()}
        if path == "/api/logs" and method == "GET":
            events: List[Dict[str, object]] = []
            log_path = config.data_dir / "activity.jsonl"
            if log_path.is_file():
                with log_path.open("r", encoding="utf-8") as file:
                    for line in file:
                        try:
                            event = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(event, dict):
                            events.append(event)
            return 200, {"events": events[-100:]}
        if path == "/api/sources" and method == "GET":
            feeds = [
                feed
                for feed in list(BUILTIN_FEEDS) + build_custom_feed_sources(config.custom_feeds)
                if not is_excluded_source(feed.name, feed.url)
            ]
            return 200, {
                "feeds": [
                    {"name": feed.name, "category": feed.category, "kind": feed.kind, "description": feed.description}
                    for feed in feeds
                ]
            }
        if path == "/api/report" and method == "GET":
            report = load_saved_indicators(config.data_dir)
            report_path = config.data_dir / "report.json"
            try:
                updated_at = datetime.fromtimestamp(report_path.stat().st_mtime, timezone.utc).isoformat()
            except FileNotFoundError:
                updated_at = None
            return 200, {
                "counts": {
                    "ips_v4": len(report.ips_v4),
                    "ips_v6": len(report.ips_v6),
                    "cidrs_v4": len(report.cidrs_v4),
                    "cidrs_v6": len(report.cidrs_v6),
                    "domains": len(report.domains),
                },
                "updatedAt": updated_at,
                "sources": _enrich_report_sources(report, config),
                "errors": report.errors,
            }
        if path == "/api/report/source" and method == "GET":
            query = data.get("query", {})
            if not isinstance(query, dict):
                query = {}
            try:
                offset = max(0, int(query.get("offset", 0)))
                limit = max(1, min(200, int(query.get("limit", 50))))
            except (TypeError, ValueError):
                raise ValueError("Feed pagination requires numeric offset and limit values.")
            source_name = str(query.get("source", ""))
            search = str(query.get("search", ""))
            kind_filter = str(query.get("kind", ""))
            return 200, _report_source_items(config, source_name, offset, limit, search, kind_filter)
        if path == "/api/report/add" and method == "POST":
            return 200, _add_report_items(data, config)
        if path == "/api/check" and method == "POST":
            result = _check_targets(data, config)
            for item in result["results"]:
                _record_activity(
                    config.data_dir,
                    "check",
                    {"value": item["target"], "verdict": item["overallVerdict"]},
                )
            return 200, result
        if path == "/api/entries" and method == "GET":
            query = data.get("query", {})
            if not isinstance(query, dict):
                query = {}
            try:
                offset = max(0, int(query.get("offset", 0)))
                limit = max(1, min(200, int(query.get("limit", 10))))
            except (TypeError, ValueError):
                raise ValueError("Entry pagination requires numeric offset and limit values.")
            resource = str(query.get("resource", "")) or None
            if resource not in (None, "hosts", "firewall"):
                raise ValueError("Entry resource must be hosts or firewall.")
            search = str(query.get("search", ""))
            return 200, _entries(config, resource, offset, limit, search)
        if path in ("/api/entries/hosts", "/api/entries/firewall") and method in ("POST", "PUT", "DELETE"):
            resource = path.rsplit("/", 1)[-1]
            return 200, _mutate_entry(method, resource, data, config)
        if path in (
            "/api/entries/hosts/block",
            "/api/entries/hosts/unblock",
            "/api/entries/firewall/block",
            "/api/entries/firewall/unblock",
        ) and method == "POST":
            parts = path.strip("/").split("/")
            resource, action = parts[-2], parts[-1]
            raw_values = data.get("values")
            if isinstance(raw_values, list):
                return 200, _set_blocked_many(resource, raw_values, action == "block", config)
            target = str(data.get("value", "")).strip()
            return 200, _set_blocked(resource, target, action == "block", config)
        if path == "/api/hosts/presets" and method == "GET":
            return 200, _host_presets(config)
        if path == "/api/hosts/presets/preview" and method == "GET":
            query = data.get("query", {})
            if not isinstance(query, dict):
                query = {}
            try:
                offset = max(0, int(query.get("offset", 0)))
                limit = max(1, min(200, int(query.get("limit", 50))))
            except (TypeError, ValueError):
                raise ValueError("Preset preview pagination requires numeric offset and limit values.")
            preset_id = str(query.get("id", ""))
            search = str(query.get("search", ""))
            refresh = str(query.get("refresh", "")).lower() in ("1", "true", "yes")
            return 200, _preview_host_preset(config, preset_id, offset, limit, search, refresh)
        if path == "/api/hosts/presets/add" and method == "POST":
            return 200, _add_host_preset(data, config)
        if path == "/api/hosts/restore-default" and method == "POST":
            if adapter.name != "windows":
                raise ValueError("Restoring the Microsoft default hosts file is only available on Windows.")
            result = adapter.restore_default_hosts()
            rules = read_local_rules(config.data_dir)
            rules["blocked_hosts"] = {}
            _write_rules(config.data_dir, rules)
            _record_activity(
                config.data_dir,
                "restore_default_hosts",
                {"value": str(result.get("hosts_path", "")), "status": "success"},
            )
            return 200, {"result": result}
        if path == "/api/firewall/clear" and method == "POST":
            result = adapter.apply_firewall_blocks([], [], [], [])
            rules = read_local_rules(config.data_dir)
            rules["blocked_firewall"] = []
            _write_rules(config.data_dir, rules)
            _record_activity(
                config.data_dir,
                "clear_firewall_blocks",
                {"status": "success"},
            )
            return 200, {"result": result}
        if path == "/api/import" and method == "POST":
            return 200, _import_list(data, config)
        if path == "/api/update" and method == "POST":
            dry_run = data.get("dryRun", False)
            if not isinstance(dry_run, bool):
                raise ValueError("dryRun must be true or false.")
            report = aggregate_threats(config, save_outputs=not dry_run)
            _record_activity(
                config.data_dir,
                "preview_feed_update" if dry_run else "feed_update",
                {"status": "saved" if not dry_run else "preview"},
            )
            return 200, {
                "fetched": {
                    "ips_v4": len(report.ips_v4),
                    "ips_v6": len(report.ips_v6),
                    "cidrs_v4": len(report.cidrs_v4),
                    "cidrs_v6": len(report.cidrs_v6),
                    "domains": len(report.domains),
                    "errors": report.errors,
                },
                "saved": not dry_run,
                "message": "Feed indicators were saved for review only; no hosts or firewall entries were changed.",
            }
        return 404, {"error": "Not found."}
    except PermissionError as exc:
        return 403, {"error": str(exc)}
    except (ValueError, RuntimeError) as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:
        return 500, {"error": str(exc)}


def main() -> int:
    try:
        request = json.load(os.fdopen(0, "r", encoding="utf-8"))
        if not isinstance(request, dict):
            raise ValueError("Request must be a JSON object.")
        method = str(request.get("method", "GET")).upper()
        path = str(request.get("path", "/"))
        body = request.get("body")
        if not isinstance(body, dict):
            body = {}
    except Exception as exc:
        print(json.dumps({"status": 400, "body": {"error": str(exc)}}, ensure_ascii=True), flush=True)
        return 0

    if path == "/api/check/stream" and method == "POST":
        def emit(event: str, payload: Dict[str, object]) -> None:
            print(json.dumps({"event": event, "data": payload}, ensure_ascii=True), flush=True)

        try:
            config = load_config()
            stream_check_targets(body, config, emit)
        except PermissionError as exc:
            emit("error", {"error": str(exc), "status": 403})
        except (ValueError, RuntimeError) as exc:
            emit("error", {"error": str(exc), "status": 400})
        except Exception as exc:
            emit("error", {"error": str(exc), "status": 500})
        return 0

    try:
        status, response = dispatch(method, path, body)
    except Exception as exc:
        status, response = 400, {"error": str(exc)}
    print(json.dumps({"status": status, "body": response}, ensure_ascii=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
