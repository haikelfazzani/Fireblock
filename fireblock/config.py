"""Configuration, environment variable, and path management for Fireblock."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


DEFAULT_ALLOWLIST_DOMAINS: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
}


@dataclass
class FireblockConfig:
    """Runtime configuration loaded from defaults, config JSON, .env, and environment."""

    root_dir: Path
    data_dir: Path
    cache_dir: Path
    allowlist_file: Path
    virustotal_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    otx_api_key: Optional[str] = None
    abusech_auth_key: Optional[str] = None
    phishstats_api_key: Optional[str] = None
    request_timeout: int = 25
    max_workers: int = 8
    ipsum_min_score: int = 2
    abuseipdb_min_confidence: int = 90
    abuseipdb_limit: int = 10000
    vt_rate_limit_per_min: int = 4
    allowlist_ips: Set[str] = field(default_factory=set)
    allowlist_domains: Set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWLIST_DOMAINS))
    custom_feeds: List[Dict[str, str]] = field(default_factory=list)


def _load_dotenv(dotenv_path: Path) -> Dict[str, str]:
    """Parse simple KEY=VALUE lines from a .env file without modifying os.environ."""
    values: Dict[str, str] = {}
    if not dotenv_path.is_file():
        return values
    for raw_line in dotenv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


def _get_env(key: str, dotenv_values: Dict[str, str], *aliases: str) -> Optional[str]:
    """Retrieve a non-empty environment value from os.environ or .env."""
    for candidate in (key, *aliases):
        val = os.environ.get(candidate)
        if val and val.strip():
            return val.strip()
        val = dotenv_values.get(candidate)
        if val and val.strip():
            return val.strip()
    return None


def _load_allowlist_file(path: Path) -> tuple[Set[str], Set[str]]:
    """Load user-defined allowlist IPs/CIDRs and domains from a text file."""
    ips: Set[str] = set()
    domains: Set[str] = set()
    if not path.is_file():
        return ips, domains
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        # Basic split: IP/CIDR tokens start with hex/digits or contain ':'/'/'; domains otherwise
        if "/" in line or ":" in line or all(ch.isdigit() or ch == "." for ch in line):
            ips.add(line)
        else:
            domains.add(line)
    return ips, domains


def load_config(root_dir: Optional[Path] = None, config_path: Optional[Path] = None) -> FireblockConfig:
    """Build FireblockConfig from repo root, optional JSON config, .env, and environment."""
    resolved_root = Path(root_dir) if root_dir else Path(__file__).resolve().parent.parent
    data_dir = resolved_root / "data"
    cache_dir = data_dir / "cache"
    allowlist_file = resolved_root / "allowlist.txt"

    dotenv_values = _load_dotenv(resolved_root / ".env")
    cfg_file = Path(config_path) if config_path else (resolved_root / "fireblock.json")
    json_cfg: Dict[str, object] = {}
    if cfg_file.is_file():
        try:
            loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                json_cfg = loaded
        except (OSError, json.JSONDecodeError):
            json_cfg = {}

    cfg = FireblockConfig(
        root_dir=resolved_root,
        data_dir=data_dir,
        cache_dir=cache_dir,
        allowlist_file=allowlist_file,
        virustotal_api_key=_get_env("VIRUSTOTAL_API_KEY", dotenv_values, "VT_API_KEY")
        or _str_opt(json_cfg.get("virustotal_api_key")),
        abuseipdb_api_key=_get_env("ABUSEIPDB_API_KEY", dotenv_values)
        or _str_opt(json_cfg.get("abuseipdb_api_key")),
        otx_api_key=_get_env("OTX_API_KEY", dotenv_values, "ALIENVAULT_OTX_API_KEY")
        or _str_opt(json_cfg.get("otx_api_key")),
        abusech_auth_key=_get_env("ABUSECH_AUTH_KEY", dotenv_values, "THREATFOX_API_KEY", "URLHAUS_AUTH_KEY")
        or _str_opt(json_cfg.get("abusech_auth_key")),
        phishstats_api_key=_get_env("PHISHSTATS_API_KEY", dotenv_values)
        or _str_opt(json_cfg.get("phishstats_api_key")),
        request_timeout=int(json_cfg.get("request_timeout", 25)),
        max_workers=int(json_cfg.get("max_workers", 8)),
        ipsum_min_score=int(json_cfg.get("ipsum_min_score", 2)),
        abuseipdb_min_confidence=int(json_cfg.get("abuseipdb_min_confidence", 90)),
        abuseipdb_limit=int(json_cfg.get("abuseipdb_limit", 10000)),
        vt_rate_limit_per_min=int(json_cfg.get("vt_rate_limit_per_min", 4)),
    )

    if isinstance(json_cfg.get("allowlist_ips"), list):
        cfg.allowlist_ips.update(str(x).strip().lower() for x in json_cfg["allowlist_ips"] if str(x).strip())
    if isinstance(json_cfg.get("allowlist_domains"), list):
        cfg.allowlist_domains.update(str(x).strip().lower() for x in json_cfg["allowlist_domains"] if str(x).strip())
    if isinstance(json_cfg.get("custom_feeds"), list):
        cfg.custom_feeds = [item for item in json_cfg["custom_feeds"] if isinstance(item, dict)]

    file_ips, file_domains = _load_allowlist_file(allowlist_file)
    cfg.allowlist_ips.update(file_ips)
    cfg.allowlist_domains.update(file_domains)
    return cfg


def _str_opt(value: object) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
