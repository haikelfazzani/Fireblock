# Fireblock

Cross-platform (**Linux & Windows**) threat-intelligence aggregator, IP/domain reputation scanner, and firewall + hosts blocker.

Fireblock collects suspicious, malware, botnet C2, brute-force, and phishing IPs, CIDR ranges, and domains from online threat-intelligence directories and security platforms, then normalizes and deduplicates them for review. Fetching feeds, importing lists, and saving candidates never changes system rules; only an explicit per-entry **Block** action applies a selected target using native OS controls:

- **Linux**: `ipset` + `iptables` (bulk `ipset restore`, IPv4 & IPv6) or `nftables` (`nft`), plus `/etc/hosts`
- **Windows**: Windows Defender Firewall (`New-NetFirewallRule` inbound & outbound chunked rules), plus `%SystemRoot%\System32\drivers\etc\hosts`

---

## Online Threat Directories & Security Platforms

### Public Threat Intelligence Directories (No API Key Required)
- **IPsum** (`stamparm/ipsum`) — aggregated malicious/suspicious IPs ranked by blacklist hits
- **Feodo Tracker (abuse.ch)** — active botnet C2 IP blocklist
- **ThreatFox IOC Mirror** — malware IOC IPs
- **FireHOL Level 1** — high-confidence multi-source attacker & malware netset
- **Spamhaus DROP (IPv4 & IPv6)** — hijacked and cybercrime CIDR netblocks
- **Proofpoint Emerging Threats** — compromised host IPs
- **Blocklist.de** — active SSH/mail/web/FTP attackers
- **CINS Army** — active scanning & malicious IPs
- **Binary Defense** — Artillery Threat Intelligence banlist
- **GreenSnow** — real-time brute-force & port-scan blocklist
- **ThreatView** — high-confidence C2 & malicious IP feed
- **OpenPhish** — phishing URL feed (extracts phishing domains & direct IPs)
- **PhishStats** — high-confidence active phishing IPs & domains
- **Phishing Army** — phishing domain blocklist
- **Shodan InternetDB** — keyless IP lookup for open ports, vulnerabilities, and threat tags

### Security Platform Integrations (Optional API Keys)
Set any of these in your environment or `.env` (see `.env.example`):
- **VirusTotal (API v3)** — `VIRUSTOTAL_API_KEY`: inspect IP/domain reputations (`fireblock check`) with built-in caching & rate limiting, plus optional VT Intelligence search
- **AbuseIPDB (API v2)** — `ABUSEIPDB_API_KEY`: fetch high-confidence malicious IP blacklists & check individual IPs
- **AlienVault OTX (API v1)** — `OTX_API_KEY`: harvest indicators from subscribed pulses & check IPs/domains
- **abuse.ch ThreatFox & URLhaus** — `ABUSECH_AUTH_KEY`: fetch recent ThreatFox IOCs & URLhaus malware hostfile
- **PhishStats** — `PHISHSTATS_API_KEY` (optional, raises rate limits)

---

## Requirements

- **Python 3.9+** (uses only Python standard library — no third-party `pip` dependencies required)
- **Linux**: `ipset` + `iptables` (or `nftables`); blocking requires `root` (`sudo`)
- **Windows**: Windows Defender Firewall & PowerShell; blocking requires an **Administrator** terminal

Optional editable/package install:
```shell
pip install -e .
```

---

## Usage (Linux & Windows)

### 1. List all integrated directories & security platforms
```shell
python -m fireblock sources
```

### 2. Fetch suspicious, malware & phishing IPs/domains (safe, writes to `data/`)
```shell
python -m fireblock fetch
# Filter by category:
python -m fireblock fetch --categories malware,phishing,c2
```

### 3. Check specific IPs or domains on VirusTotal, AbuseIPDB, OTX, PhishStats & Shodan
```shell
python -m fireblock check 1.2.3.4 evil-phishing.example --json
python -m fireblock check --file suspects.txt
```

### 4. Fetch threat indicators for review (does not change system rules)
```shell
python -m fireblock update
# Preview a fetch without saving the report:
python -m fireblock update --dry-run
```

### 5. Block entries you explicitly selected in the local control panel

Adding or importing entries and updating threat feeds only saves candidates. In **Manage → Hosts** or **Manage → Firewall**, use the per-entry **Block** action to apply a specific candidate. The selected entry is the only new block; other active Fireblock rules are preserved. Blocking requires `sudo` on Linux or Administrator privileges on Windows.

### 6. Check status or remove Fireblock rules cleanly
```shell
python -m fireblock status
python -m fireblock unblock --all
```

---

## Local Next.js Control Panel (`web/`)

The local control panel uses Next.js 16 and the existing Python threat-intelligence and OS-adapter code. It runs only on `127.0.0.1`. Hosts and Firewall lists support manual entries, HTTPS `.txt` imports, search, pagination, and add/edit/delete. Entries and feed updates are staged for review; the system hosts file or firewall changes only after the user clicks **Block** on one specific entry. The Hosts page can restore the Microsoft sample after saving a backup; the Firewall page can clear Fireblock-managed block entries while preserving unrelated rules. Feed updates never apply indicators automatically.

```shell
# Install the local UI
cd web
npm install

# Start the panel (http://127.0.0.1:3000)
npm run dev
```

Configure optional provider keys in the repository-root `.env` (see `.env.example`). Feed updates and list management do not require elevation. Blocking or unblocking on the OS requires starting the control panel from a root/Administrator terminal. Windows uses the existing hosts file and Windows Defender Firewall adapters; Linux uses `/etc/hosts` and the available `ipset`/`iptables` or `nftables` backend. Existing hosts-file content is preserved; the standard Microsoft HOSTS sample is used only if a Windows hosts file is empty.

The local API is intentionally loopback-only and same-origin; do not expose the Next.js server to a network. The original CLI remains available for terminal use.

---

## Configuration & Safety

- **Private & Reserved IP Protection**: Private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local, multicast, and supernet (`< /8` IPv4, `< /16` IPv6) ranges are automatically filtered out.
- **Managed Hosts Block**: Fireblock only writes inside `# >>> FIREBLOCK START` ... `# <<< FIREBLOCK END` markers, preserving your existing hosts file entries and saving a `.fireblock.bak` backup.
- **Allowlist**: Add trusted IPs, CIDRs, or domains in `allowlist.txt` or `fireblock.json` (`fireblock.example.json`).

---

## Running Tests
```shell
python -m unittest discover -s tests -v
```

## License
Apache 2.0
