"""Lightweight stdlib HTTP client with retry and JSON helpers."""

import json
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit


USER_AGENT = "Fireblock/2.0 (+https://github.com/haikelfazzani/Fireblock)"

_SSL_LOCK = threading.Lock()
_SSL_CONTEXT: Optional[ssl.SSLContext] = None


def _build_ssl_context() -> ssl.SSLContext:
    """Create a default SSL context, including Windows intermediate CA store certs."""
    ctx = ssl.create_default_context()
    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        try:
            for cert_bytes, encoding, trust in ssl.enum_certificates("CA"):
                if encoding == "x509_asn" and trust is not False:
                    try:
                        ctx.load_verify_locations(cadata=cert_bytes)
                    except ssl.SSLError:
                        continue
        except OSError:
            pass
    return ctx


def _get_ssl_context(refresh: bool = False) -> ssl.SSLContext:
    global _SSL_CONTEXT
    with _SSL_LOCK:
        if _SSL_CONTEXT is None or refresh:
            _SSL_CONTEXT = _build_ssl_context()
        return _SSL_CONTEXT


def _refresh_windows_intermediate_certs(url: str) -> bool:
    """Trigger Windows CryptoAPI chain validation so missing AIA intermediates are cached."""
    if sys.platform != "win32":
        return False
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    port = parsed.port or 443
    hostname = parsed.hostname
    script = (
        f"$tcp = New-Object Net.Sockets.TcpClient('{hostname.replace(chr(39), '')}', {int(port)}); "
        "$ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, ({$true})); "
        "try { "
        f"$ssl.AuthenticateAsClient('{hostname.replace(chr(39), '')}'); "
        "$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate); "
        "$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain; "
        "if ($chain.Build($cert)) { Write-Output 'OK' } "
        "} finally { $ssl.Close(); $tcp.Close() }"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return "OK" in (proc.stdout or "")
    except Exception:
        return False


def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: int = 25,
    retries: int = 2,
) -> Tuple[int, bytes]:
    """Perform an HTTP request and return (status_code, body_bytes).

    Raises:
        urllib.error.HTTPError or urllib.error.URLError on persistent failure.
    """
    merged_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        merged_headers.update(headers)

    last_exc: Optional[Exception] = None
    refreshed_ca = False
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, headers=merged_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_get_ssl_context()) as resp:
                return int(resp.status), resp.read()
        except urllib.error.HTTPError as exc:
            # Do not retry client errors like 401/403/404/410; do retry 429/5xx
            if exc.code not in (429, 500, 502, 503, 504) or attempt >= retries:
                raise
            last_exc = exc
        except urllib.error.URLError as exc:
            if (
                not refreshed_ca
                and isinstance(exc.reason, ssl.SSLCertVerificationError)
                and _refresh_windows_intermediate_certs(url)
            ):
                refreshed_ca = True
                _get_ssl_context(refresh=True)
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=_get_ssl_context()) as resp:
                        return int(resp.status), resp.read()
                except Exception as retry_exc:
                    last_exc = retry_exc
                    if attempt >= retries:
                        raise
            elif attempt >= retries:
                raise
            else:
                last_exc = exc
        except (TimeoutError, OSError) as exc:
            if attempt >= retries:
                raise
            last_exc = exc
        time.sleep(1.0 * (attempt + 1))

    if last_exc:
        raise last_exc
    raise RuntimeError(f"Unexpected failure requesting {url}")


def fetch_text(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 25,
    retries: int = 2,
) -> str:
    """Fetch URL content decoded as UTF-8 text."""
    _, raw = http_request(url, method="GET", headers=headers, timeout=timeout, retries=retries)
    return raw.decode("utf-8", errors="ignore")


def fetch_json(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 25,
    retries: int = 2,
) -> Any:
    """Fetch or post JSON and parse the response."""
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    body: Optional[bytes] = None
    if payload is not None:
        req_headers.setdefault("Content-Type", "application/json")
        body = json.dumps(payload).encode("utf-8")
    _, raw = http_request(
        url,
        method=method,
        headers=req_headers,
        body=body,
        timeout=timeout,
        retries=retries,
    )
    return json.loads(raw.decode("utf-8", errors="replace"))
