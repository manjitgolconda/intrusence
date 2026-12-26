"""
Privacy & Indicator Eligibility Validator for External Threat Intelligence Lookups.

Strictly prevents leaking internal/private/loopback/link-local/multicast IPs,
internal hostnames, credentials, sensitive URL paths/query parameters, or API keys
to external providers or application logs.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

INTERNAL_HOST_SUFFIXES = (".local", ".lan", ".internal", ".corp", ".home", ".localdomain", ".intranet")
SENSITIVE_QUERY_KEYS = ("token", "key", "secret", "password", "passwd", "auth", "session", "sid", "jwt", "apikey", "api_key")
HASH_RE_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
HASH_RE_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")


def normalize_ip(value: str) -> str | None:
    raw = (value or "").strip().split("%")[0]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def is_public_routable_ip(value: str) -> bool:
    """Return True ONLY for globally routable public IPv4/IPv6 addresses."""
    raw = (value or "").strip().split("%")[0]
    try:
        addr = ipaddress.ip_address(raw)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            return False
        if isinstance(addr, ipaddress.IPv4Address) and raw == "255.255.255.255":
            return False
        return bool(addr.is_global)
    except ValueError:
        return False


def is_public_domain(value: str) -> bool:
    host = (value or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return False
    if host.endswith(INTERNAL_HOST_SUFFIXES) or host in ("localhost", "localhost.localdomain"):
        return False
    # Reject bare IPs passed as domain
    if normalize_ip(host) is not None:
        return False
    return bool(DOMAIN_RE.match(host))


def validate_external_indicator(indicator_type: str, value: str) -> tuple[bool, str, str]:
    """
    Validate & normalize an indicator before submitting to any EXTERNAL provider.
    Returns (eligible, normalized_value, reason).
    """
    itype = (indicator_type or "").strip().lower()
    raw = (value or "").strip()
    if not raw:
        return False, "", "empty_indicator"

    if itype == "ip":
        norm = normalize_ip(raw)
        if norm is None:
            return False, "", "invalid_ip_address"
        if not is_public_routable_ip(norm):
            return False, norm, "non_public_or_reserved_ip_blocked"
        return True, norm, "ok"

    if itype == "ip_port":
        if ":" not in raw:
            return False, "", "invalid_ip_port_format"
        host, port_s = raw.rsplit(":", 1)
        host = host.strip("[]")
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            return False, "", "invalid_port"
        norm_ip = normalize_ip(host)
        if norm_ip is None:
            return False, "", "invalid_ip_address"
        if not is_public_routable_ip(norm_ip):
            return False, f"{norm_ip}:{int(port_s)}", "non_public_or_reserved_ip_blocked"
        fmt = f"[{norm_ip}]:{int(port_s)}" if ":" in norm_ip else f"{norm_ip}:{int(port_s)}"
        return True, fmt, "ok"

    if itype == "domain":
        host = raw.lower().rstrip(".")
        if not is_public_domain(host):
            return False, host, "internal_or_invalid_domain_blocked"
        return True, host, "ok"

    if itype == "url":
        try:
            parts = urlsplit(raw)
        except Exception:
            return False, "", "invalid_url"
        if parts.scheme.lower() not in ("http", "https"):
            return False, "", "unsupported_url_scheme"
        if parts.username or parts.password:
            return False, "", "url_credentials_blocked"
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return False, "", "url_missing_host"
        if normalize_ip(host) is not None:
            if not is_public_routable_ip(host):
                return False, "", "url_private_ip_blocked"
        elif not is_public_domain(host):
            return False, "", "url_internal_domain_blocked"
        # Strip query string and fragment to prevent leaking tokens/session IDs
        q_lower = (parts.query or "").lower()
        if any(f"{k}=" in q_lower for k in SENSITIVE_QUERY_KEYS):
            return False, "", "url_sensitive_query_blocked"
        sanitized = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", ""))
        return True, sanitized, "ok"

    if itype == "sha256":
        if not HASH_RE_SHA256.match(raw):
            return False, "", "invalid_sha256"
        return True, raw.lower(), "ok"

    if itype == "md5":
        if not HASH_RE_MD5.match(raw):
            return False, "", "invalid_md5"
        return True, raw.lower(), "ok"

    return False, "", f"unsupported_indicator_type:{itype}"


def sanitize_log_text(text: str, secrets: list[str] | None = None) -> str:
    """Redact any configured API keys or bearer strings from logs and error payloads."""
    out = str(text or "")
    for sec in secrets or []:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[REDACTED]")
    out = re.sub(r"(?i)(api[_-]?key|auth-key|x-apikey|key|token)\s*[:=]\s*[^\s,&\"']+", r"\1=[REDACTED]", out)
    return out
