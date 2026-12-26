"""
Phase 2 — Passive Asset Discovery & Identity Confidence Tracking.

Safely builds passive host profiles from genuinely observed network flows:
  - Tracks IP, MAC (ONLY when genuinely visible on L2 Ether frame), hostname
    (ONLY from registered inventory or explicitly supplied DNS/PTR metadata),
    first/last observed timestamps, network role, asset category, criticality,
    and observed communication peers.
  - Handles DHCP IP changes, NAT/gateway MAC sharing, and RFC 4941 IPv6 temporary
    privacy addresses explicitly via `identity_confidence` labels.
  - NEVER infers OS, hardware vendor, or device identity without supporting evidence.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import Asset, AssetProfile

MAX_PEERS_PER_PROFILE = 100
MAX_HISTORY_ITEMS = 20


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def classify_network_role(ip_str: str | None) -> str:
    if not ip_str:
        return "EXTERNAL"
    clean = ip_str.split("%")[0].strip()
    if clean == "255.255.255.255":
        return "MULTICAST"
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return "EXTERNAL"
    if addr.is_multicast:
        return "MULTICAST"
    if addr.is_link_local or addr.is_loopback:
        return "LOCAL_LINK"
    if addr.is_private:
        return "INTERNAL"
    return "EXTERNAL"


def is_ipv6_privacy_address(ip_str: str | None) -> bool:
    """Detect likely RFC 4941 temporary IPv6 privacy address (global unicast without ff:fe EUI-64)."""
    if not ip_str or ":" not in ip_str:
        return False
    clean = ip_str.split("%")[0].strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if addr.version != 6 or addr.is_link_local or addr.is_loopback or addr.is_multicast or addr.is_private:
        return False
    raw = addr.packed
    # EUI-64 interface IDs contain 0xFFFE in bytes 11..12; absence suggests random/privacy IID
    return not (raw[11] == 0xFF and raw[12] == 0xFE)


def _norm_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    s = str(mac).strip().lower()
    if not s or s in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return None
    return s


def _update_list(cur: list[str] | None, item: str, max_len: int = MAX_HISTORY_ITEMS) -> list[str]:
    out = list(cur or [])
    if item and item not in out:
        out.append(item)
    return out[-max_len:]


def _bump_peer(peers: dict[str, int] | None, peer_ip: str) -> dict[str, int]:
    out = dict(peers or {})
    if peer_ip:
        out[peer_ip] = int(out.get(peer_ip, 0)) + 1
    if len(out) > MAX_PEERS_PER_PROFILE:
        out = dict(sorted(out.items(), key=lambda kv: kv[1], reverse=True)[:MAX_PEERS_PER_PROFILE])
    return out


def observe_asset_from_flow(
    db: Session | None,
    flow_meta: dict[str, Any],
    data_source: str = "live",
    now_utc: datetime | None = None,
    commit: bool = False,
) -> AssetProfile | None:
    """
    Create or update passive AssetProfile for the flow initiator IP (never fabricates OS/vendor).
    Skips demonstration/synthetic data so test traffic never pollutes asset profiles.
    """
    if db is None:
        return None
    src_norm = (data_source or "live").lower()
    if src_norm in ("demo", "simulation", "synthetic"):
        return None

    ip = str(flow_meta.get("src_ip") or "").strip()
    if not ip:
        return None
    dst_ip = str(flow_meta.get("dst_ip") or "").strip()
    mac = _norm_mac(flow_meta.get("src_mac"))
    fwd_bytes = int(flow_meta.get("fwd_bytes") or flow_meta.get("byte_count") or 0)
    bwd_bytes = int(flow_meta.get("bwd_bytes") or 0)
    now = _ensure_utc(now_utc)
    role = classify_network_role(ip)
    asset_key = f"{src_norm}:{ip}"

    # Look up registered asset metadata (if analyst registered it)
    reg = db.query(Asset).filter(Asset.ip_address == ip).first()
    reg_hostname = reg.hostname if (reg and reg.hostname) else None
    reg_cat = reg.category if (reg and reg.category) else "unclassified_host"
    reg_crit = float(reg.criticality) if (reg and reg.criticality is not None) else 3.0

    # Explicit hostname only when provided in registered inventory or flow metadata (never guessed)
    explicit_host = reg_hostname or (str(flow_meta["hostname"]).strip() if flow_meta.get("hostname") else None)

    profile = db.query(AssetProfile).filter(AssetProfile.asset_key == asset_key).first()

    # Check DHCP/NAT signals for internal IPv4/IPv6 with genuinely visible MAC
    identity_conf = "EXTERNAL_IP" if role == "EXTERNAL" else "MEDIUM_STATIC_IP"
    identity_notes: list[str] = []
    prev_ips: list[str] = []
    prev_macs: list[str] = []

    if mac:
        same_mac_profiles = (
            db.query(AssetProfile)
            .filter(AssetProfile.mac_address == mac, AssetProfile.provenance == src_norm, AssetProfile.ip_address != ip)
            .all()
        )
        internal_same_mac = [p for p in same_mac_profiles if p.network_role == "INTERNAL"]
        if len(internal_same_mac) >= 2 and role == "INTERNAL":
            identity_conf = "UNCERTAIN_NAT"
            identity_notes.append(f"MAC {mac} observed across {len(internal_same_mac) + 1} internal IPs (possible NAT/gateway/router sharing).")
        elif internal_same_mac and role == "INTERNAL":
            identity_conf = "UNCERTAIN_DHCP"
            prev_ips = [p.ip_address for p in internal_same_mac][-MAX_HISTORY_ITEMS:]
            identity_notes.append(f"MAC {mac} previously observed on IP(s): {', '.join(prev_ips)} (possible DHCP reassignment).")
        elif role == "INTERNAL":
            identity_conf = "HIGH_MAC_IP"

    if is_ipv6_privacy_address(ip):
        identity_conf = "UNCERTAIN_IPV6_PRIVACY"
        identity_notes.append("Likely RFC 4941 temporary IPv6 privacy address; IP-based history may rotate.")

    if role == "EXTERNAL" and not identity_notes:
        identity_notes.append("External endpoint observed passively; internal ownership/OS not inferred.")
    elif role == "INTERNAL" and not mac and not identity_notes:
        identity_notes.append("No L2 MAC address visible for this observation; tracked by IP only.")

    if profile is None:
        profile = AssetProfile(
            asset_key=asset_key,
            ip_address=ip,
            mac_address=mac,
            previous_ips_json=prev_ips or None,
            previous_macs_json=None,
            hostname=explicit_host,
            network_role=role,
            identity_confidence=identity_conf,
            identity_notes=" ".join(identity_notes) if identity_notes else None,
            asset_category=reg_cat,
            criticality=reg_crit,
            observed_peers_json=_bump_peer({}, dst_ip) if dst_ip else {},
            provenance=src_norm,
            first_observed=now,
            last_observed=now,
            total_flows=1,
            total_bytes_in=bwd_bytes,
            total_bytes_out=fwd_bytes,
        )
        db.add(profile)
        db.flush()
    else:
        if mac and profile.mac_address and mac != profile.mac_address:
            profile.previous_macs_json = _update_list(profile.previous_macs_json, profile.mac_address)
            identity_notes.append(f"MAC changed from {profile.mac_address} to {mac} (possible DHCP lease reuse or gateway).")
            if role == "INTERNAL":
                identity_conf = "UNCERTAIN_DHCP"
        if mac:
            profile.mac_address = mac
        if prev_ips:
            merged = list(profile.previous_ips_json or [])
            for pip in prev_ips:
                if pip not in merged:
                    merged.append(pip)
            profile.previous_ips_json = merged[-MAX_HISTORY_ITEMS:]
        if explicit_host:
            profile.hostname = explicit_host
        profile.network_role = role
        profile.identity_confidence = identity_conf
        if identity_notes:
            profile.identity_notes = " ".join(identity_notes)
        profile.asset_category = reg_cat
        profile.criticality = reg_crit
        if dst_ip:
            profile.observed_peers_json = _bump_peer(profile.observed_peers_json, dst_ip)
        profile.last_observed = now
        profile.total_flows = int(profile.total_flows or 0) + 1
        profile.total_bytes_in = int(profile.total_bytes_in or 0) + bwd_bytes
        profile.total_bytes_out = int(profile.total_bytes_out or 0) + fwd_bytes

    if commit:
        db.commit()
    return profile
