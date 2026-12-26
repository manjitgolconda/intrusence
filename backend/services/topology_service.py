"""
Passive Network Topology Service (Phase 14.3).

Constructs a communication graph strictly from passively observed authorised
network metadata stored in NetworkFlow, TrafficEvent, Asset, and Incident tables.
Performs NO active scanning, probing, or OS fingerprinting.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from backend.db.models import Asset, Incident, NetworkFlow, TrafficEvent
from backend.utils.datetime_utils import serialize_utc

TOPOLOGY_DISCLAIMER = (
    "Passively observed authorised network metadata only. "
    "Observed devices do NOT represent the entire network."
)


def _is_internal(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _risk_band(score: float) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def build_topology(
    db: Session,
    hours: int = 24,
    protocol: str | None = None,
    min_risk: int = 0,
    data_source: str | None = "all",
    asset_ip: str | None = None,
    max_edges: int = 120,
) -> dict[str, Any]:
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, hours))
    asset_map = {a.ip_address: a for a in db.query(Asset).all()}

    ev_q = db.query(TrafficEvent).filter(
        TrafficEvent.timestamp >= since,
        TrafficEvent.source_ip.isnot(None),
        TrafficEvent.destination_ip.isnot(None),
    )
    if data_source and data_source.lower() != "all":
        ev_q = ev_q.filter(TrafficEvent.data_source == data_source.lower())
    if protocol and protocol.upper() != "ALL":
        ev_q = ev_q.filter(TrafficEvent.protocol == protocol.upper())
    if min_risk > 0:
        ev_q = ev_q.filter(TrafficEvent.risk_score >= min_risk)
    if asset_ip:
        ev_q = ev_q.filter(or_(TrafficEvent.source_ip == asset_ip, TrafficEvent.destination_ip == asset_ip))

    events = ev_q.order_by(desc(TrafficEvent.timestamp)).limit(2500).all()

    node_stats: dict[str, dict[str, Any]] = {}
    edge_stats: dict[tuple[str, str], dict[str, Any]] = {}

    def ensure_node(ip: str) -> dict[str, Any]:
        if ip not in node_stats:
            a = asset_map.get(ip)
            node_stats[ip] = {
                "id": ip,
                "type": "internal" if _is_internal(ip) else "external",
                "hostname": a.hostname if a else None,
                "category": a.category if a else ("internal_host" if _is_internal(ip) else "external_endpoint"),
                "criticality": float(a.criticality) if a else 2.0,
                "max_risk_score": 0,
                "incident_ids": set(),
                "flow_count": 0,
                "total_bytes": 0,
                "protocols": set(),
            }
        return node_stats[ip]

    for ev in events:
        src, dst = ev.source_ip, ev.destination_ip
        if not src or not dst:
            continue
        proto = (ev.protocol or "UNKNOWN").upper()
        bcount = int(ev.byte_count or 0)
        risk = int(ev.risk_score or 0)

        ns = ensure_node(src)
        nd = ensure_node(dst)
        ns["flow_count"] += 1
        nd["flow_count"] += 1
        ns["total_bytes"] += bcount
        nd["total_bytes"] += bcount
        ns["protocols"].add(proto)
        nd["protocols"].add(proto)
        if risk > ns["max_risk_score"]:
            ns["max_risk_score"] = risk
        if risk > nd["max_risk_score"]:
            nd["max_risk_score"] = risk
        if ev.incident_id:
            ns["incident_ids"].add(ev.incident_id)
            nd["incident_ids"].add(ev.incident_id)

        ekey = (src, dst)
        if ekey not in edge_stats:
            edge_stats[ekey] = {
                "source": src,
                "target": dst,
                "protocols": set(),
                "connection_count": 0,
                "total_bytes": 0,
                "incident_ids": set(),
                "max_risk_score": 0,
                "last_seen": ev.timestamp,
            }
        ed = edge_stats[ekey]
        ed["protocols"].add(proto)
        ed["connection_count"] += 1
        ed["total_bytes"] += bcount
        if risk > ed["max_risk_score"]:
            ed["max_risk_score"] = risk
        if ev.incident_id:
            ed["incident_ids"].add(ev.incident_id)
        if ev.timestamp and (ed["last_seen"] is None or ev.timestamp > ed["last_seen"]):
            ed["last_seen"] = ev.timestamp

    # Also include passive flows without corresponding events (if any)
    sorted_edges = sorted(edge_stats.values(), key=lambda e: (e["max_risk_score"], e["connection_count"]), reverse=True)[:max_edges]
    active_ips = set()
    edges_out = []
    for ed in sorted_edges:
        active_ips.add(ed["source"])
        active_ips.add(ed["target"])
        edges_out.append({
            "source": ed["source"],
            "target": ed["target"],
            "protocols": sorted(ed["protocols"]),
            "connection_count": ed["connection_count"],
            "total_bytes": ed["total_bytes"],
            "incident_count": len(ed["incident_ids"]),
            "max_risk_score": ed["max_risk_score"],
            "last_seen": serialize_utc(ed["last_seen"], include_ms=True),
        })

    nodes_out = []
    for ip in sorted(active_ips):
        n = node_stats[ip]
        nodes_out.append({
            "id": ip,
            "type": n["type"],
            "hostname": n["hostname"],
            "category": n["category"],
            "criticality": n["criticality"],
            "risk_level": _risk_band(n["max_risk_score"]),
            "max_risk_score": n["max_risk_score"],
            "incident_count": len(n["incident_ids"]),
            "flow_count": n["flow_count"],
            "total_bytes": n["total_bytes"],
            "protocols": sorted(n["protocols"]),
        })

    return {
        "window_hours": hours,
        "data_source": data_source or "all",
        "node_count": len(nodes_out),
        "edge_count": len(edges_out),
        "internal_count": sum(1 for n in nodes_out if n["type"] == "internal"),
        "external_count": sum(1 for n in nodes_out if n["type"] == "external"),
        "nodes": nodes_out,
        "edges": edges_out,
        "disclaimer": TOPOLOGY_DISCLAIMER,
    }


def get_asset_communication_history(db: Session, ip: str, limit: int = 50) -> dict[str, Any]:
    asset = db.query(Asset).filter(Asset.ip_address == ip).first()
    events = (
        db.query(TrafficEvent)
        .filter(or_(TrafficEvent.source_ip == ip, TrafficEvent.destination_ip == ip))
        .order_by(desc(TrafficEvent.timestamp))
        .limit(limit)
        .all()
    )
    incidents = (
        db.query(Incident)
        .filter(or_(Incident.primary_source_ip == ip, Incident.target_ip == ip))
        .order_by(desc(Incident.last_seen))
        .limit(20)
        .all()
    )
    peers: dict[str, dict[str, Any]] = defaultdict(lambda: {"count": 0, "bytes": 0, "protocols": set(), "max_risk": 0})
    for ev in events:
        peer = ev.destination_ip if ev.source_ip == ip else ev.source_ip
        if not peer:
            continue
        p = peers[peer]
        p["count"] += 1
        p["bytes"] += int(ev.byte_count or 0)
        if ev.protocol:
            p["protocols"].add(ev.protocol.upper())
        p["max_risk"] = max(p["max_risk"], int(ev.risk_score or 0))

    max_risk = max((int(e.risk_score or 0) for e in events), default=0)
    return {
        "ip_address": ip,
        "type": "internal" if _is_internal(ip) else "external",
        "asset": {
            "hostname": asset.hostname,
            "category": asset.category,
            "criticality": asset.criticality,
            "owner": asset.owner,
        } if asset else None,
        "risk_level": _risk_band(max_risk),
        "max_risk_score": max_risk,
        "event_count": len(events),
        "peers": [
            {"ip": k, "count": v["count"], "bytes": v["bytes"], "protocols": sorted(v["protocols"]), "max_risk": v["max_risk"]}
            for k, v in sorted(peers.items(), key=lambda x: x[1]["count"], reverse=True)[:20]
        ],
        "incidents": [
            {
                "id": i.id,
                "title": i.title,
                "attack_type": i.attack_type,
                "severity": i.severity,
                "status": i.status,
                "highest_risk_score": i.highest_risk_score,
                "last_seen": serialize_utc(i.last_seen, include_ms=True),
            }
            for i in incidents
        ],
        "disclaimer": TOPOLOGY_DISCLAIMER,
    }
