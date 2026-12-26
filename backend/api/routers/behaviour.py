"""
Adaptive Asset Behaviour Intelligence REST API Router.

Exposes authenticated endpoints for:
  - GET  /api/assets/behaviour             (observed profiles + baseline maturity + deviations + summary)
  - GET  /api/assets/behaviour/{ip}        (full asset investigation drawer payload)
  - POST /api/assets/behaviour/{ip}/review (analyst/admin: approve | disable | enable | reset | rollback)
  - POST /api/assets/behaviour/bootstrap   (admin: safe bootstrap from corroborated benign live history)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.db.models import (
    Alert,
    Asset,
    AssetBaseline,
    AssetProfile,
    BaselineQuarantine,
    BaselineVersionHistory,
    BehaviourDeviation,
    Incident,
    TrafficEvent,
    User,
)
from backend.db.session import get_db
from backend.services.behaviour.baseline_engine import baseline_engine
from backend.utils.datetime_utils import serialize_utc
from backend.utils.security import get_current_user, record_audit_log, require_admin, require_analyst_or_admin

router = APIRouter(prefix="/api", tags=["Asset Behaviour"])


class BaselineReviewRequest(BaseModel):
    action: str = Field(..., description="approve | disable | enable | reset | rollback")
    provenance: str = Field(default="live", max_length=20)
    target_version: Optional[int] = None
    note: Optional[str] = Field(default=None, max_length=500)


class BootstrapRequest(BaseModel):
    provenance: str = Field(default="live", max_length=20)
    max_flows: int = Field(default=3000, ge=50, le=10000)


@router.get("/assets/behaviour")
def list_asset_behaviours(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    provenance: str = Query(default="live"),
    status: Optional[str] = Query(default=None),
    role: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    prov = (provenance or "live").lower()
    pq = db.query(AssetProfile)
    if prov != "all":
        pq = pq.filter(AssetProfile.provenance == prov)
    if role and role.upper() != "ALL":
        pq = pq.filter(AssetProfile.network_role == role.upper())
    if search:
        s = search.strip()
        pq = pq.filter((AssetProfile.ip_address.contains(s)) | (AssetProfile.hostname.contains(s)) | (AssetProfile.mac_address.contains(s)))

    profiles = pq.order_by(desc(AssetProfile.total_flows), desc(AssetProfile.last_observed)).limit(limit).all()

    base_map: dict[str, AssetBaseline] = {}
    bq = db.query(AssetBaseline)
    if prov != "all":
        bq = bq.filter(AssetBaseline.provenance == prov)
    for b in bq.all():
        base_map[f"{b.provenance}:{b.asset_ip}"] = b

    dev_counts = dict(
        db.query(BehaviourDeviation.asset_ip, func.count(BehaviourDeviation.id))
        .group_by(BehaviourDeviation.asset_ip)
        .all()
    )
    alert_counts = dict(
        db.query(Alert.source_ip, func.count(Alert.id))
        .filter(Alert.source_ip.isnot(None))
        .group_by(Alert.source_ip)
        .all()
    )
    inc_counts = dict(
        db.query(Incident.primary_source_ip, func.count(Incident.id))
        .filter(Incident.primary_source_ip.isnot(None))
        .group_by(Incident.primary_source_ip)
        .all()
    )

    items: list[dict[str, Any]] = []
    maturity_dist: dict[str, int] = {}
    for p in profiles:
        b = base_map.get(p.asset_key)
        b_ser = baseline_engine.serialize_baseline(b)
        b_status = b_ser["status"] if b_ser else "INSUFFICIENT_HISTORY"
        maturity_dist[b_status] = maturity_dist.get(b_status, 0) + 1
        if status and status.upper() != "ALL" and b_status != status.upper():
            continue
        items.append({
            "asset_key": p.asset_key,
            "ip_address": p.ip_address,
            "mac_address": p.mac_address,
            "hostname": p.hostname,
            "network_role": p.network_role,
            "identity_confidence": p.identity_confidence,
            "identity_notes": p.identity_notes,
            "asset_category": p.asset_category,
            "criticality": p.criticality,
            "provenance": p.provenance,
            "first_observed": serialize_utc(p.first_observed),
            "last_observed": serialize_utc(p.last_observed),
            "total_flows": p.total_flows,
            "total_bytes_in": p.total_bytes_in,
            "total_bytes_out": p.total_bytes_out,
            "unique_peers_count": len(p.observed_peers_json or {}),
            "baseline_status": b_status,
            "baseline_version": b_ser["version"] if b_ser else None,
            "observation_count": b_ser["observation_count"] if b_ser else 0,
            "min_observations": b_ser["min_observations"] if b_ser else baseline_engine.min_observations,
            "drift_score": b_ser["drift_score"] if b_ser else 0.0,
            "quarantined_count": b_ser["quarantined_count"] if b_ser else 0,
            "deviations_count": int(dev_counts.get(p.ip_address, 0)),
            "alerts_count": int(alert_counts.get(p.ip_address, 0)),
            "incidents_count": int(inc_counts.get(p.ip_address, 0)),
            "common_protocols": b_ser["common_protocols"] if b_ser else {},
        })

    total_devs = db.query(BehaviourDeviation).count()
    total_quar = db.query(BaselineQuarantine).count()
    return {
        "summary": {
            "profiled_assets": len(profiles),
            "established_baselines": maturity_dist.get("ESTABLISHED", 0),
            "learning_baselines": maturity_dist.get("LEARNING", 0),
            "insufficient_history": maturity_dist.get("INSUFFICIENT_HISTORY", 0),
            "drift_detected": maturity_dist.get("DRIFT_DETECTED", 0),
            "stale_baselines": maturity_dist.get("STALE", 0),
            "disabled_baselines": maturity_dist.get("DISABLED", 0),
            "total_deviations": total_devs,
            "total_quarantined": total_quar,
            "maturity_distribution": maturity_dist,
        },
        "items": items,
    }


@router.get("/assets/behaviour/{ip}")
def get_asset_behaviour_detail(
    ip: str,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    provenance: str = Query(default="live"),
):
    prov = (provenance or "live").lower()
    profile = db.query(AssetProfile).filter(AssetProfile.ip_address == ip, AssetProfile.provenance == prov).first()
    if profile is None:
        profile = db.query(AssetProfile).filter(AssetProfile.ip_address == ip).order_by(desc(AssetProfile.last_observed)).first()
    reg = db.query(Asset).filter(Asset.ip_address == ip).first()
    base = baseline_engine.get_baseline(db, ip, provenance=(profile.provenance if profile else prov))

    if profile is None and reg is None and base is None:
        raise HTTPException(status_code=404, detail=f"No behaviour profile found for asset '{ip}'.")

    devs = (
        db.query(BehaviourDeviation)
        .filter(BehaviourDeviation.asset_ip == ip)
        .order_by(desc(BehaviourDeviation.timestamp))
        .limit(50)
        .all()
    )
    quar = (
        db.query(BaselineQuarantine)
        .filter(BaselineQuarantine.asset_ip == ip)
        .order_by(desc(BaselineQuarantine.timestamp))
        .limit(30)
        .all()
    )
    versions = (
        db.query(BaselineVersionHistory)
        .filter(BaselineVersionHistory.asset_ip == ip)
        .order_by(desc(BaselineVersionHistory.version), desc(BaselineVersionHistory.id))
        .limit(20)
        .all()
    )
    risk_rows = (
        db.query(TrafficEvent)
        .filter((TrafficEvent.source_ip == ip) | (TrafficEvent.destination_ip == ip))
        .order_by(desc(TrafficEvent.timestamp))
        .limit(30)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter((Alert.source_ip == ip) | (Alert.destination_ip == ip))
        .order_by(desc(Alert.timestamp))
        .limit(20)
        .all()
    )
    incidents = (
        db.query(Incident)
        .filter((Incident.primary_source_ip == ip) | (Incident.target_ip == ip))
        .order_by(desc(Incident.last_seen))
        .limit(15)
        .all()
    )

    top_peers = []
    if profile and profile.observed_peers_json:
        top_peers = [
            {"peer_ip": k, "flows": int(v)}
            for k, v in sorted(profile.observed_peers_json.items(), key=lambda kv: kv[1], reverse=True)[:15]
        ]

    return {
        "profile": {
            "ip_address": ip,
            "mac_address": profile.mac_address if profile else None,
            "previous_ips": (profile.previous_ips_json or []) if profile else [],
            "previous_macs": (profile.previous_macs_json or []) if profile else [],
            "hostname": (profile.hostname if profile else None) or (reg.hostname if reg else None),
            "network_role": profile.network_role if profile else "INTERNAL",
            "identity_confidence": profile.identity_confidence if profile else "MEDIUM_STATIC_IP",
            "identity_notes": profile.identity_notes if profile else "Registered asset with no observed passive flows yet.",
            "asset_category": (reg.category if reg else (profile.asset_category if profile else "unclassified_host")),
            "criticality": float(reg.criticality if reg else (profile.criticality if profile else 3.0)),
            "provenance": profile.provenance if profile else prov,
            "first_observed": serialize_utc(profile.first_observed) if profile else None,
            "last_observed": serialize_utc(profile.last_observed) if profile else None,
            "total_flows": int(profile.total_flows) if profile else 0,
            "total_bytes_in": int(profile.total_bytes_in) if profile else 0,
            "total_bytes_out": int(profile.total_bytes_out) if profile else 0,
            "top_peers": top_peers,
        },
        "baseline": baseline_engine.serialize_baseline(base),
        "deviations": [
            {
                "id": d.id,
                "event_id": d.event_id,
                "flow_id": d.flow_id,
                "deviation_type": d.deviation_type,
                "observed_value": d.observed_value,
                "expected_range": d.expected_range,
                "deviation_magnitude": d.deviation_magnitude,
                "sample_count": d.sample_count,
                "baseline_maturity": d.baseline_maturity,
                "evidence_confidence": d.evidence_confidence,
                "explanation": d.explanation,
                "conflicting_evidence": d.conflicting_evidence,
                "timestamp": serialize_utc(d.timestamp, include_ms=True),
            }
            for d in devs
        ],
        "quarantined_recent": [
            {
                "id": q.id,
                "event_id": q.event_id,
                "reason": q.reason,
                "decision": q.decision,
                "risk_score": q.risk_score,
                "data_source": q.data_source,
                "timestamp": serialize_utc(q.timestamp),
            }
            for q in quar
        ],
        "version_history": [
            {
                "id": v.id,
                "version": v.version,
                "status": v.status,
                "change_reason": v.change_reason,
                "actor": v.actor,
                "created_at": serialize_utc(v.created_at),
            }
            for v in versions
        ],
        "risk_history": [
            {
                "event_id": r.id,
                "timestamp": serialize_utc(r.timestamp, include_ms=True),
                "risk_score": r.risk_score,
                "decision": r.enriched_decision or r.decision,
                "severity": r.severity,
                "byte_count": r.byte_count or 0,
                "protocol": r.protocol,
            }
            for r in reversed(risk_rows)
        ],
        "alerts": [
            {
                "id": a.id,
                "attack_type": a.attack_type,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "status": a.status,
                "timestamp": serialize_utc(a.timestamp),
            }
            for a in alerts
        ],
        "incidents": [
            {
                "id": i.id,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "highest_risk_score": i.highest_risk_score,
                "last_seen": serialize_utc(i.last_seen),
            }
            for i in incidents
        ],
    }


@router.post("/assets/behaviour/{ip}/review")
def review_asset_baseline(
    ip: str,
    body: BaselineReviewRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    try:
        res = baseline_engine.review_baseline(
            db,
            ip=ip,
            action=body.action,
            actor=current_user.username,
            provenance=body.provenance,
            target_version=body.target_version,
            note=body.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit_log(
        db,
        actor=current_user.username,
        role=current_user.role,
        action=f"BASELINE_{body.action.upper()}",
        resource=f"asset:{ip}",
        details=res,
    )
    return res


@router.post("/assets/behaviour/bootstrap")
def bootstrap_asset_baselines(
    body: BootstrapRequest = BootstrapRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    res = baseline_engine.bootstrap_from_benign_history(
        db,
        provenance=body.provenance,
        max_flows=body.max_flows,
    )
    record_audit_log(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="BASELINE_BOOTSTRAP",
        resource=body.provenance,
        details=res,
    )
    return res
