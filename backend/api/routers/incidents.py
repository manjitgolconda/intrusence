"""
Incidents, Asset Management, Audit Logs, and Admin User Management Router.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.db.models import AnalystFeedback, Asset, AuditLog, EventReview, Incident, IncidentHistory, TrafficEvent, User
from backend.db.session import get_db
from backend.services.host_baseline import host_baseline_service
from backend.services.risk_engine import ASSET_CATEGORIES
from backend.utils.datetime_utils import DEFAULT_DISPLAY_TIMEZONE, resolve_time_bounds, serialize_utc
from backend.utils.security import (
    get_current_user,
    hash_password,
    record_audit_log,
    require_admin,
    require_analyst_or_admin,
)

router = APIRouter(prefix="/api", tags=["SOC Operations"])

IncidentStatus = Literal["NEW", "ACKNOWLEDGED", "UNDER_INVESTIGATION", "RESOLVED", "FALSE_POSITIVE"]
FeedbackLabel = Literal[
    "confirmed_malicious",
    "confirmed_attack",
    "false_positive",
    "benign",
    "benign_unusual_activity",
    "suspicious",
    "unknown",
    "requires_investigation",
    "insufficient_evidence",
]


class IncidentFeedbackRequest(BaseModel):
    label: FeedbackLabel
    verified_attack_category: Optional[str] = Field(default=None, max_length=60)
    notes: Optional[str] = Field(default=None, max_length=2000)
    event_id: Optional[int] = None


class IncidentUpdateRequest(BaseModel):
    status: Optional[IncidentStatus] = None
    assigned_to: Optional[str] = Field(default=None, max_length=100)
    note: Optional[str] = Field(default=None, max_length=2000)


class AssetCreateRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=45)
    hostname: Optional[str] = Field(default=None, max_length=255)
    category: str = Field(default="general_workstation")
    criticality: Optional[float] = Field(default=None, ge=1.0, le=5.0)
    owner: Optional[str] = Field(default=None, max_length=100)
    notes: Optional[str] = Field(default=None, max_length=1000)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)
    role: Literal["admin", "analyst", "viewer"] = "analyst"


# ── Incidents ────────────────────────────────────────────────────────────────

@router.get("/incidents")
def list_incidents(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    data_source: Optional[str] = Query(default=None),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    q = db.query(Incident).order_by(desc(Incident.last_seen))
    if status and status != "ALL":
        q = q.filter(Incident.status == status.upper())
    if severity and severity != "ALL":
        q = q.filter(Incident.severity == severity.upper())
    if data_source and data_source != "all":
        q = q.filter(Incident.data_source == data_source.lower())
    try:
        start_utc, end_utc = resolve_time_bounds(time_range=time_range, start_date=start_date, end_date=end_date, tz_name=tz)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if start_utc is not None:
        q = q.filter(Incident.last_seen >= start_utc)
    if end_utc is not None:
        q = q.filter(Incident.last_seen < end_utc)

    items = q.limit(200).all()
    return [
        {
            "id": i.id,
            "title": i.title,
            "attack_type": i.attack_type,
            "primary_source_ip": i.primary_source_ip,
            "target_ip": i.target_ip,
            "protocol": i.protocol,
            "first_seen": serialize_utc(i.first_seen, include_ms=True),
            "last_seen": serialize_utc(i.last_seen, include_ms=True),
            "event_count": i.event_count,
            "total_packets": i.total_packets,
            "total_bytes": i.total_bytes,
            "unique_sources": i.unique_sources or [],
            "affected_assets": i.affected_assets or [],
            "highest_risk_score": i.highest_risk_score,
            "severity": i.severity,
            "status": i.status,
            "assigned_to": i.assigned_to,
            "data_source": i.data_source,
            "explanation": i.explanation,
            "recommendations": i.recommendations or [],
            "notes": i.notes,
            "updated_by": i.updated_by,
        }
        for i in items
    ]


@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: int,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    events = (
        db.query(TrafficEvent)
        .filter(TrafficEvent.incident_id == incident_id)
        .order_by(desc(TrafficEvent.timestamp))
        .limit(50)
        .all()
    )
    history = (
        db.query(IncidentHistory)
        .filter(IncidentHistory.incident_id == incident_id)
        .order_by(desc(IncidentHistory.timestamp))
        .all()
    )
    return {
        "id": inc.id,
        "title": inc.title,
        "attack_type": inc.attack_type,
        "primary_source_ip": inc.primary_source_ip,
        "target_ip": inc.target_ip,
        "protocol": inc.protocol,
        "first_seen": serialize_utc(inc.first_seen, include_ms=True),
        "last_seen": serialize_utc(inc.last_seen, include_ms=True),
        "event_count": inc.event_count,
        "total_packets": inc.total_packets,
        "total_bytes": inc.total_bytes,
        "unique_sources": inc.unique_sources or [],
        "affected_assets": inc.affected_assets or [],
        "highest_risk_score": inc.highest_risk_score,
        "severity": inc.severity,
        "status": inc.status,
        "assigned_to": inc.assigned_to,
        "data_source": inc.data_source,
        "explanation": inc.explanation,
        "recommendations": inc.recommendations or [],
        "notes": inc.notes,
        "events": [
            {
                "id": e.id,
                "timestamp": serialize_utc(e.timestamp, include_ms=True),
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "protocol": e.protocol,
                "attack_type": e.attack_type,
                "decision": e.decision,
                "confidence": e.confidence,
                "anomaly_score": e.anomaly_score,
                "risk_score": e.risk_score,
                "risk_components": e.risk_components,
                "explanation": e.explanation,
                "severity": e.severity,
            }
            for e in events
        ],
        "history": [
            {
                "id": h.id,
                "actor": h.actor,
                "action": h.action,
                "old_value": h.old_value,
                "new_value": h.new_value,
                "note": h.note,
                "timestamp": serialize_utc(h.timestamp, include_ms=True),
            }
            for h in history
        ],
    }


@router.patch("/incidents/{incident_id}")
def update_incident(
    incident_id: int,
    body: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    if body.status and body.status != inc.status:
        old = inc.status
        inc.status = body.status
        db.add(IncidentHistory(
            incident_id=inc.id, actor=current_user.username,
            action="STATUS_CHANGE", old_value=old, new_value=body.status, note=body.note,
        ))
    if body.assigned_to is not None and body.assigned_to != inc.assigned_to:
        old_a = inc.assigned_to
        inc.assigned_to = body.assigned_to or None
        db.add(IncidentHistory(
            incident_id=inc.id, actor=current_user.username,
            action="ASSIGN", old_value=old_a, new_value=inc.assigned_to,
        ))
    if body.note and not body.status:
        inc.notes = body.note
        db.add(IncidentHistory(
            incident_id=inc.id, actor=current_user.username,
            action="NOTE", note=body.note,
        ))
    elif body.note:
        inc.notes = body.note

    inc.updated_by = current_user.username
    db.commit()
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="INCIDENT_UPDATE", resource=f"incident:{inc.id}",
        details=body.model_dump(exclude_none=True),
    )
    return {"id": inc.id, "status": inc.status, "assigned_to": inc.assigned_to, "notes": inc.notes}


# ── Incident Timeline & Analyst Feedback (Phases 14.5 & 14.6) ────────────────

@router.get("/incidents/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    search: Optional[str] = Query(default=None),
):
    """Return a chronological merged investigation timeline for an incident."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    entries: list[dict] = []
    history = db.query(IncidentHistory).filter(IncidentHistory.incident_id == incident_id).all()
    for h in history:
        entries.append({
            "timestamp": serialize_utc(h.timestamp, include_ms=True) or "",
            "kind": h.action,
            "actor": h.actor,
            "summary": f"{h.action}: {h.old_value or '—'} -> {h.new_value or '—'}" if (h.old_value or h.new_value) else h.action,
            "detail": h.note or "",
        })

    events = db.query(TrafficEvent).filter(TrafficEvent.incident_id == incident_id).limit(100).all()
    for e in events:
        entries.append({
            "timestamp": serialize_utc(e.timestamp, include_ms=True) or "",
            "kind": "DETECTION",
            "actor": "ml_engine",
            "summary": f"{e.attack_type or e.prediction} ({e.source_ip} -> {e.destination_ip}, risk={e.risk_score})",
            "detail": f"decision={e.decision} anomaly={e.anomaly_score} model={e.model_version}",
        })

    feedbacks = db.query(AnalystFeedback).filter(AnalystFeedback.incident_id == incident_id).all()
    for fb in feedbacks:
        entries.append({
            "timestamp": serialize_utc(fb.created_at, include_ms=True) or "",
            "kind": "FEEDBACK",
            "actor": fb.analyst,
            "summary": f"Analyst feedback: {fb.label}",
            "detail": fb.notes or "",
        })

    entries.sort(key=lambda x: x["timestamp"])
    if search:
        s = search.lower()
        entries = [x for x in entries if s in x["kind"].lower() or s in x["summary"].lower() or s in x["detail"].lower() or s in x["actor"].lower()]

    return {
        "incident_id": incident_id,
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "count": len(entries),
        "timeline": entries,
    }


@router.get("/incidents/{incident_id}/timeline/export")
def export_incident_timeline(
    incident_id: int,
    format: str = Query(default="json", pattern="^(csv|json)$"),
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    data = get_incident_timeline(incident_id=incident_id, db=db, search=None)
    if format == "json":
        return Response(
            content=json.dumps(data, indent=2).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=incident_{incident_id}_timeline.json"},
        )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "kind", "actor", "summary", "detail"])
    for r in data["timeline"]:
        w.writerow([r["timestamp"], r["kind"], r["actor"], r["summary"], r["detail"]])
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=incident_{incident_id}_timeline.csv"},
    )


@router.post("/incidents/{incident_id}/feedback")
def submit_incident_feedback(
    incident_id: int,
    body: IncidentFeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Store analyst-reviewed feedback separately from automatic model predictions."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    ev = None
    if body.event_id:
        ev = db.query(TrafficEvent).filter(TrafficEvent.id == body.event_id).first()
    else:
        ev = db.query(TrafficEvent).filter(TrafficEvent.incident_id == incident_id).order_by(desc(TrafficEvent.timestamp)).first()

    fb = AnalystFeedback(
        incident_id=inc.id,
        event_id=ev.id if ev else None,
        flow_id=ev.flow_id if ev else None,
        analyst=current_user.username,
        label=body.label,
        verified_attack_category=body.verified_attack_category,
        notes=body.notes,
        model_prediction=ev.attack_type if ev else inc.attack_type,
        model_version=ev.model_version if ev else None,
    )
    db.add(fb)
    if ev is not None and body.label in ("benign", "false_positive", "benign_unusual_activity"):
        host_baseline_service.observe_benign_flow(
            db=db,
            flow_meta={
                "src_ip": ev.source_ip,
                "dst_ip": ev.destination_ip,
                "dst_port": ev.destination_port,
                "protocol": ev.protocol,
                "byte_count": ev.byte_count or 0,
                "packet_count": ev.packet_count or 0,
            },
            benign_probability=1.0,
            anomaly_score=0.0,
            analyst_verified=True,
            commit=False,
        )
    db.add(IncidentHistory(
        incident_id=inc.id,
        actor=current_user.username,
        action="FEEDBACK",
        new_value=body.label,
        note=body.notes,
    ))
    db.commit()
    db.refresh(fb)
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="INCIDENT_FEEDBACK", resource=f"incident:{inc.id}",
        details={"label": body.label, "verified_attack_category": body.verified_attack_category},
    )
    return {
        "id": fb.id,
        "incident_id": inc.id,
        "label": fb.label,
        "verified_attack_category": fb.verified_attack_category,
        "analyst": fb.analyst,
        "notes": fb.notes,
        "model_prediction": fb.model_prediction,
        "created_at": serialize_utc(fb.created_at, include_ms=True),
    }


@router.get("/baselines")
def list_host_baselines(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    limit: int = Query(default=200, ge=1, le=500),
):
    """Return learned host behavioural baselines (built strictly from corroborated benign traffic)."""
    items = host_baseline_service.list_baselines(db, limit=limit)
    return {
        "min_observations_required": host_baseline_service.min_observations,
        "window_days": host_baseline_service.window_days,
        "count": len(items),
        "baselines": items,
    }


@router.get("/feedback")
def list_analyst_feedback(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    label: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
):
    q1 = db.query(AnalystFeedback).order_by(desc(AnalystFeedback.created_at))
    q2 = db.query(EventReview).order_by(desc(EventReview.created_at))
    if label and label != "ALL":
        q1 = q1.filter(AnalystFeedback.label == label)
        q2 = q2.filter(EventReview.label == label)
    out = [
        {
            "id": r.id,
            "source_table": "analyst_feedback",
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "flow_id": r.flow_id,
            "analyst": r.analyst,
            "label": r.label,
            "verified_attack_category": r.verified_attack_category,
            "notes": r.notes,
            "model_prediction": r.model_prediction,
            "model_version": r.model_version,
            "created_at": serialize_utc(r.created_at, include_ms=True) or "",
        }
        for r in q1.limit(limit).all()
    ] + [
        {
            "id": r.id,
            "source_table": "event_reviews",
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "flow_id": r.flow_id,
            "analyst": r.analyst,
            "label": r.label,
            "verified_attack_category": r.verified_attack_category,
            "notes": r.notes,
            "model_prediction": r.original_attack_type or r.original_prediction,
            "model_version": r.model_version,
            "created_at": serialize_utc(r.created_at, include_ms=True) or "",
        }
        for r in q2.limit(limit).all()
    ]
    out.sort(key=lambda x: x["created_at"], reverse=True)
    return out[:limit]


@router.get("/feedback/export")
def export_analyst_feedback(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Export analyst-reviewed feedback dataset separately from model predictions."""
    rows = db.query(AnalystFeedback).order_by(desc(AnalystFeedback.created_at)).all()
    erows = db.query(EventReview).order_by(desc(EventReview.created_at)).all()
    items = [
        {
            "id": r.id,
            "source_table": "analyst_feedback",
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "flow_id": r.flow_id,
            "analyst": r.analyst,
            "analyst_label": r.label,
            "verified_attack_category": r.verified_attack_category or "",
            "model_prediction": r.model_prediction,
            "model_version": r.model_version,
            "notes": r.notes or "",
            "created_at": serialize_utc(r.created_at, include_ms=True) or "",
        }
        for r in rows
    ] + [
        {
            "id": r.id,
            "source_table": "event_reviews",
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "flow_id": r.flow_id,
            "analyst": r.analyst,
            "analyst_label": r.label,
            "verified_attack_category": r.verified_attack_category or "",
            "model_prediction": r.original_attack_type or r.original_prediction,
            "model_version": r.model_version,
            "notes": r.notes or "",
            "created_at": serialize_utc(r.created_at, include_ms=True) or "",
        }
        for r in erows
    ]
    if format == "json":
        return Response(
            content=json.dumps({"count": len(items), "feedback": items}, indent=2).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=intrusence_analyst_feedback.json"},
        )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "source_table", "incident_id", "event_id", "flow_id", "analyst", "analyst_label", "verified_attack_category", "model_prediction", "model_version", "notes", "created_at"])
    for it in items:
        w.writerow([it["id"], it["source_table"], it["incident_id"], it["event_id"], it["flow_id"], it["analyst"], it["analyst_label"], it["verified_attack_category"], it["model_prediction"], it["model_version"], it["notes"], it["created_at"]])
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=intrusence_analyst_feedback.csv"},
    )


# ── Asset Management ─────────────────────────────────────────────────────────

@router.get("/assets")
def list_assets(db: Session = Depends(get_db), _=Depends(get_current_user)):
    assets = db.query(Asset).order_by(desc(Asset.criticality), Asset.ip_address).all()
    return {
        "categories": ASSET_CATEGORIES,
        "assets": [
            {
                "id": a.id,
                "ip_address": a.ip_address,
                "hostname": a.hostname,
                "category": a.category,
                "criticality": a.criticality,
                "owner": a.owner,
                "notes": a.notes,
                "first_seen": serialize_utc(a.first_seen),
                "last_seen": serialize_utc(a.last_seen),
            }
            for a in assets
        ],
    }


@router.post("/assets")
def create_asset(
    body: AssetCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    if body.category not in ASSET_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"Invalid category. Choose from: {list(ASSET_CATEGORIES.keys())}")
    existing = db.query(Asset).filter(Asset.ip_address == body.ip_address).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Asset {body.ip_address} already exists.")

    crit = body.criticality if body.criticality is not None else ASSET_CATEGORIES[body.category]["criticality"]
    asset = Asset(
        ip_address=body.ip_address,
        hostname=body.hostname,
        category=body.category,
        criticality=crit,
        owner=body.owner,
        notes=body.notes,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="ASSET_CREATE", resource=asset.ip_address)
    return {"id": asset.id, "ip_address": asset.ip_address, "category": asset.category, "criticality": asset.criticality}


@router.delete("/assets/{asset_id}")
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    ip = asset.ip_address
    db.delete(asset)
    db.commit()
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="ASSET_DELETE", resource=ip)
    return {"deleted": True, "id": asset_id}


# ── Audit Logs ───────────────────────────────────────────────────────────────

@router.get("/audit-logs")
def list_audit_logs(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    limit: int = Query(default=100, ge=1, le=500),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    q = db.query(AuditLog).order_by(desc(AuditLog.timestamp))
    try:
        start_utc, end_utc = resolve_time_bounds(time_range=time_range, start_date=start_date, end_date=end_date, tz_name=tz)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if start_utc is not None:
        q = q.filter(AuditLog.timestamp >= start_utc)
    if end_utc is not None:
        q = q.filter(AuditLog.timestamp < end_utc)
    rows = q.limit(limit).all()
    return [
        {
            "id": r.id,
            "timestamp": serialize_utc(r.timestamp, include_ms=True),
            "actor": r.actor,
            "role": r.role,
            "action": r.action,
            "resource": r.resource,
            "details": r.details,
            "ip_address": r.ip_address,
        }
        for r in rows
    ]


# ── Admin User Management ────────────────────────────────────────────────────

@router.get("/users")
def list_users(db: Session = Depends(get_db), _=Depends(require_admin)):
    users = db.query(User).order_by(User.id).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "role": u.role,
            "is_active": u.is_active,
            "created_at": serialize_utc(u.created_at),
        }
        for u in users
    ]


@router.post("/users")
def create_user(
    body: UserCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    if db.query(User).filter(User.username == body.username).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    db.commit()
    db.refresh(u)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="USER_CREATE", resource=u.username, details={"role": u.role})
    return {"id": u.id, "username": u.username, "role": u.role}
