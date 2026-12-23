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

from backend.db.models import AnalystFeedback, Asset, AuditLog, Incident, IncidentHistory, TrafficEvent, User
from backend.db.session import get_db
from backend.services.risk_engine import ASSET_CATEGORIES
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
    "false_positive",
    "benign_unusual_activity",
    "requires_investigation",
    "insufficient_evidence",
]


class IncidentFeedbackRequest(BaseModel):
    label: FeedbackLabel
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
):
    q = db.query(Incident).order_by(desc(Incident.last_seen))
    if status and status != "ALL":
        q = q.filter(Incident.status == status.upper())
    if severity and severity != "ALL":
        q = q.filter(Incident.severity == severity.upper())
    if data_source and data_source != "all":
        q = q.filter(Incident.data_source == data_source.lower())

    items = q.limit(200).all()
    return [
        {
            "id": i.id,
            "title": i.title,
            "attack_type": i.attack_type,
            "primary_source_ip": i.primary_source_ip,
            "target_ip": i.target_ip,
            "protocol": i.protocol,
            "first_seen": i.first_seen.strftime("%Y-%m-%d %H:%M:%S") if i.first_seen else None,
            "last_seen": i.last_seen.strftime("%Y-%m-%d %H:%M:%S") if i.last_seen else None,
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
        "first_seen": inc.first_seen.strftime("%Y-%m-%d %H:%M:%S") if inc.first_seen else None,
        "last_seen": inc.last_seen.strftime("%Y-%m-%d %H:%M:%S") if inc.last_seen else None,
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
                "timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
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
                "timestamp": h.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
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
            "timestamp": h.timestamp.strftime("%Y-%m-%d %H:%M:%S") if h.timestamp else "",
            "kind": h.action,
            "actor": h.actor,
            "summary": f"{h.action}: {h.old_value or '—'} -> {h.new_value or '—'}" if (h.old_value or h.new_value) else h.action,
            "detail": h.note or "",
        })

    events = db.query(TrafficEvent).filter(TrafficEvent.incident_id == incident_id).limit(100).all()
    for e in events:
        entries.append({
            "timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S") if e.timestamp else "",
            "kind": "DETECTION",
            "actor": "ml_engine",
            "summary": f"{e.attack_type or e.prediction} ({e.source_ip} -> {e.destination_ip}, risk={e.risk_score})",
            "detail": f"decision={e.decision} anomaly={e.anomaly_score} model={e.model_version}",
        })

    feedbacks = db.query(AnalystFeedback).filter(AnalystFeedback.incident_id == incident_id).all()
    for fb in feedbacks:
        entries.append({
            "timestamp": fb.created_at.strftime("%Y-%m-%d %H:%M:%S") if fb.created_at else "",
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
        notes=body.notes,
        model_prediction=ev.attack_type if ev else inc.attack_type,
        model_version=ev.model_version if ev else None,
    )
    db.add(fb)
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
        details={"label": body.label},
    )
    return {
        "id": fb.id,
        "incident_id": inc.id,
        "label": fb.label,
        "analyst": fb.analyst,
        "notes": fb.notes,
        "model_prediction": fb.model_prediction,
        "created_at": fb.created_at.strftime("%Y-%m-%d %H:%M:%S") if fb.created_at else None,
    }


@router.get("/feedback")
def list_analyst_feedback(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    label: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
):
    q = db.query(AnalystFeedback).order_by(desc(AnalystFeedback.created_at))
    if label and label != "ALL":
        q = q.filter(AnalystFeedback.label == label)
    rows = q.limit(limit).all()
    return [
        {
            "id": r.id,
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "flow_id": r.flow_id,
            "analyst": r.analyst,
            "label": r.label,
            "notes": r.notes,
            "model_prediction": r.model_prediction,
            "model_version": r.model_version,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/feedback/export")
def export_analyst_feedback(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Export analyst-reviewed feedback dataset separately from model predictions."""
    rows = db.query(AnalystFeedback).order_by(desc(AnalystFeedback.created_at)).all()
    items = [
        {
            "id": r.id,
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "flow_id": r.flow_id,
            "analyst": r.analyst,
            "analyst_label": r.label,
            "model_prediction": r.model_prediction,
            "model_version": r.model_version,
            "notes": r.notes or "",
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else "",
        }
        for r in rows
    ]
    if format == "json":
        return Response(
            content=json.dumps({"count": len(items), "feedback": items}, indent=2).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=intrusence_analyst_feedback.json"},
        )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "incident_id", "event_id", "flow_id", "analyst", "analyst_label", "model_prediction", "model_version", "notes", "created_at"])
    for it in items:
        w.writerow([it["id"], it["incident_id"], it["event_id"], it["flow_id"], it["analyst"], it["analyst_label"], it["model_prediction"], it["model_version"], it["notes"], it["created_at"]])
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
                "first_seen": a.first_seen.strftime("%Y-%m-%d %H:%M:%S") if a.first_seen else None,
                "last_seen": a.last_seen.strftime("%Y-%m-%d %H:%M:%S") if a.last_seen else None,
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
):
    rows = db.query(AuditLog).order_by(desc(AuditLog.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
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
            "created_at": u.created_at.strftime("%Y-%m-%d %H:%M:%S"),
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
