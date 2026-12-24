"""
Events and Alerts routers — paginated queries with filters, status updates, and audit logs.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import desc
from typing import Optional

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert, AlertAuditLog, User
from backend.schemas.events import AlertStatusUpdate
from backend.utils.security import get_current_user, require_analyst_or_admin

# ── Events ────────────────────────────────────────────────────────────────────
events_router = APIRouter(prefix="/api/events", tags=["Events"])


@events_router.get("")
def list_events(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    severity: Optional[str] = Query(default=None),
    attack_type: Optional[str] = Query(default=None),
    data_source: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None),
    prediction: Optional[str] = Query(default=None),
    exclude_benign: bool = Query(default=False),
):
    """Paginated list of traffic events with optional filters."""
    q = db.query(TrafficEvent).order_by(desc(TrafficEvent.timestamp))

    if severity:
        q = q.filter(TrafficEvent.severity == severity.upper())
    if attack_type and attack_type != "All Types":
        if attack_type.upper() == "BENIGN":
            q = q.filter(TrafficEvent.prediction == "BENIGN")
        else:
            q = q.filter(TrafficEvent.attack_type == attack_type)
    if data_source:
        q = q.filter(TrafficEvent.data_source == data_source.lower())
    if source_ip:
        q = q.filter(TrafficEvent.source_ip.contains(source_ip))
    if prediction:
        q = q.filter(TrafficEvent.prediction == prediction.upper())
    if exclude_benign:
        q = q.filter(TrafficEvent.prediction != "BENIGN")

    total = q.count()
    pages = max(1, -(-total // page_size))  # ceil div
    items = q.offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "pages": pages,
        "items": [
            {
                "id": e.id,
                "timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "source_port": e.source_port,
                "destination_port": e.destination_port,
                "protocol": e.protocol,
                "packet_count": e.packet_count,
                "byte_count": e.byte_count,
                "prediction": e.prediction,
                "decision": e.decision,
                "attack_type": e.attack_type,
                "confidence": e.confidence,
                "anomaly_score": e.anomaly_score,
                "is_anomaly": e.is_anomaly,
                "risk_score": e.risk_score,
                "risk_components": e.risk_components,
                "explanation": e.explanation,
                "severity": e.severity,
                "data_source": e.data_source,
                "model_version": e.model_version,
                "incident_id": e.incident_id,
            }
            for e in items
        ],
    }


# ── Alerts ────────────────────────────────────────────────────────────────────
alerts_router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@alerts_router.get("")
def list_alerts(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    data_source: Optional[str] = Query(default=None),
):
    """List alerts with optional status/severity/data_source filter."""
    q = db.query(Alert).options(joinedload(Alert.event)).order_by(desc(Alert.timestamp))
    if status:
        q = q.filter(Alert.status == status.upper())
    if severity:
        q = q.filter(Alert.severity == severity.upper())
    if data_source and data_source.lower() != "all":
        q = q.join(TrafficEvent, Alert.event_id == TrafficEvent.id).filter(
            TrafficEvent.data_source == data_source.lower()
        )

    alerts = q.all()
    return [
        {
            "id": a.id,
            "event_id": a.event_id,
            "incident_id": a.incident_id,
            "timestamp": a.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": a.source_ip,
            "destination_ip": a.destination_ip,
            "protocol": a.protocol,
            "attack_type": a.attack_type,
            "severity": a.severity,
            "confidence": a.confidence,
            "anomaly_score": a.anomaly_score,
            "risk_score": a.risk_score,
            "risk_components": a.risk_components,
            "explanation": a.explanation,
            "status": a.status,
            "description": a.description,
            "occurrence_count": a.occurrence_count,
            "data_source": a.event.data_source if a.event else "demo",
            "updated_by": a.updated_by,
            "updated_at": a.updated_at.strftime("%Y-%m-%d %H:%M:%S") if a.updated_at else None,
        }
        for a in alerts
    ]


@alerts_router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    body: AlertStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Update alert status (NEW / INVESTIGATING / RESOLVED / FALSE_POSITIVE) and write audit log."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    old_status = alert.status
    new_status = body.status

    alert.status = new_status
    alert.updated_by = current_user.username

    if old_status != new_status:
        db.add(AlertAuditLog(
            alert_id=alert.id,
            user_id=current_user.id,
            old_status=old_status,
            new_status=new_status,
        ))

    db.commit()
    db.refresh(alert)
    return {
        "id": alert.id,
        "status": alert.status,
        "updated_by": alert.updated_by,
        "updated_at": alert.updated_at.strftime("%Y-%m-%d %H:%M:%S") if alert.updated_at else None,
    }


@alerts_router.get("/{alert_id}/audit")
def get_alert_audit_log(
    alert_id: int,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Return status transition audit log for an alert."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    logs = (
        db.query(AlertAuditLog)
        .filter(AlertAuditLog.alert_id == alert_id)
        .order_by(desc(AlertAuditLog.timestamp))
        .all()
    )
    return [
        {
            "id": l.id,
            "alert_id": l.alert_id,
            "user_id": l.user_id,
            "old_status": l.old_status,
            "new_status": l.new_status,
            "timestamp": l.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        }
        for l in logs
    ]
