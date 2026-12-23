"""
Reports Router — downloadable PDF, CSV, and JSON security reports + report history.
"""

import csv
import io
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert, Report, User
from backend.services.report_service import (
    build_report_data,
    render_report_csv,
    render_report_json,
    render_report_pdf,
)
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/events/csv")
def export_events_csv(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    limit: int = Query(default=1000, ge=1, le=10000),
    prediction: str = Query(default=None),
    data_source: str = Query(default=None),
):
    """Export traffic events as CSV."""
    q = db.query(TrafficEvent).order_by(TrafficEvent.timestamp.desc())
    if prediction:
        q = q.filter(TrafficEvent.prediction == prediction.upper())
    if data_source and data_source != "all":
        q = q.filter(TrafficEvent.data_source == data_source.lower())
    events = q.limit(limit).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "timestamp", "source_ip", "destination_ip", "source_port",
        "destination_port", "protocol", "packet_count", "byte_count",
        "prediction", "decision", "attack_type", "confidence", "anomaly_score",
        "risk_score", "severity", "data_source", "model_version",
    ])
    for e in events:
        writer.writerow([
            e.id, e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            e.source_ip, e.destination_ip, e.source_port, e.destination_port,
            e.protocol, e.packet_count, e.byte_count,
            e.prediction, e.decision or "", e.attack_type or "",
            e.confidence, e.anomaly_score, e.risk_score,
            e.severity, e.data_source, e.model_version or "",
        ])

    output.seek(0)
    db.add(Report(format="csv", report_type="events_csv", generated_by=current_user.username))
    db.commit()
    filename = f"intrusence_events_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/alerts/csv")
def export_alerts_csv(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    limit: int = Query(default=500, ge=1, le=5000),
):
    """Export alerts as CSV."""
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(limit).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "event_id", "incident_id", "timestamp", "source_ip", "destination_ip",
        "attack_type", "severity", "confidence", "anomaly_score", "risk_score",
        "status", "description", "occurrence_count",
    ])
    for a in alerts:
        writer.writerow([
            a.id, a.event_id, a.incident_id or "",
            a.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            a.source_ip, a.destination_ip,
            a.attack_type or "", a.severity, a.confidence, a.anomaly_score, a.risk_score,
            a.status, (a.description or "").replace("\n", " "), a.occurrence_count,
        ])

    output.seek(0)
    db.add(Report(format="csv", report_type="alerts_csv", generated_by=current_user.username))
    db.commit()
    filename = f"intrusence_alerts_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/generate")
def generate_report(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    report_type: str = Query(default="daily_summary"),
    format: str = Query(default="pdf", pattern="^(pdf|csv|json)$"),
    data_source: str = Query(default="all"),
):
    """Generate and download a PDF, CSV, or JSON security report."""
    data = build_report_data(db, report_type=report_type, data_source=data_source)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"intrusence_{report_type}_{ts}.{format}"

    if format == "pdf":
        body = render_report_pdf(data)
        media = "application/pdf"
    elif format == "json":
        body = render_report_json(data)
        media = "application/json"
    else:
        body = render_report_csv(data)
        media = "text/csv"

    db.add(Report(format=format, report_type=report_type, generated_by=current_user.username))
    db.commit()
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/history")
def report_history(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    limit: int = Query(default=30, ge=1, le=100),
):
    rows = db.query(Report).order_by(Report.generated_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "generated_at": r.generated_at.strftime("%Y-%m-%d %H:%M:%S"),
            "format": r.format,
            "report_type": r.report_type or "csv_export",
            "generated_by": r.generated_by,
        }
        for r in rows
    ]
