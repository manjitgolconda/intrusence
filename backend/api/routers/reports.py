"""
Reports Router — intelligent narrative preview + downloadable PDF, CSV, and JSON
security reports + report history.
"""

import csv
import io
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session

from backend.config.branding import HTTP_POWERED_BY_HEADER, PLATFORM_NAME
from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert, Report, User
from backend.services.report_service import (
    build_report_data,
    render_report_csv,
    render_report_json,
    render_report_pdf,
)
from backend.utils.datetime_utils import DEFAULT_DISPLAY_TIMEZONE, serialize_utc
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
            e.id, serialize_utc(e.timestamp, include_ms=True),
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
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "X-Intrusence-Platform": PLATFORM_NAME,
            "X-Intrusence-Powered-By": HTTP_POWERED_BY_HEADER,
        },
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
            serialize_utc(a.timestamp, include_ms=True),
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
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "X-Intrusence-Platform": PLATFORM_NAME,
            "X-Intrusence-Powered-By": HTTP_POWERED_BY_HEADER,
        },
    )


@router.get("/preview")
def preview_report(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    report_type: str = Query(default="daily_summary"),
    report_style: str = Query(default="detailed", pattern="^(executive|detailed|technical)$"),
    data_source: str = Query(default="all"),
    session_id: str = Query(default="all"),
    time_range: str | None = Query(default=None),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """Return a validated JSON preview of the intelligent security report without logging a download."""
    return build_report_data(
        db=db,
        report_type=report_type,
        data_source=data_source,
        tz_name=tz,
        report_style=report_style,
        session_id=session_id,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
    )


@router.get("/generate")
def generate_report(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    report_type: str = Query(default="daily_summary"),
    report_style: str = Query(default="detailed", pattern="^(executive|detailed|technical)$"),
    format: str = Query(default="pdf", pattern="^(pdf|csv|json)$"),
    data_source: str = Query(default="all"),
    session_id: str = Query(default="all"),
    time_range: str | None = Query(default=None),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """Generate and download a PDF, CSV, or JSON intelligent security report."""
    data = build_report_data(
        db=db,
        report_type=report_type,
        data_source=data_source,
        tz_name=tz,
        report_style=report_style,
        session_id=session_id,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
    )
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"intrusence_{report_type}_{report_style}_{ts}.{format}"

    if format == "pdf":
        body = render_report_pdf(data, tz_name=tz)
        media = "application/pdf"
    elif format == "json":
        body = render_report_json(data)
        media = "application/json"
    else:
        body = render_report_csv(data)
        media = "text/csv"

    p_start = None
    p_end = None
    try:
        p_start = datetime.fromisoformat(str(data["period_start"]).replace("Z", "+00:00"))
        p_end = datetime.fromisoformat(str(data["period_end"]).replace("Z", "+00:00"))
    except ValueError:
        pass

    db.add(Report(
        format=format,
        report_type=f"{report_type} ({report_style})",
        period_start=p_start,
        period_end=p_end,
        generated_by=current_user.username,
    ))
    db.commit()
    return Response(
        content=body,
        media_type=media,
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "X-Intrusence-Report-Id": str(data.get("report_id", "")),
            "X-Intrusence-Platform": PLATFORM_NAME,
            "X-Intrusence-Powered-By": HTTP_POWERED_BY_HEADER,
        },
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
            "generated_at": serialize_utc(r.generated_at, include_ms=True),
            "format": r.format,
            "report_type": r.report_type or "csv_export",
            "generated_by": r.generated_by,
        }
        for r in rows
    ]