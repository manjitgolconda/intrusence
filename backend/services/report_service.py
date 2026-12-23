"""
Security Report Generator — PDF (ReportLab), CSV, and JSON reports.

Supports:
  - daily_summary / weekly_summary / monthly_summary
  - incident_report
  - threat_distribution
  - risk_assessment
  - ml_evaluation
  - system_performance
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import Alert, Incident, TrafficEvent
from backend.ml.model_manager import model_manager
from backend.services.health_service import collect_system_health

PERIOD_DAYS = {
    "daily_summary": 1,
    "weekly_summary": 7,
    "monthly_summary": 30,
    "incident_report": 30,
    "threat_distribution": 30,
    "risk_assessment": 30,
    "ml_evaluation": 30,
    "system_performance": 7,
}


def build_report_data(
    db: Session,
    report_type: str = "daily_summary",
    data_source: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    days = PERIOD_DAYS.get(report_type, 7)
    since = now - timedelta(days=days)

    ev_q = db.query(TrafficEvent).filter(TrafficEvent.timestamp >= since)
    al_q = db.query(Alert).filter(Alert.timestamp >= since)
    inc_q = db.query(Incident).filter(Incident.last_seen >= since)
    if data_source and data_source != "all":
        ev_q = ev_q.filter(TrafficEvent.data_source == data_source.lower())
        inc_q = inc_q.filter(Incident.data_source == data_source.lower())

    total_events = ev_q.count()
    malicious = ev_q.filter(TrafficEvent.prediction == "MALICIOUS").count()
    anomalies = ev_q.filter(TrafficEvent.prediction == "ANOMALY").count()
    benign = ev_q.filter(TrafficEvent.prediction == "BENIGN").count()

    threat_rows = (
        ev_q.with_entities(TrafficEvent.attack_type, func.count(TrafficEvent.id))
        .filter(TrafficEvent.attack_type.isnot(None))
        .group_by(TrafficEvent.attack_type)
        .order_by(func.count(TrafficEvent.id).desc())
        .all()
    )
    sev_rows = (
        ev_q.with_entities(TrafficEvent.severity, func.count(TrafficEvent.id))
        .group_by(TrafficEvent.severity)
        .all()
    )
    incidents = inc_q.order_by(Incident.highest_risk_score.desc()).limit(25).all()
    ml_status = model_manager.status()

    return {
        "report_type": report_type,
        "generated_at": now.isoformat(),
        "period_start": since.isoformat(),
        "period_end": now.isoformat(),
        "data_source_filter": data_source or "all",
        "summary": {
            "total_events": total_events,
            "benign_events": benign,
            "malicious_events": malicious,
            "unclassified_anomalies": anomalies,
            "total_alerts": al_q.count(),
            "total_incidents": inc_q.count(),
        },
        "threat_distribution": [{"attack_type": r[0], "count": r[1]} for r in threat_rows],
        "severity_distribution": {str(r[0] or "LOW"): r[1] for r in sev_rows},
        "top_incidents": [
            {
                "id": i.id,
                "title": i.title,
                "attack_type": i.attack_type,
                "severity": i.severity,
                "highest_risk_score": i.highest_risk_score,
                "status": i.status,
                "event_count": i.event_count,
                "primary_source_ip": i.primary_source_ip,
                "target_ip": i.target_ip,
                "data_source": i.data_source,
            }
            for i in incidents
        ],
        "ml_model": {
            "loaded": ml_status["loaded"],
            "model_version": ml_status["model_version"],
            "dataset_type": ml_status["dataset_type"],
            "dataset_warning": ml_status["dataset_warning"],
            "metrics": ml_status.get("metrics", {}),
        },
        "system_health": collect_system_health(db=db, persist=False),
        "limitations": [
            "Passive monitoring only; no automated firewall blocking is performed.",
            "Encrypted payloads (TLS/HTTPS) are evaluated solely via flow metadata.",
            ml_status["dataset_warning"] or "Models trained on supplied dataset split.",
        ],
    }


def render_report_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, indent=2, default=str).encode("utf-8")


def render_report_csv(data: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "metric", "value"])
    w.writerow(["meta", "report_type", data["report_type"]])
    w.writerow(["meta", "generated_at", data["generated_at"]])
    w.writerow(["meta", "data_source", data["data_source_filter"]])
    for k, v in data["summary"].items():
        w.writerow(["summary", k, v])
    for k, v in data["severity_distribution"].items():
        w.writerow(["severity", k, v])
    for item in data["threat_distribution"]:
        w.writerow(["threat", item["attack_type"], item["count"]])
    for inc in data["top_incidents"]:
        w.writerow(["incident", f"#{inc['id']} {inc['title']}", f"{inc['severity']} risk={inc['highest_risk_score']} status={inc['status']} events={inc['event_count']}"])
    return buf.getvalue().encode("utf-8")


def render_report_pdf(data: dict[str, Any]) -> bytes:
    """Render a structured SOC report PDF using ReportLab."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=f"Intrusence {data['report_type']}")
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(f"<b>INTRUSENCE — Security Report ({data['report_type'].replace('_', ' ').title()})</b>", styles["Title"]))
    story.append(Paragraph(f"Generated: {data['generated_at']} | Data Source: {data['data_source_filter']}", styles["Normal"]))
    story.append(Paragraph(f"Period: {data['period_start']} to {data['period_end']}", styles["Normal"]))
    story.append(Spacer(1, 12))

    # Summary Table
    story.append(Paragraph("<b>Executive Summary</b>", styles["Heading2"]))
    s = data["summary"]
    summary_rows = [
        ["Metric", "Value"],
        ["Total Traffic Events", str(s["total_events"])],
        ["Benign Flows", str(s["benign_events"])],
        ["Malicious Detections", str(s["malicious_events"])],
        ["Unclassified Anomalies", str(s["unclassified_anomalies"])],
        ["Alerts", str(s["total_alerts"])],
        ["Correlated Incidents", str(s["total_incidents"])],
    ]
    tbl = Table(summary_rows, colWidths=[240, 200])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 12))

    # Threat Distribution
    if data["threat_distribution"]:
        story.append(Paragraph("<b>Detected Threat Categories</b>", styles["Heading2"]))
        t_rows = [["Category", "Detections"]] + [[t["attack_type"], str(t["count"])] for t in data["threat_distribution"][:12]]
        ttbl = Table(t_rows, colWidths=[280, 160])
        ttbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7f1d1d")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(ttbl)
        story.append(Spacer(1, 12))

    # Top Incidents
    if data["top_incidents"]:
        story.append(Paragraph("<b>Top Correlated Incidents</b>", styles["Heading2"]))
        i_rows = [["ID", "Title", "Severity", "Risk", "Status", "Events"]]
        for inc in data["top_incidents"][:10]:
            i_rows.append([f"#{inc['id']}", inc["title"][:38], inc["severity"], str(inc["highest_risk_score"]), inc["status"], str(inc["event_count"])])
        itbl = Table(i_rows, colWidths=[35, 190, 65, 40, 80, 45])
        itbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        story.append(itbl)
        story.append(Spacer(1, 12))

    # Model & Limitations
    story.append(Paragraph("<b>Model Status & Limitations</b>", styles["Heading2"]))
    ml = data["ml_model"]
    story.append(Paragraph(f"Model Version: {ml['model_version']} | Dataset Type: {ml['dataset_type']} | Loaded: {ml['loaded']}", styles["Normal"]))
    for lim in data["limitations"]:
        story.append(Paragraph(f"- {lim}", styles["Normal"]))

    doc.build(story)
    return buf.getvalue()
