"""
Dashboard Router — Overview stats, trends, threat distribution, top hosts & protocols.
Supports strict data_source separation (all | live | pcap | demo | dataset) so
simulated demo data is never mixed into live monitoring statistics.
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.api.routers.analytics import NON_THREAT_DECISIONS, compute_threat_distribution, resolve_session_id
from backend.capture.capture_manager import capture_manager
from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert, Incident
from backend.ml.model_manager import model_manager
from backend.utils.datetime_utils import DEFAULT_DISPLAY_TIMEZONE, resolve_time_bounds, serialize_utc
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


def _apply_source(query, data_source: Optional[str]):
    if data_source and data_source.lower() != "all":
        return query.filter(TrafficEvent.data_source == data_source.lower())
    return query


def _apply_filters(
    query,
    model_ts_col,
    data_source: Optional[str],
    time_range: Optional[str],
    start_date: Optional[str],
    end_date: Optional[str],
    tz: str,
    db: Optional[Session] = None,
    session_id: Optional[str] = None,
):
    if data_source and data_source.lower() != "all":
        query = query.filter(TrafficEvent.data_source == data_source.lower())
    if db is not None and session_id is not None:
        sid = resolve_session_id(db, session_id)
        if sid is not None:
            query = query.filter(TrafficEvent.session_id == sid)
    try:
        start_utc, end_utc = resolve_time_bounds(time_range=time_range, start_date=start_date, end_date=end_date, tz_name=tz)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if start_utc is not None:
        query = query.filter(model_ts_col >= start_utc)
    if end_utc is not None:
        query = query.filter(model_ts_col < end_utc)
    return query


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """Returns top-level stats for the Overview Dashboard."""
    base_q = _apply_filters(
        db.query(TrafficEvent), TrafficEvent.timestamp, data_source, time_range, start_date, end_date, tz,
        db=db, session_id=session_id,
    )

    total_traffic = base_q.count()
    anomalies = base_q.filter(
        TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY")),
        TrafficEvent.decision.notin_(NON_THREAT_DECISIONS),
    ).count()
    benign_anomalies = base_q.filter(TrafficEvent.decision == "BENIGN_ANOMALY").count()
    normal_flows = base_q.filter(TrafficEvent.prediction == "BENIGN").count()

    recent_events = (
        base_q.filter(TrafficEvent.risk_score > 0)
        .order_by(TrafficEvent.timestamp.desc())
        .limit(100)
        .all()
    )
    avg_risk = round(
        sum(e.risk_score for e in recent_events) / len(recent_events), 1
    ) if recent_events else 0.0

    comp_keys = [
        "attack_severity",
        "model_confidence",
        "anomaly_score",
        "attack_frequency",
        "asset_criticality",
    ]
    comp_sums = {k: 0.0 for k in comp_keys}
    comp_count = 0
    for e in recent_events:
        if isinstance(e.risk_components, dict):
            for k in comp_keys:
                if k in e.risk_components and e.risk_components[k] is not None:
                    comp_sums[k] += float(e.risk_components[k])
            comp_count += 1

    risk_components = {
        k: round(comp_sums[k] / comp_count, 1) if comp_count > 0 else 0.0
        for k in comp_keys
    }

    alert_q = db.query(Alert).filter(Alert.status.notin_(["RESOLVED", "FALSE_POSITIVE"]))
    if data_source and data_source.lower() != "all":
        alert_q = alert_q.join(TrafficEvent, Alert.event_id == TrafficEvent.id).filter(
            TrafficEvent.data_source == data_source.lower()
        )
    active_threats = alert_q.count()
    critical_alerts = alert_q.filter(Alert.severity == "CRITICAL").count()
    high_alerts = alert_q.filter(Alert.severity == "HIGH").count()

    inc_q = db.query(Incident).filter(Incident.status.notin_(["RESOLVED", "FALSE_POSITIVE"]))
    if data_source and data_source.lower() != "all":
        inc_q = inc_q.filter(Incident.data_source == data_source.lower())
    open_incidents = inc_q.count()

    feed_events = (
        base_q.filter(
            TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY")),
            TrafficEvent.decision.notin_(NON_THREAT_DECISIONS),
        )
        .order_by(TrafficEvent.timestamp.desc())
        .limit(8)
        .all()
    )
    recent_feed = [
        {
            "id": e.id,
            "timestamp": serialize_utc(e.timestamp, include_ms=True),
            "source_ip": e.source_ip,
            "destination_ip": e.destination_ip,
            "attack_type": e.attack_type or "Unclassified Anomaly",
            "decision": e.decision,
            "severity": e.severity,
            "data_source": e.data_source,
            "risk_score": e.risk_score,
            "anomaly_score": e.anomaly_score,
            "confidence": e.confidence,
        }
        for e in feed_events
    ]

    proto_rows = (
        base_q.with_entities(TrafficEvent.protocol, func.count(TrafficEvent.id))
        .filter(TrafficEvent.protocol.isnot(None))
        .group_by(TrafficEvent.protocol)
        .all()
    )
    top_src = (
        base_q.with_entities(TrafficEvent.source_ip, func.count(TrafficEvent.id))
        .filter(TrafficEvent.source_ip.isnot(None))
        .group_by(TrafficEvent.source_ip)
        .order_by(func.count(TrafficEvent.id).desc())
        .limit(6)
        .all()
    )
    top_dst = (
        base_q.with_entities(TrafficEvent.destination_ip, func.count(TrafficEvent.id))
        .filter(TrafficEvent.destination_ip.isnot(None))
        .group_by(TrafficEvent.destination_ip)
        .order_by(func.count(TrafficEvent.id).desc())
        .limit(6)
        .all()
    )

    live_stats = capture_manager.get_live_stats()

    return {
        "dataSource": data_source or "all",
        "sessionId": resolve_session_id(db, session_id),
        "totalTraffic": total_traffic,
        "normalFlows": normal_flows,
        "benignAnomalies": benign_anomalies,
        "anomaliesDetected": anomalies,
        "currentRiskScore": avg_risk,
        "activeThreats": active_threats,
        "criticalAlerts": critical_alerts,
        "highAlerts": high_alerts,
        "openIncidents": open_incidents,
        "riskComponents": risk_components,
        "recentFeed": recent_feed,
        "protocolDistribution": [{"name": r[0], "value": r[1]} for r in proto_rows],
        "topSources": [{"ip": r[0], "count": r[1]} for r in top_src],
        "topTargets": [{"ip": r[0], "count": r[1]} for r in top_dst],
        "live": live_stats,
        "modelsLoaded": model_manager.loaded,
    }


@router.get("/trend")
def get_dashboard_trend(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """Returns risk/anomaly score trend with canonical ISO 8601 UTC timestamps."""
    events = (
        _apply_filters(
            db.query(TrafficEvent), TrafficEvent.timestamp, data_source, time_range, start_date, end_date, tz,
            db=db, session_id=session_id,
        )
        .order_by(TrafficEvent.timestamp.desc())
        .limit(25)
        .all()
    )

    trend = []
    for e in reversed(events):
        anom = e.anomaly_score if e.anomaly_score is not None else 0.0
        iso = serialize_utc(e.timestamp, include_ms=True)
        trend.append({
            "time": iso,
            "timestamp": iso,
            "score": e.risk_score,
            "anomaly": round(float(anom), 1),
        })
    return trend


@router.get("/threats")
def get_dashboard_threats(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
    classification_view: str = Query(default="effective"),
    include_benign_anomalies: bool = Query(default=False),
):
    """Returns deduplicated threat distribution for the bar chart."""
    return compute_threat_distribution(
        db=db,
        data_source=data_source,
        session_id=session_id,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        tz=tz,
        classification_view=classification_view,
        include_benign_anomalies=include_benign_anomalies,
    )
