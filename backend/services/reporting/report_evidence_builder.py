"""
Report Evidence Builder — constructs ONE immutable, deduplicated report data
snapshot from SQLite and live service telemetry so every narrative, metric,
table, chart, and recommendation reconciles to the exact same source data.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.api.routers.analytics import (
    ALL_TRAFFIC_BUCKETS,
    THREAT_ONLY_BUCKETS,
    classify_event_bucket,
    effective_threat_label,
    load_effective_maps,
    resolve_session_id,
)
from backend.db.models import (
    Alert,
    Asset,
    EnrichedClassification,
    EnrichmentJob,
    EventEvidence,
    EventReview,
    HostBaseline,
    Incident,
    IncidentHistory,
    ModelDriftSnapshot,
    MonitoringSession,
    NetworkFlow,
    SignatureAlert,
    ThreatIndicator,
    ThreatIntelligenceProvider,
    TrafficEvent,
    TrafficStatistic,
)
from backend.ml.model_manager import model_manager
from backend.services.health_service import collect_system_health
from backend.services.sensors.suricata_sensor import check_suricata_environment
from backend.services.sensors.zeek_sensor import check_zeek_environment
from backend.services.threat_intelligence.intelligence_manager import intelligence_manager
from backend.utils.datetime_utils import (
    DEFAULT_DISPLAY_TIMEZONE,
    ensure_utc,
    format_display,
    resolve_time_bounds,
    serialize_utc,
    utc_now,
)

VALID_REPORT_STYLES: tuple[str, ...] = ("executive", "detailed", "technical")

PERIOD_DAYS: dict[str, int] = {
    "daily_summary": 1,
    "weekly_summary": 7,
    "monthly_summary": 30,
    "network_traffic": 7,
    "threat_detection": 30,
    "incident_report": 30,
    "threat_intelligence": 30,
    "threat_distribution": 30,
    "risk_assessment": 30,
    "ml_evaluation": 30,
    "system_performance": 7,
    "custom_report": 30,
}

SQLITE_CHUNK = 500


def _chunked(items: list[Any], size: int = SQLITE_CHUNK):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def _normalize_style(style: str | None) -> str:
    s = str(style or "detailed").strip().lower()
    return s if s in VALID_REPORT_STYLES else "detailed"


def _event_to_record(
    e: TrafficEvent,
    bucket: str,
    threat_label: str | None,
    orig_bucket: str,
    latest_review: EventReview | None,
    enriched_row: EnrichedClassification | None,
) -> dict[str, Any]:
    ts = ensure_utc(e.timestamp)
    ctx = e.contextual_assessment if isinstance(e.contextual_assessment, dict) else {}
    return {
        "id": e.id,
        "timestamp": serialize_utc(ts, include_ms=True),
        "ts_dt": ts,
        "flow_id": e.flow_id,
        "session_id": e.session_id,
        "source_ip": e.source_ip,
        "destination_ip": e.destination_ip,
        "source_port": e.source_port,
        "destination_port": e.destination_port,
        "protocol": (e.protocol or "UNKNOWN").upper(),
        "packet_count": e.packet_count,
        "byte_count": e.byte_count,
        "prediction": e.prediction,
        "decision": e.decision,
        "attack_type": e.attack_type,
        "confidence": e.confidence,
        "benign_probability": e.benign_probability,
        "highest_attack_class": e.highest_attack_class,
        "highest_attack_probability": e.highest_attack_probability,
        "anomaly_score": e.anomaly_score,
        "if_raw_score": e.if_raw_score,
        "if_score_samples": e.if_score_samples,
        "decision_reason": e.decision_reason,
        "behaviour_category": e.behaviour_category,
        "contextual_assessment": ctx,
        "enrichment_status": (
            enriched_row.enrichment_status if enriched_row else (e.enrichment_status or "NOT_REQUESTED")
        ),
        "enriched_decision": enriched_row.enriched_decision if enriched_row else e.enriched_decision,
        "evidence_strength": (
            enriched_row.evidence_strength
            if enriched_row and enriched_row.evidence_strength
            else (e.evidence_strength or "INSUFFICIENT")
        ),
        "conflicting_evidence": bool(enriched_row.conflicting_evidence) if enriched_row else False,
        "enhanced_risk_score": enriched_row.enhanced_risk_score if enriched_row else None,
        "is_anomaly": bool(e.is_anomaly),
        "risk_score": int(e.risk_score or 0),
        "effective_risk_score": int(
            enriched_row.enhanced_risk_score
            if enriched_row and enriched_row.enhanced_risk_score is not None
            else (e.risk_score or 0)
        ),
        "risk_components": e.risk_components if isinstance(e.risk_components, dict) else {},
        "explanation": e.explanation if isinstance(e.explanation, dict) else {},
        "severity": str(e.severity or "LOW").upper(),
        "data_source": (e.data_source or "unknown").lower(),
        "model_version": e.model_version or "unknown",
        "incident_id": e.incident_id,
        "effective_bucket": bucket,
        "original_bucket": orig_bucket,
        "effective_threat_label": threat_label,
        "review_label": latest_review.label if latest_review else None,
        "review_category": latest_review.verified_attack_category if latest_review else None,
        "review_analyst": latest_review.analyst if latest_review else None,
        "review_notes": latest_review.notes if latest_review else None,
        "review_created_at": serialize_utc(latest_review.created_at, include_ms=True) if latest_review else None,
        "review_dt": ensure_utc(latest_review.created_at) if latest_review else None,
    }


def _safe_ml_status() -> dict[str, Any]:
    try:
        st = model_manager.status()
        if isinstance(st, dict):
            return st
    except Exception:
        pass
    return {
        "loaded": False,
        "model_version": "unavailable",
        "dataset_type": "unavailable",
        "dataset_warning": "ML model manager status could not be retrieved.",
        "metrics": {},
    }


def _safe_health(db: Session) -> dict[str, Any]:
    try:
        h = collect_system_health(db=db, persist=False)
        if isinstance(h, dict):
            return h
    except Exception:
        pass
    return {
        "cpu_percent": None,
        "ram_percent": None,
        "ram_used_mb": None,
        "ram_total_mb": None,
        "db_size_mb": None,
        "capture_state": "unavailable",
        "active_interface": None,
        "packets_per_sec": None,
        "bytes_per_sec": None,
        "active_flows": None,
        "dropped_packets": None,
        "queue_depth": None,
        "latencies_ms": {},
        "models_loaded": False,
    }


def _safe_ti_status(db: Session) -> dict[str, Any]:
    """Read provider health strictly from DB + manager without mutating missing rows loudly."""
    db_rows = {
        r.name: r
        for r in db.query(ThreatIntelligenceProvider).all()
    }
    manager_providers: dict[str, dict[str, Any]] = {}
    ti_enabled = True
    local_only = True
    try:
        ti_enabled = bool(intelligence_manager.enabled)
        local_only = bool(intelligence_manager.local_only)
        for name, prov in intelligence_manager.providers.items():
            hs = prov.health_status()
            manager_providers[name] = hs
    except Exception:
        pass

    providers: list[dict[str, Any]] = []
    expected_names = ("local_ioc", "abuseipdb", "virustotal", "greynoise", "threatfox", "urlhaus")
    for name in expected_names:
        row = db_rows.get(name)
        mgr = manager_providers.get(name)
        if row is not None:
            # Prefer explicit DB status (supports UNAVAILABLE/RATE_LIMITED tests & runtime state)
            providers.append({
                "name": row.name,
                "display_name": row.display_name or name,
                "enabled": bool(row.enabled),
                "configured": bool(row.configured),
                "status": row.status or "UNCONFIGURED",
                "last_sync": serialize_utc(row.last_sync, include_ms=True) if row.last_sync else None,
                "last_error": row.last_error,
                "quota_remaining": row.quota_remaining,
                "optional": name != "local_ioc",
            })
        elif mgr is not None:
            providers.append({
                "name": mgr.get("name", name),
                "display_name": mgr.get("display_name", name),
                "enabled": bool(mgr.get("enabled", False)),
                "configured": bool(mgr.get("configured", False)),
                "status": mgr.get("status", "UNCONFIGURED"),
                "last_sync": None,
                "last_error": mgr.get("last_error"),
                "quota_remaining": mgr.get("quota_remaining"),
                "optional": name != "local_ioc",
            })
        else:
            providers.append({
                "name": name,
                "display_name": name.replace("_", " ").title(),
                "enabled": False,
                "configured": False,
                "status": "UNCONFIGURED",
                "last_sync": None,
                "last_error": None,
                "quota_remaining": None,
                "optional": name != "local_ioc",
            })

    try:
        suri = check_suricata_environment()
    except Exception:
        suri = {"sensor": "suricata", "optional": True, "status": "UNAVAILABLE", "note": "Status check failed."}
    try:
        zeek = check_zeek_environment()
    except Exception:
        zeek = {"sensor": "zeek", "optional": True, "status": "UNAVAILABLE", "note": "Status check failed."}

    return {
        "ti_enabled": ti_enabled,
        "local_only": local_only,
        "providers": providers,
        "sensors": {"suricata": suri, "zeek": zeek},
    }


def _compute_monitoring_duration(
    sessions: list[dict[str, Any]],
    events: list[dict[str, Any]],
    now: datetime,
) -> float | None:
    if sessions:
        total_s = 0.0
        for s in sessions:
            st = s.get("started_dt")
            en = s.get("stopped_dt") or now
            if st is not None:
                delta = (en - st).total_seconds()
                if delta > 0:
                    total_s += delta
        return round(total_s, 1) if total_s > 0 else 0.0
    if len(events) >= 2:
        dts = [e["ts_dt"] for e in events if e.get("ts_dt") is not None]
        if len(dts) >= 2:
            return round(max(0.0, (max(dts) - min(dts)).total_seconds()), 1)
    if len(events) == 1:
        return 0.0
    return None


def build_report_snapshot(
    db: Session,
    report_type: str = "daily_summary",
    report_style: str = "detailed",
    data_source: str | None = None,
    session_id: str | None = None,
    time_range: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    tz_name: str = DEFAULT_DISPLAY_TIMEZONE,
    incident_ids: list[int] | None = None,
    now_override: datetime | None = None,
) -> dict[str, Any]:
    """Build one consistent, deduplicated snapshot for all reporting engines."""
    now = ensure_utc(now_override) if now_override is not None else utc_now()
    style = _normalize_style(report_style)
    ds_filter = (data_source or "all").strip().lower()
    if not ds_filter:
        ds_filter = "all"

    resolved_sid = resolve_session_id(db, session_id)
    explicit_time = bool(time_range or start_date or end_date)

    # Resolve time bounds cleanly
    if explicit_time:
        start_utc, end_utc = resolve_time_bounds(
            time_range=time_range,
            start_date=start_date,
            end_date=end_date,
            tz_name=tz_name,
        )
        period_end = ensure_utc(end_utc) if end_utc is not None else now
        if start_utc is not None:
            period_start = ensure_utc(start_utc)
        else:
            earliest = db.query(func.min(TrafficEvent.timestamp)).scalar()
            period_start = ensure_utc(earliest) if earliest else (period_end - timedelta(days=PERIOD_DAYS.get(report_type, 7)))
    elif resolved_sid is not None:
        sess_row = db.query(MonitoringSession).filter(MonitoringSession.id == resolved_sid).first()
        if sess_row is not None:
            period_start = ensure_utc(sess_row.started_at)
            period_end = ensure_utc(sess_row.stopped_at) if sess_row.stopped_at else now
            if period_end < period_start:
                period_end = now
        else:
            days = PERIOD_DAYS.get(report_type, 7)
            period_start = now - timedelta(days=days)
            period_end = now
    else:
        days = PERIOD_DAYS.get(report_type, 7)
        period_start = now - timedelta(days=days)
        period_end = now

    # Ensure valid ordering
    if period_start > period_end:
        period_start, period_end = period_end, period_start

    # Query TrafficEvents within scope (strictly deduplicated by id)
    ev_q = db.query(TrafficEvent)
    if resolved_sid is not None:
        ev_q = ev_q.filter(TrafficEvent.session_id == resolved_sid)
        if explicit_time:
            ev_q = ev_q.filter(TrafficEvent.timestamp >= period_start, TrafficEvent.timestamp <= period_end)
    else:
        ev_q = ev_q.filter(TrafficEvent.timestamp >= period_start, TrafficEvent.timestamp <= period_end)
    if ds_filter != "all":
        ev_q = ev_q.filter(TrafficEvent.data_source == ds_filter)

    raw_events = ev_q.order_by(TrafficEvent.timestamp.asc()).all()
    seen_ev_ids: set[int] = set()
    event_rows: list[TrafficEvent] = []
    for ev in raw_events:
        if ev.id not in seen_ev_ids:
            seen_ev_ids.add(ev.id)
            event_rows.append(ev)

    event_ids = [e.id for e in event_rows]
    flow_ids = sorted({e.flow_id for e in event_rows if e.flow_id})

    # If session scoped and had events outside session row bounds, widen window accurately
    if resolved_sid is not None and not explicit_time and event_rows:
        min_ts = ensure_utc(event_rows[0].timestamp)
        max_ts = ensure_utc(event_rows[-1].timestamp)
        if min_ts < period_start:
            period_start = min_ts
        if max_ts > period_end:
            period_end = max_ts

    # Load reviews & enriched classifications with zero join duplication
    review_map, enriched_map = load_effective_maps(db, event_ids)

    # Transform events into canonical dicts + mutually exclusive buckets
    events: list[dict[str, Any]] = []
    bucket_counts: Counter[str] = Counter()
    orig_bucket_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()

    for ev in event_rows:
        rv = review_map.get(ev.id)
        ec = enriched_map.get(ev.id)
        bkt = classify_event_bucket(ev, rv, ec, classification_view="effective")
        orig_bkt = classify_event_bucket(ev, rv, ec, classification_view="original")
        lbl = effective_threat_label(ev, rv, ec, classification_view="effective", include_benign_anomalies=False)
        if lbl is None and bkt in THREAT_ONLY_BUCKETS:
            lbl = ev.attack_type or (ev.behaviour_category.replace("_", " ").title() if ev.behaviour_category else "Unclassified Anomaly")
        rec = _event_to_record(ev, bkt, lbl, orig_bkt, rv, ec)
        events.append(rec)
        bucket_counts[bkt] += 1
        orig_bucket_counts[orig_bkt] += 1
        severity_counts[rec["severity"]] += 1

    # Ensure deterministic bucket ordering
    ordered_buckets: list[dict[str, Any]] = []
    total_events = len(events)
    for key, label in ALL_TRAFFIC_BUCKETS:
        cnt = int(bucket_counts.get(key, 0))
        ordered_buckets.append({
            "key": key,
            "label": label,
            "count": cnt,
            "pct_of_all_flows": round(cnt * 100.0 / total_events, 2) if total_events > 0 else 0.0,
            "is_threat_bucket": key in THREAT_ONLY_BUCKETS,
        })

    # Capture sessions inside scope
    sess_q = db.query(MonitoringSession)
    if resolved_sid is not None:
        sess_q = sess_q.filter(MonitoringSession.id == resolved_sid)
    else:
        ev_sids = sorted({e["session_id"] for e in events if e.get("session_id") is not None})
        if ev_sids:
            sess_q = sess_q.filter(
                (MonitoringSession.id.in_(ev_sids))
                | ((MonitoringSession.started_at >= period_start) & (MonitoringSession.started_at <= period_end))
            )
        else:
            sess_q = sess_q.filter(
                MonitoringSession.started_at >= period_start,
                MonitoringSession.started_at <= period_end,
            )
    session_rows = sess_q.order_by(MonitoringSession.started_at.asc()).all()
    sessions: list[dict[str, Any]] = []
    for s in session_rows:
        if ds_filter != "all" and s.mode and s.mode.lower() != ds_filter and not (ds_filter == "demo" and s.mode.lower() == "simulation"):
            # Keep session if it directly owns scoped events
            if not any(e["session_id"] == s.id for e in events):
                continue
        st_dt = ensure_utc(s.started_at)
        en_dt = ensure_utc(s.stopped_at) if s.stopped_at else None
        sessions.append({
            "id": s.id,
            "mode": s.mode,
            "interface_name": s.interface_name,
            "started_by": s.started_by,
            "started_at": serialize_utc(st_dt, include_ms=True),
            "stopped_at": serialize_utc(en_dt, include_ms=True) if en_dt else None,
            "started_dt": st_dt,
            "stopped_dt": en_dt,
            "packets_observed": int(s.packets_observed or 0) if s.packets_observed is not None else None,
            "flows_analyzed": int(s.flows_analyzed or 0) if s.flows_analyzed is not None else None,
            "attacks_detected": int(s.attacks_detected or 0) if s.attacks_detected is not None else None,
            "dropped_packets": int(s.dropped_packets or 0) if s.dropped_packets is not None else None,
        })

    # NetworkFlows within scope
    flows: list[dict[str, Any]] = []
    flow_rows: list[NetworkFlow] = []
    if resolved_sid is not None:
        flow_rows = db.query(NetworkFlow).filter(NetworkFlow.session_id == resolved_sid).all()
    elif flow_ids:
        seen_fids: set[int] = set()
        for chunk in _chunked(flow_ids):
            for fr in db.query(NetworkFlow).filter(NetworkFlow.flow_id.in_(chunk)).all():
                if fr.id not in seen_fids:
                    seen_fids.add(fr.id)
                    flow_rows.append(fr)
    else:
        fq = db.query(NetworkFlow).filter(NetworkFlow.ended_at >= period_start, NetworkFlow.ended_at <= period_end)
        if ds_filter != "all":
            fq = fq.filter(NetworkFlow.data_source == ds_filter)
        flow_rows = fq.limit(5000).all()

    for fr in flow_rows:
        flows.append({
            "id": fr.id,
            "flow_id": fr.flow_id,
            "session_id": fr.session_id,
            "started_at": serialize_utc(fr.started_at, include_ms=True),
            "ended_at": serialize_utc(fr.ended_at, include_ms=True),
            "duration_s": float(fr.duration_s or 0.0),
            "source_ip": fr.source_ip,
            "destination_ip": fr.destination_ip,
            "source_port": fr.source_port,
            "destination_port": fr.destination_port,
            "protocol": (fr.protocol or "UNKNOWN").upper(),
            "fwd_packets": int(fr.fwd_packets or 0),
            "bwd_packets": int(fr.bwd_packets or 0),
            "fwd_bytes": int(fr.fwd_bytes or 0),
            "bwd_bytes": int(fr.bwd_bytes or 0),
            "state": fr.state,
            "termination_reason": fr.termination_reason,
            "is_partial": bool(fr.is_partial),
            "data_source": (fr.data_source or "unknown").lower(),
            "iface": fr.iface,
        })

    # TrafficStatistic samples within scope
    ts_q = db.query(TrafficStatistic).filter(
        TrafficStatistic.timestamp >= period_start,
        TrafficStatistic.timestamp <= period_end,
    )
    if ds_filter != "all":
        ts_q = ts_q.filter(TrafficStatistic.data_source == ds_filter)
    stat_rows = ts_q.order_by(TrafficStatistic.timestamp.asc()).all()
    traffic_stats = [
        {
            "timestamp": serialize_utc(st.timestamp, include_ms=True),
            "packets_per_sec": float(st.packets_per_sec or 0.0),
            "bytes_per_sec": float(st.bytes_per_sec or 0.0),
            "inbound_bytes": int(st.inbound_bytes or 0),
            "outbound_bytes": int(st.outbound_bytes or 0),
            "active_flows": int(st.active_flows or 0),
            "completed_flows": int(st.completed_flows or 0),
        }
        for st in stat_rows
    ]

    # Alerts within scope
    alert_rows: list[Alert] = []
    if event_ids:
        seen_aid: set[int] = set()
        for chunk in _chunked(event_ids):
            for a in db.query(Alert).filter(Alert.event_id.in_(chunk)).order_by(Alert.timestamp.asc()).all():
                if a.id not in seen_aid:
                    seen_aid.add(a.id)
                    alert_rows.append(a)
    elif resolved_sid is None:
        alert_rows = (
            db.query(Alert)
            .filter(Alert.timestamp >= period_start, Alert.timestamp <= period_end)
            .order_by(Alert.timestamp.asc())
            .all()
        )
    alerts = [
        {
            "id": a.id,
            "event_id": a.event_id,
            "incident_id": a.incident_id,
            "timestamp": serialize_utc(a.timestamp, include_ms=True),
            "ts_dt": ensure_utc(a.timestamp),
            "source_ip": a.source_ip,
            "destination_ip": a.destination_ip,
            "attack_type": a.attack_type,
            "severity": str(a.severity or "LOW").upper(),
            "risk_score": int(a.risk_score or 0),
            "status": a.status,
            "description": a.description,
            "occurrence_count": int(a.occurrence_count or 1),
            "first_seen_dt": ensure_utc(a.first_seen) if a.first_seen else ensure_utc(a.timestamp),
            "acknowledged_dt": ensure_utc(a.acknowledged_at) if a.acknowledged_at else None,
            "resolved_dt": ensure_utc(a.resolved_at) if a.resolved_at else None,
            "enrichment_status": a.enrichment_status or "NOT_REQUESTED",
        }
        for a in alert_rows
    ]

    # Incidents within scope + IncidentHistory
    inc_q = db.query(Incident)
    if incident_ids:
        inc_q = inc_q.filter(Incident.id.in_(incident_ids))
    elif resolved_sid is not None:
        ev_inc_ids = sorted({e["incident_id"] for e in events if e.get("incident_id") is not None})
        if ev_inc_ids:
            inc_q = inc_q.filter(Incident.id.in_(ev_inc_ids))
        else:
            inc_q = inc_q.filter(Incident.id == -1)  # explicit empty scope for session with no incidents
    else:
        inc_q = inc_q.filter(Incident.last_seen >= period_start, Incident.first_seen <= period_end)
    if ds_filter != "all":
        inc_q = inc_q.filter(Incident.data_source == ds_filter)

    total_incidents_count = inc_q.count()
    inc_rows = inc_q.order_by(Incident.highest_risk_score.desc(), Incident.last_seen.desc()).limit(25).all()
    inc_ids = [i.id for i in inc_rows]

    history_by_inc: dict[int, list[dict[str, Any]]] = {iid: [] for iid in inc_ids}
    if inc_ids:
        for chunk in _chunked(inc_ids):
            h_rows = (
                db.query(IncidentHistory)
                .filter(IncidentHistory.incident_id.in_(chunk))
                .order_by(IncidentHistory.timestamp.asc())
                .all()
            )
            for h in h_rows:
                history_by_inc.setdefault(h.incident_id, []).append({
                    "id": h.id,
                    "actor": h.actor,
                    "action": h.action,
                    "old_value": h.old_value,
                    "new_value": h.new_value,
                    "note": h.note,
                    "timestamp": serialize_utc(h.timestamp, include_ms=True),
                    "ts_dt": ensure_utc(h.timestamp),
                })

    incidents = [
        {
            "id": i.id,
            "title": i.title,
            "attack_type": i.attack_type,
            "primary_source_ip": i.primary_source_ip,
            "target_ip": i.target_ip,
            "protocol": i.protocol,
            "first_seen": serialize_utc(i.first_seen, include_ms=True),
            "last_seen": serialize_utc(i.last_seen, include_ms=True),
            "first_dt": ensure_utc(i.first_seen),
            "last_dt": ensure_utc(i.last_seen),
            "event_count": int(i.event_count or 1),
            "total_packets": int(i.total_packets or 0),
            "total_bytes": int(i.total_bytes or 0),
            "unique_sources": list(i.unique_sources or []),
            "affected_assets": list(i.affected_assets or []),
            "highest_risk_score": int(i.highest_risk_score or 0),
            "severity": str(i.severity or "MEDIUM").upper(),
            "status": i.status or "NEW",
            "assigned_to": i.assigned_to,
            "data_source": (i.data_source or "unknown").lower(),
            "explanation": i.explanation if isinstance(i.explanation, dict) else {},
            "notes": i.notes,
            "history": history_by_inc.get(i.id, []),
        }
        for i in inc_rows
    ]

    # Evidence, Signature Alerts, Enrichment Jobs
    evidence_items: list[dict[str, Any]] = []
    if event_ids:
        for chunk in _chunked(event_ids):
            for evi in db.query(EventEvidence).filter(EventEvidence.event_id.in_(chunk)).all():
                exp_dt = ensure_utc(evi.expires_at) if evi.expires_at else None
                ev_ts = ensure_utc(evi.evidence_timestamp) if evi.evidence_timestamp else None
                evidence_items.append({
                    "id": evi.id,
                    "event_id": evi.event_id,
                    "flow_id": evi.flow_id,
                    "source": evi.source,
                    "evidence_type": evi.evidence_type,
                    "indicator_value": evi.indicator_value,
                    "proposed_category": evi.proposed_category,
                    "provider_confidence": evi.provider_confidence,
                    "evidence_timestamp": serialize_utc(ev_ts, include_ms=True) if ev_ts else None,
                    "retrieved_at": serialize_utc(evi.retrieved_at, include_ms=True),
                    "expires_at": serialize_utc(exp_dt, include_ms=True) if exp_dt else None,
                    "is_expired": bool(exp_dt and exp_dt < now),
                    "observations": list(evi.observations_json or []),
                    "limitations": evi.limitations or "",
                    "source_ref": evi.source_ref or "",
                    "feed_lineage": evi.feed_lineage or "",
                })

    sig_rows: list[SignatureAlert] = []
    if event_ids:
        for chunk in _chunked(event_ids):
            sig_rows.extend(db.query(SignatureAlert).filter(SignatureAlert.event_id.in_(chunk)).all())
    signature_alerts = [
        {
            "id": sa.id,
            "sensor": sa.sensor,
            "event_id": sa.event_id,
            "timestamp": serialize_utc(sa.timestamp, include_ms=True),
            "signature_id": sa.signature_id,
            "signature_desc": sa.signature_desc,
            "category": sa.category,
            "severity": str(sa.severity or "MEDIUM").upper(),
        }
        for sa in sig_rows
    ]

    enrichment_jobs: list[dict[str, Any]] = []
    if event_ids:
        for chunk in _chunked(event_ids):
            for j in db.query(EnrichmentJob).filter(EnrichmentJob.event_id.in_(chunk)).all():
                enrichment_jobs.append({
                    "id": j.id,
                    "event_id": j.event_id,
                    "indicator_type": j.indicator_type,
                    "indicator_value": j.indicator_value,
                    "status": j.status,
                    "last_error": j.last_error,
                })

    # IOC inventory stats
    total_iocs = db.query(ThreatIndicator).count()
    active_iocs = db.query(ThreatIndicator).filter(ThreatIndicator.status == "ACTIVE").count()
    expired_iocs = (
        db.query(ThreatIndicator)
        .filter(
            (ThreatIndicator.status == "EXPIRED")
            | ((ThreatIndicator.expires_at.isnot(None)) & (ThreatIndicator.expires_at < now))
        )
        .count()
    )

    # Assets & host baselines (keyed by IP)
    asset_map: dict[str, dict[str, Any]] = {}
    for a in db.query(Asset).all():
        asset_map[a.ip_address] = {
            "ip_address": a.ip_address,
            "hostname": a.hostname,
            "category": a.category,
            "criticality": float(a.criticality or 2.0),
            "owner": a.owner,
        }

    baseline_rows = db.query(HostBaseline).all()
    baselines_summary = {
        "total": len(baseline_rows),
        "established": sum(1 for b in baseline_rows if b.status == "ESTABLISHED"),
        "learning": sum(1 for b in baseline_rows if b.status == "LEARNING"),
        "expired": sum(1 for b in baseline_rows if b.status == "EXPIRED"),
    }

    # Latest ModelDriftSnapshot
    drift_row = db.query(ModelDriftSnapshot).order_by(desc(ModelDriftSnapshot.timestamp)).first()
    drift_info = (
        {
            "timestamp": serialize_utc(drift_row.timestamp, include_ms=True),
            "model_version": drift_row.model_version,
            "max_psi": float(drift_row.max_psi or 0.0),
            "mean_psi": float(drift_row.mean_psi or 0.0),
            "status": drift_row.status,
            "drifted_features": list(drift_row.drifted_features or []),
            "anomaly_rate": float(drift_row.anomaly_rate or 0.0),
        }
        if drift_row is not None
        else None
    )

    # Previous-period comparison (ONLY when comparable prior data exists)
    span_seconds = (period_end - period_start).total_seconds()
    prev_comparison: dict[str, Any] = {
        "comparison_available": False,
        "reason": "No comparable prior-period records were found in the database.",
        "prior_period_start": None,
        "prior_period_end": None,
        "prior_total_events": None,
        "prior_total_bytes": None,
        "prior_threat_events": None,
        "event_delta_pct": None,
        "byte_delta_pct": None,
        "threat_delta_pct": None,
    }
    if span_seconds > 0:
        prior_end = period_start
        prior_start = period_start - timedelta(seconds=span_seconds)
        prev_q = db.query(TrafficEvent).filter(
            TrafficEvent.timestamp >= prior_start,
            TrafficEvent.timestamp < prior_end,
        )
        if ds_filter != "all":
            prev_q = prev_q.filter(TrafficEvent.data_source == ds_filter)
        prev_count = prev_q.count()
        if prev_count > 0:
            prev_bytes = int(prev_q.with_entities(func.coalesce(func.sum(TrafficEvent.byte_count), 0)).scalar() or 0)
            prev_threats = prev_q.filter(TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY"))).filter(
                TrafficEvent.decision.notin_(("NORMAL_TRAFFIC", "BENIGN_ANOMALY", "INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE"))
            ).count()
            curr_bytes = sum(int(e.get("byte_count") or 0) for e in events)
            curr_threats = sum(cnt for k, cnt in bucket_counts.items() if k in THREAT_ONLY_BUCKETS)
            prev_comparison = {
                "comparison_available": True,
                "reason": "Computed against the immediately preceding window of equal duration.",
                "prior_period_start": serialize_utc(prior_start, include_ms=True),
                "prior_period_end": serialize_utc(prior_end, include_ms=True),
                "prior_total_events": prev_count,
                "prior_total_bytes": prev_bytes,
                "prior_threat_events": prev_threats,
                "event_delta_pct": round((total_events - prev_count) * 100.0 / prev_count, 2),
                "byte_delta_pct": round((curr_bytes - prev_bytes) * 100.0 / prev_bytes, 2) if prev_bytes > 0 else None,
                "threat_delta_pct": round((curr_threats - prev_threats) * 100.0 / prev_threats, 2) if prev_threats > 0 else None,
            }

    monitoring_duration_s = _compute_monitoring_duration(sessions, events, now)
    interfaces = sorted({
        s["interface_name"]
        for s in sessions
        if s.get("interface_name")
    } | {
        f["iface"]
        for f in flows
        if f.get("iface")
    })
    provenance_counts = dict(Counter(e["data_source"] for e in events))
    model_versions = dict(Counter(e["model_version"] for e in events))

    report_id = f"INT-{now.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"

    return {
        "report_id": report_id,
        "report_type": report_type,
        "report_style": style,
        "generated_at": serialize_utc(now, include_ms=True),
        "generated_at_display": format_display(now, tz_name=tz_name),
        "display_timezone": tz_name,
        "period_start": serialize_utc(period_start, include_ms=True),
        "period_end": serialize_utc(period_end, include_ms=True),
        "period_start_display": format_display(period_start, tz_name=tz_name),
        "period_end_display": format_display(period_end, tz_name=tz_name),
        "monitoring_duration_seconds": monitoring_duration_s,
        "data_source_filter": ds_filter,
        "session_scope": {
            "requested": session_id or "all",
            "resolved_session_id": resolved_sid,
            "sessions_included": [s["id"] for s in sessions],
            "session_count": len(sessions),
            "interfaces_monitored": interfaces,
            "data_provenance": provenance_counts,
            "model_versions_observed": model_versions,
        },
        "events": events,
        "flows": flows,
        "sessions": sessions,
        "traffic_stats": traffic_stats,
        "alerts": alerts,
        "incidents": incidents,
        "total_incidents_count": total_incidents_count,
        "evidence_items": evidence_items,
        "signature_alerts": signature_alerts,
        "enrichment_jobs": enrichment_jobs,
        "ioc_inventory": {
            "total_iocs": total_iocs,
            "active_iocs": active_iocs,
            "expired_iocs": expired_iocs,
        },
        "asset_map": asset_map,
        "baselines_summary": baselines_summary,
        "drift_snapshot": drift_info,
        "all_traffic_buckets": ordered_buckets,
        "original_bucket_counts": dict(orig_bucket_counts),
        "severity_counts": {k: int(v) for k, v in severity_counts.items()},
        "previous_period": prev_comparison,
        "ml_model": _safe_ml_status(),
        "system_health": _safe_health(db),
        "threat_intel_status": _safe_ti_status(db),
    }
