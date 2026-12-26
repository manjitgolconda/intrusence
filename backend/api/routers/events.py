"""
Events and Alerts routers — paginated queries with filters, status updates, and audit logs.
"""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session, joinedload

from backend.db.session import get_db
from backend.db.models import (
    Alert,
    AlertAuditLog,
    AssetBaseline,
    AssetProfile,
    BehaviourDeviation,
    EventEvidence,
    EventReview,
    Incident,
    NetworkFlow,
    SignatureAlert,
    TrafficEvent,
    User,
)
from backend.schemas.events import AlertNoteCreate, AlertStatusUpdate
from backend.services.correlation_engine import DEFAULT_RECOMMENDATIONS, RECOMMENDATIONS_BY_CATEGORY
from backend.services.host_baseline import host_baseline_service
from backend.services.notification_service import (
    broadcast_alert_notification,
    record_alert_notification,
    serialize_alert,
    serialize_notification,
)
from backend.utils.datetime_utils import (
    DEFAULT_DISPLAY_TIMEZONE,
    resolve_time_bounds,
    serialize_utc,
    utc_now,
)
from backend.utils.security import get_current_user, record_audit_log, require_analyst_or_admin

EventFeedbackLabel = Literal[
    "benign",
    "false_positive",
    "suspicious",
    "confirmed_attack",
    "unknown",
    "confirmed_malicious",
    "benign_unusual_activity",
    "requires_investigation",
    "insufficient_evidence",
]


class EventFeedbackRequest(BaseModel):
    label: EventFeedbackLabel
    verified_attack_category: Optional[str] = Field(default=None, max_length=60)
    notes: Optional[str] = Field(default=None, max_length=2000)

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
    destination_ip: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    prediction: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    enriched_decision: Optional[str] = Query(default=None),
    evidence_strength: Optional[str] = Query(default=None),
    enrichment_status: Optional[str] = Query(default=None),
    behaviour_category: Optional[str] = Query(default=None),
    reviewed: Optional[bool] = Query(default=None),
    min_risk: Optional[int] = Query(default=None, ge=0, le=100),
    hours: Optional[int] = Query(default=None, ge=1, le=2160),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
    exclude_benign: bool = Query(default=False),
):
    """Paginated list of traffic events with optional timezone-aware filters."""
    q = db.query(TrafficEvent).order_by(desc(TrafficEvent.timestamp))

    if severity and severity.upper() != "ALL":
        q = q.filter(TrafficEvent.severity == severity.upper())
    if attack_type and attack_type not in ("All Types", "ALL"):
        if attack_type.upper() == "BENIGN":
            q = q.filter(TrafficEvent.prediction == "BENIGN")
        else:
            q = q.filter(TrafficEvent.attack_type == attack_type)
    if data_source and data_source.lower() != "all":
        q = q.filter(TrafficEvent.data_source == data_source.lower())
    if source_ip:
        q = q.filter(TrafficEvent.source_ip.contains(source_ip))
    if destination_ip:
        q = q.filter(TrafficEvent.destination_ip.contains(destination_ip))
    if protocol and protocol.upper() != "ALL":
        q = q.filter(TrafficEvent.protocol == protocol.upper())
    if prediction and prediction.upper() != "ALL":
        q = q.filter(TrafficEvent.prediction == prediction.upper())
    if decision and decision.upper() != "ALL":
        dec_up = decision.upper()
        if dec_up == "KNOWN_ATTACK_PREDICTION":
            q = q.filter(TrafficEvent.decision.in_(("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK")))
        elif dec_up == "INVALID_FEATURES":
            q = q.filter(TrafficEvent.decision.in_(("INVALID_FEATURES", "INFERENCE_UNAVAILABLE")))
        else:
            q = q.filter(TrafficEvent.decision == dec_up)
    if behaviour_category and behaviour_category.upper() != "ALL":
        q = q.filter(TrafficEvent.behaviour_category == behaviour_category.upper())
    if enriched_decision and enriched_decision.upper() != "ALL":
        q = q.filter(TrafficEvent.enriched_decision == enriched_decision.upper())
    if evidence_strength and evidence_strength.upper() != "ALL":
        q = q.filter(TrafficEvent.evidence_strength == evidence_strength.upper())
    if enrichment_status and enrichment_status.upper() != "ALL":
        q = q.filter(TrafficEvent.enrichment_status == enrichment_status.upper())
    if reviewed is True:
        reviewed_ids = db.query(EventReview.event_id).distinct()
        q = q.filter(TrafficEvent.id.in_(reviewed_ids))
    elif reviewed is False:
        reviewed_ids = db.query(EventReview.event_id).distinct()
        q = q.filter(~TrafficEvent.id.in_(reviewed_ids))
    if min_risk is not None:
        q = q.filter(TrafficEvent.risk_score >= min_risk)
    try:
        start_utc, end_utc = resolve_time_bounds(
            time_range=time_range,
            start_date=start_date,
            end_date=end_date,
            hours=hours,
            tz_name=tz,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if start_utc is not None:
        q = q.filter(TrafficEvent.timestamp >= start_utc)
    if end_utc is not None:
        q = q.filter(TrafficEvent.timestamp < end_utc)
    if exclude_benign:
        q = q.filter(TrafficEvent.prediction != "BENIGN")

    total = q.count()
    pages = max(1, -(-total // page_size))  # ceil div
    items = q.offset((page - 1) * page_size).limit(page_size).all()

    event_ids = [e.id for e in items]
    review_map: dict[int, dict] = {}
    if event_ids:
        revs = (
            db.query(EventReview)
            .filter(EventReview.event_id.in_(event_ids))
            .order_by(EventReview.created_at.desc())
            .all()
        )
        for rv in revs:
            if rv.event_id not in review_map:
                review_map[rv.event_id] = {
                    "id": rv.id,
                    "label": rv.label,
                    "verified_attack_category": rv.verified_attack_category,
                    "analyst": rv.analyst,
                    "notes": rv.notes,
                    "created_at": serialize_utc(rv.created_at, include_ms=True),
                }

    return {
        "total": total,
        "page": page,
        "pages": pages,
        "items": [
            {
                "id": e.id,
                "flow_id": e.flow_id,
                "timestamp": serialize_utc(e.timestamp, include_ms=True),
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "source_port": e.source_port,
                "destination_port": e.destination_port,
                "protocol": e.protocol,
                "packet_count": e.packet_count,
                "byte_count": e.byte_count,
                "prediction": e.prediction,
                "decision": e.decision,
                "decision_reason": e.decision_reason,
                "attack_type": e.attack_type,
                "confidence": e.confidence,
                "benign_probability": e.benign_probability,
                "highest_attack_class": e.highest_attack_class,
                "highest_attack_probability": e.highest_attack_probability,
                "summed_attack_probability": (
                    round(max(0.0, 1.0 - float(e.benign_probability)), 5)
                    if e.benign_probability is not None
                    else None
                ),
                "rf_probabilities": e.rf_probabilities,
                "anomaly_score": e.anomaly_score,
                "if_raw_score": e.if_raw_score,
                "if_score_samples": e.if_score_samples,
                "is_anomaly": e.is_anomaly,
                "behaviour_category": e.behaviour_category,
                "contextual_assessment": e.contextual_assessment,
                "enrichment_status": e.enrichment_status or "NOT_REQUESTED",
                "enriched_decision": e.enriched_decision,
                "evidence_strength": e.evidence_strength,
                "risk_score": e.risk_score,
                "risk_components": e.risk_components,
                "explanation": e.explanation,
                "severity": e.severity,
                "data_source": e.data_source,
                "model_version": e.model_version,
                "incident_id": e.incident_id,
                "analyst_review": review_map.get(e.id),
            }
            for e in items
        ],
    }


@events_router.post("/{event_id}/feedback")
def submit_event_feedback(
    event_id: int,
    body: EventFeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Store analyst review for any event without modifying original model predictions."""
    ev = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")

    flow = (
        db.query(NetworkFlow).filter(NetworkFlow.flow_id == ev.flow_id).first()
        if ev.flow_id
        else None
    )

    rev = EventReview(
        event_id=ev.id,
        flow_id=ev.flow_id,
        incident_id=ev.incident_id,
        analyst=current_user.username,
        label=body.label,
        verified_attack_category=body.verified_attack_category,
        notes=body.notes,
        original_prediction=ev.prediction,
        original_decision=ev.decision,
        original_attack_type=ev.attack_type,
        original_confidence=ev.confidence,
        features_snapshot=flow.features_json if flow else None,
        model_version=ev.model_version,
    )
    db.add(rev)

    # Update host baseline strictly when analyst verifies benign / false positive
    if body.label in ("benign", "false_positive", "benign_unusual_activity"):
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

    db.commit()
    db.refresh(rev)
    record_audit_log(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="EVENT_FEEDBACK",
        resource=f"event:{ev.id}",
        details={"label": body.label, "verified_attack_category": body.verified_attack_category},
    )
    return {
        "id": rev.id,
        "event_id": ev.id,
        "flow_id": ev.flow_id,
        "label": rev.label,
        "verified_attack_category": rev.verified_attack_category,
        "analyst": rev.analyst,
        "notes": rev.notes,
        "original_prediction": rev.original_prediction,
        "original_decision": rev.original_decision,
        "original_attack_type": rev.original_attack_type,
        "created_at": serialize_utc(rev.created_at, include_ms=True),
    }


# ── Alerts ────────────────────────────────────────────────────────────────────
alerts_router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


def _compute_alert_summary(base_q) -> dict[str, int]:
    rows = base_q.all()
    counts = {
        "total": len(rows),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "new": 0,
        "unacknowledged": 0,
        "acknowledged": 0,
        "investigating": 0,
        "resolved": 0,
        "false_positive": 0,
    }
    for a in rows:
        sev = (a.severity or "LOW").upper()
        if sev == "CRITICAL":
            counts["critical"] += 1
        elif sev == "HIGH":
            counts["high"] += 1
        elif sev == "MEDIUM":
            counts["medium"] += 1
        else:
            counts["low"] += 1
        st = (a.status or "NEW").upper()
        if st == "NEW":
            counts["new"] += 1
            counts["unacknowledged"] += 1
        elif st == "ACKNOWLEDGED":
            counts["acknowledged"] += 1
        elif st == "INVESTIGATING":
            counts["investigating"] += 1
        elif st == "RESOLVED":
            counts["resolved"] += 1
        elif st == "FALSE_POSITIVE":
            counts["false_positive"] += 1
    return counts


def _apply_alert_scope_filters(
    q,
    *,
    data_source: Optional[str] = None,
    time_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    tz: str = DEFAULT_DISPLAY_TIMEZONE,
):
    joined_event = False
    if data_source and data_source.lower() != "all":
        q = q.join(TrafficEvent, Alert.event_id == TrafficEvent.id).filter(
            TrafficEvent.data_source == data_source.lower()
        )
        joined_event = True
    try:
        start_utc, end_utc = resolve_time_bounds(
            time_range=time_range,
            start_date=start_date,
            end_date=end_date,
            tz_name=tz,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if start_utc is not None:
        q = q.filter(Alert.timestamp >= start_utc)
    if end_utc is not None:
        q = q.filter(Alert.timestamp < end_utc)
    return q, joined_event


@alerts_router.get("/summary")
def get_alerts_summary(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default=None),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """Aggregate alert counts by severity and workflow status within selected scope."""
    q, _ = _apply_alert_scope_filters(
        db.query(Alert),
        data_source=data_source,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        tz=tz,
    )
    return _compute_alert_summary(q)


@alerts_router.get("")
def list_alerts(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    attack_type: Optional[str] = Query(default=None),
    data_source: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    min_risk: Optional[int] = Query(default=None, ge=0, le=100),
    sort_by: str = Query(default="timestamp"),
    sort_dir: str = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    paginated: bool = Query(default=False),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """List alerts with optional filters, sorting, search, and pagination (array by default for backwards compatibility)."""
    scoped_q, _ = _apply_alert_scope_filters(
        db.query(Alert).options(joinedload(Alert.event)),
        data_source=data_source,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        tz=tz,
    )
    summary = _compute_alert_summary(scoped_q) if paginated else None

    q = scoped_q
    if status and status.upper() != "ALL":
        q = q.filter(Alert.status == status.upper())
    if severity and severity.upper() != "ALL":
        q = q.filter(Alert.severity == severity.upper())
    if attack_type and attack_type not in ("All Types", "ALL"):
        q = q.filter(Alert.attack_type == attack_type)
    if min_risk is not None:
        q = q.filter(Alert.risk_score >= min_risk)
    if search and search.strip():
        s = search.strip()
        q = q.filter(
            (Alert.source_ip.contains(s))
            | (Alert.destination_ip.contains(s))
            | (Alert.attack_type.contains(s))
            | (Alert.description.contains(s))
        )

    sort_col_map = {
        "timestamp": Alert.timestamp,
        "risk_score": Alert.risk_score,
        "severity": Alert.severity,
        "status": Alert.status,
        "occurrence_count": Alert.occurrence_count,
        "id": Alert.id,
    }
    col = sort_col_map.get(sort_by, Alert.timestamp)
    q = q.order_by(col.asc() if sort_dir.lower() == "asc" else desc(col))

    if paginated:
        total = q.count()
        pages = max(1, -(-total // page_size))
        alerts = q.offset((page - 1) * page_size).limit(page_size).all()
        return {
            "items": [serialize_alert(a) for a in alerts],
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": pages,
            "summary": summary,
        }

    alerts = q.all()
    return [serialize_alert(a) for a in alerts]


def _build_beginner_explanation(alert: Alert, ev: TrafficEvent | None, evidence_items: list, sig_alerts: list) -> dict[str, str]:
    atk = alert.attack_type or "Unclassified Anomaly"
    sev = (alert.severity or "LOW").upper()
    src = alert.source_ip or "an unknown source"
    dst = alert.destination_ip or "an unknown destination"
    eff_dec = (alert.effective_decision or (ev.enriched_decision if ev else None) or (ev.decision if ev else "") or "").upper()
    confirmed_support = bool(sig_alerts) or any(
        getattr(e, "evidence_type", "") == "ioc_match"
        for e in evidence_items
    )
    if confirmed_support:
        certainty = "Corroborating signature or threat intelligence evidence exists, though analyst verification is still recommended."
    else:
        certainty = "This is a suspected pattern based on model/contextual scoring — it is NOT confirmed malicious without supporting evidence."
    return {
        "what_happened": f"Intrusence observed {atk} activity from {src} toward {dst} ({alert.protocol or 'network'}, risk {alert.risk_score}/100, {alert.occurrence_count or 1} correlated observation(s)).",
        "why_generated": (
            f"Decision '{eff_dec or 'ALERT'}' crossed the active alert threshold with "
            f"anomaly score {(alert.anomaly_score or 0):.1f}/100"
            + (f" and RF benign probability {(ev.benign_probability * 100):.1f}%." if ev and ev.benign_probability is not None else ".")
        ),
        "how_serious": f"Backend severity is {sev} (risk score {alert.risk_score}/100). {certainty}",
        "supporting_evidence": (
            f"{len(evidence_items)} threat intelligence evidence record(s) and {len(sig_alerts)} sensor observation(s) linked to this alert."
            if (evidence_items or sig_alerts)
            else "No external threat intelligence IOC matches or Suricata/Zeek signature alerts are currently linked."
        ),
        "next_steps": (
            "Review the correlated network flow, verify whether the source/destination belongs to authorized services, "
            "check host logs/asset owner context, and acknowledge or update the alert status accordingly."
        ),
    }


@alerts_router.get("/{alert_id}/detail")
def get_alert_detail(
    alert_id: int,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Full 16-section Alert Investigation Drawer payload with explicit evidence availability flags."""
    alert = db.query(Alert).options(joinedload(Alert.event)).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    ev = alert.event
    flow = (
        db.query(NetworkFlow).filter(NetworkFlow.flow_id == ev.flow_id).first()
        if (ev and ev.flow_id)
        else None
    )
    incident = (
        db.query(Incident).filter(Incident.id == alert.incident_id).first()
        if alert.incident_id
        else None
    )
    related_events = []
    if incident is not None:
        rel_rows = (
            db.query(TrafficEvent)
            .filter(TrafficEvent.incident_id == incident.id)
            .order_by(desc(TrafficEvent.timestamp))
            .limit(15)
            .all()
        )
        related_events = [
            {
                "id": r.id,
                "flow_id": r.flow_id,
                "timestamp": serialize_utc(r.timestamp, include_ms=True),
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "protocol": r.protocol,
                "decision": r.enriched_decision or r.decision,
                "risk_score": r.risk_score,
                "severity": r.severity,
            }
            for r in rel_rows
        ]

    # Threat Intelligence & Sensor Evidence
    evidence_rows = (
        db.query(EventEvidence)
        .filter(EventEvidence.event_id == ev.id)
        .order_by(desc(EventEvidence.retrieved_at))
        .all()
        if ev
        else []
    )
    sig_rows = (
        db.query(SignatureAlert)
        .filter(SignatureAlert.event_id == ev.id)
        .order_by(desc(SignatureAlert.timestamp))
        .all()
        if ev
        else []
    )
    suricata_evidence = [
        {
            "id": s.id,
            "sensor": s.sensor,
            "signature_id": s.signature_id,
            "signature_desc": s.signature_desc,
            "category": s.category,
            "severity": s.severity,
            "timestamp": serialize_utc(s.timestamp, include_ms=True),
        }
        for s in sig_rows if (s.sensor or "").lower() == "suricata"
    ]
    zeek_evidence = [
        {
            "id": s.id,
            "sensor": s.sensor,
            "signature_id": s.signature_id,
            "signature_desc": s.signature_desc,
            "category": s.category,
            "severity": s.severity,
            "timestamp": serialize_utc(s.timestamp, include_ms=True),
        }
        for s in sig_rows if (s.sensor or "").lower() == "zeek"
    ]

    # Asset Baseline & Behaviour Deviations
    profile = None
    baseline = None
    deviations = []
    if alert.source_ip:
        prov = (alert.data_source or (ev.data_source if ev else "live") or "live").lower()
        profile = db.query(AssetProfile).filter(AssetProfile.ip_address == alert.source_ip, AssetProfile.provenance == prov).first()
        baseline = db.query(AssetBaseline).filter(AssetBaseline.asset_ip == alert.source_ip, AssetBaseline.provenance == prov).first()
        dev_q = db.query(BehaviourDeviation).filter(BehaviourDeviation.asset_ip == alert.source_ip)
        if ev:
            dev_q = db.query(BehaviourDeviation).filter(
                (BehaviourDeviation.event_id == ev.id) | (BehaviourDeviation.asset_ip == alert.source_ip)
            )
        deviations = dev_q.order_by(desc(BehaviourDeviation.timestamp)).limit(10).all()

    audit_rows = (
        db.query(AlertAuditLog)
        .filter(AlertAuditLog.alert_id == alert.id)
        .order_by(desc(AlertAuditLog.timestamp))
        .all()
    )

    atk = alert.attack_type or "Unclassified Anomaly"
    recs = (incident.recommendations if (incident and incident.recommendations) else None) or RECOMMENDATIONS_BY_CATEGORY.get(atk, DEFAULT_RECOMMENDATIONS)

    return {
        "alert": serialize_alert(alert, ev),
        "network_flow": (
            {
                "flow_id": flow.flow_id,
                "duration_s": flow.duration_s,
                "fwd_packets": flow.fwd_packets,
                "bwd_packets": flow.bwd_packets,
                "fwd_bytes": flow.fwd_bytes,
                "bwd_bytes": flow.bwd_bytes,
                "state": flow.state,
                "termination_reason": flow.termination_reason,
                "iface": flow.iface,
            }
            if flow
            else None
        ),
        "ml_evidence": {
            "available": ev is not None,
            "model_version": ev.model_version if ev else None,
            "prediction": ev.prediction if ev else None,
            "original_decision": ev.decision if ev else None,
            "effective_decision": (ev.enriched_decision or ev.decision) if ev else None,
            "decision_reason": ev.decision_reason if ev else None,
            "anomaly_score": ev.anomaly_score if ev else alert.anomaly_score,
            "if_raw_score": ev.if_raw_score if ev else None,
            "if_score_samples": ev.if_score_samples if ev else None,
            "benign_probability": ev.benign_probability if ev else None,
            "highest_attack_class": ev.highest_attack_class if ev else None,
            "highest_attack_probability": ev.highest_attack_probability if ev else None,
            "rf_probabilities": ev.rf_probabilities if ev else None,
            "inference_latency_ms": ev.inference_latency_ms if ev else None,
        },
        "contextual_assessment": ev.contextual_assessment if ev else None,
        "asset_behaviour": {
            "available": profile is not None or baseline is not None,
            "identity_confidence": profile.identity_confidence if profile else None,
            "mac_address": profile.mac_address if profile else None,
            "network_role": profile.network_role if profile else None,
            "baseline_status": baseline.status if baseline else "INSUFFICIENT_HISTORY",
            "baseline_observations": baseline.observation_count if baseline else 0,
            "drift_score": round(float(baseline.drift_score or 0.0), 3) if baseline else 0.0,
            "deviations": [
                {
                    "id": d.id,
                    "deviation_type": d.deviation_type,
                    "observed_value": d.observed_value,
                    "expected_range": d.expected_range,
                    "deviation_magnitude": d.deviation_magnitude,
                    "baseline_maturity": d.baseline_maturity,
                    "evidence_confidence": d.evidence_confidence,
                    "conflicting_evidence": d.conflicting_evidence,
                    "explanation": d.explanation,
                    "timestamp": serialize_utc(d.timestamp, include_ms=True),
                }
                for d in deviations
            ],
        },
        "threat_intelligence": {
            "enrichment_status": (ev.enrichment_status if ev else alert.enrichment_status) or "NOT_REQUESTED",
            "evidence_strength": ev.evidence_strength if ev else None,
            "items": [
                {
                    "id": e.id,
                    "source": e.source,
                    "evidence_type": e.evidence_type,
                    "indicator": e.indicator_value,
                    "summary": e.proposed_category or e.limitations,
                    "verdict": e.proposed_category,
                    "confidence": e.provider_confidence,
                    "feed_lineage": e.feed_lineage,
                    "created_at": serialize_utc(e.retrieved_at, include_ms=True) if e.retrieved_at else None,
                }
                for e in evidence_rows
            ],
        },
        "sensors": {
            "suricata_available": len(suricata_evidence) > 0,
            "suricata_alerts": suricata_evidence,
            "zeek_available": len(zeek_evidence) > 0,
            "zeek_observations": zeek_evidence,
        },
        "risk_breakdown": {
            "risk_score": int(alert.risk_score or 0),
            "severity": (alert.severity or "LOW").upper(),
            "components": alert.risk_components or (ev.risk_components if ev else None),
        },
        "incident": (
            {
                "id": incident.id,
                "title": incident.title,
                "severity": incident.severity,
                "status": incident.status,
                "event_count": incident.event_count,
                "highest_risk_score": incident.highest_risk_score,
            }
            if incident
            else None
        ),
        "related_events": related_events,
        "timeline": [
            {
                "id": l.id,
                "actor": l.actor or (f"user:{l.user_id}" if l.user_id else "system"),
                "old_status": l.old_status,
                "new_status": l.new_status,
                "note": l.note,
                "timestamp": serialize_utc(l.timestamp, include_ms=True),
            }
            for l in audit_rows
        ],
        "recommendations": recs,
        "containment_guidance": [
            "Passive monitoring mode: Intrusence never blocks network traffic automatically.",
            "Validate affected endpoint processes, authentication logs, and firewall telemetry before taking action.",
            "If confirmed malicious, apply analyst-approved containment via endpoint EDR or perimeter firewall controls.",
        ],
        "beginner_summary": _build_beginner_explanation(alert, ev, evidence_rows, sig_rows),
    }


@alerts_router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    body: AlertStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Update alert status (NEW / ACKNOWLEDGED / INVESTIGATING / RESOLVED / FALSE_POSITIVE), audit, and broadcast."""
    alert = db.query(Alert).options(joinedload(Alert.event)).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    old_status = alert.status
    new_status = body.status
    now = utc_now()

    alert.status = new_status
    alert.updated_by = current_user.username
    if new_status == "ACKNOWLEDGED" and alert.acknowledged_at is None:
        alert.acknowledged_at = now
        alert.acknowledged_by = current_user.username
    if new_status in ("RESOLVED", "FALSE_POSITIVE"):
        if alert.acknowledged_at is None:
            alert.acknowledged_at = now
            alert.acknowledged_by = current_user.username
        alert.resolved_at = now
        alert.resolved_by = current_user.username
    if body.note and body.note.strip():
        stamp = serialize_utc(now)
        line = f"[{stamp} | {current_user.username}] {body.note.strip()}"
        alert.notes = f"{alert.notes}\n{line}" if alert.notes else line

    if old_status != new_status or (body.note and body.note.strip()):
        db.add(AlertAuditLog(
            alert_id=alert.id,
            user_id=current_user.id,
            actor=current_user.username,
            old_status=old_status,
            new_status=new_status,
            note=body.note.strip() if body.note else None,
        ))

    notif = record_alert_notification(
        db,
        alert,
        event_type="ALERT_STATUS_CHANGED",
        previous_severity=alert.severity,
        event=alert.event,
        commit=False,
    )
    db.commit()
    db.refresh(alert)
    if notif is not None:
        db.refresh(notif)

    broadcast_alert_notification(
        serialize_alert(alert, alert.event),
        serialize_notification(notif) if notif is not None else None,
    )
    record_audit_log(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="ALERT_STATUS_UPDATE",
        resource=f"alert:{alert.id}",
        details={"old_status": old_status, "new_status": new_status},
    )
    return {
        "id": alert.id,
        "status": alert.status,
        "acknowledged_at": serialize_utc(alert.acknowledged_at, include_ms=True) if alert.acknowledged_at else None,
        "acknowledged_by": alert.acknowledged_by,
        "resolved_at": serialize_utc(alert.resolved_at, include_ms=True) if alert.resolved_at else None,
        "resolved_by": alert.resolved_by,
        "updated_by": alert.updated_by,
        "updated_at": serialize_utc(alert.updated_at, include_ms=True),
    }


@alerts_router.post("/{alert_id}/notes")
def add_alert_note(
    alert_id: int,
    body: AlertNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Append an analyst investigation note to an Alert with audit history."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    now = utc_now()
    note_clean = body.note.strip()
    line = f"[{serialize_utc(now)} | {current_user.username}] {note_clean}"
    alert.notes = f"{alert.notes}\n{line}" if alert.notes else line
    alert.updated_by = current_user.username
    db.add(AlertAuditLog(
        alert_id=alert.id,
        user_id=current_user.id,
        actor=current_user.username,
        old_status=alert.status,
        new_status=alert.status,
        note=note_clean,
    ))
    db.commit()
    db.refresh(alert)
    return {"id": alert.id, "notes": alert.notes, "updated_at": serialize_utc(alert.updated_at, include_ms=True)}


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
            "actor": l.actor,
            "old_status": l.old_status,
            "new_status": l.new_status,
            "note": l.note,
            "timestamp": serialize_utc(l.timestamp, include_ms=True),
        }
        for l in logs
    ]
