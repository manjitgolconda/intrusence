"""
Analytics Router — live statistical endpoints for the Analytics page.
Supports strict data_source isolation (all | live | pcap | demo | dataset),
capture session scoping (all | latest | <session_id>), and explicit
classification views (effective | original) without join duplication.
"""

from collections import Counter
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.db.models import (
    EnrichedClassification,
    EventReview,
    MonitoringSession,
    TrafficEvent,
)
from backend.db.session import get_db
from backend.utils.datetime_utils import (
    DEFAULT_DISPLAY_TIMEZONE,
    ensure_utc,
    get_zone,
    resolve_time_bounds,
    serialize_utc,
    utc_now,
)
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/analytics", tags=["Analytics"])

NON_THREAT_DECISIONS = ("NORMAL_TRAFFIC", "BENIGN_ANOMALY", "INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE")
BENIGN_REVIEW_LABELS = {"benign", "false_positive", "benign_unusual_activity"}


def resolve_session_id(db: Session, session_id: Optional[str]) -> Optional[int]:
    """Resolve 'all'/None -> None, 'latest' -> latest session with events, or int id."""
    if session_id is None:
        return None
    raw = str(session_id).strip().lower()
    if not raw or raw == "all":
        return None
    if raw == "latest":
        latest_with_events = (
            db.query(func.max(TrafficEvent.session_id))
            .filter(TrafficEvent.session_id.isnot(None))
            .scalar()
        )
        if latest_with_events is not None:
            return int(latest_with_events)
        latest_sess = db.query(func.max(MonitoringSession.id)).scalar()
        return int(latest_sess) if latest_sess is not None else None
    try:
        return int(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid session_id '{session_id}'. Use 'all', 'latest', or integer ID.") from exc


def _apply_source(q, data_source: Optional[str]):
    if data_source and data_source.lower() != "all":
        return q.filter(TrafficEvent.data_source == data_source.lower())
    return q


def _apply_analytics_filters(
    q,
    db: Session,
    data_source: Optional[str] = "all",
    session_id: Optional[str] = None,
    time_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    tz: str = DEFAULT_DISPLAY_TIMEZONE,
):
    q = _apply_source(q, data_source)
    sid = resolve_session_id(db, session_id)
    if sid is not None:
        q = q.filter(TrafficEvent.session_id == sid)
    try:
        start_utc, end_utc = resolve_time_bounds(time_range=time_range, start_date=start_date, end_date=end_date, tz_name=tz)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if start_utc is not None:
        q = q.filter(TrafficEvent.timestamp >= start_utc)
    if end_utc is not None:
        q = q.filter(TrafficEvent.timestamp < end_utc)
    return q


def load_effective_maps(db: Session, event_ids: list[int]) -> tuple[dict[int, EventReview], dict[int, EnrichedClassification]]:
    """Fetch latest review and enriched classification per unique event_id with zero join multiplication."""
    if not event_ids:
        return {}, {}
    review_map: dict[int, EventReview] = {}
    enriched_map: dict[int, EnrichedClassification] = {}
    # Chunk to respect SQLite bind parameter limit (999)
    for start in range(0, len(event_ids), 500):
        chunk = event_ids[start:start + 500]
        revs = (
            db.query(EventReview)
            .filter(EventReview.event_id.in_(chunk))
            .order_by(EventReview.created_at.desc())
            .all()
        )
        for rv in revs:
            if rv.event_id not in review_map:
                review_map[rv.event_id] = rv
        enrs = db.query(EnrichedClassification).filter(EnrichedClassification.event_id.in_(chunk)).all()
        for ec in enrs:
            enriched_map[ec.event_id] = ec
    return review_map, enriched_map


def effective_threat_label(
    event: TrafficEvent,
    latest_review: Optional[EventReview],
    enriched_row: Optional[EnrichedClassification],
    classification_view: str = "effective",
    include_benign_anomalies: bool = False,
) -> Optional[str]:
    """Classify one unique TrafficEvent into a display threat category (or None if non-threat)."""
    view = (classification_view or "effective").lower()
    if view == "original":
        if event.prediction == "BENIGN":
            return None
        if event.decision in ("NORMAL_TRAFFIC", "INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE"):
            return None
        if not include_benign_anomalies and event.decision == "BENIGN_ANOMALY":
            return None
        return event.attack_type or "Unclassified Anomaly"

    # Effective view: honour analyst review -> enrichment -> contextual -> original ML
    if latest_review is not None:
        if latest_review.label in BENIGN_REVIEW_LABELS:
            return None
        if latest_review.label == "confirmed_attack" and latest_review.verified_attack_category:
            return latest_review.verified_attack_category

    if event.decision in ("INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE"):
        return None
    if event.prediction == "BENIGN" and not (
        enriched_row and enriched_row.enriched_decision in ("SIGNATURE_MATCHED_THREAT", "INTELLIGENCE_CORROBORATED_THREAT")
    ):
        return None
    if event.decision == "BENIGN_ANOMALY" and not include_benign_anomalies and not (
        enriched_row and enriched_row.enriched_decision in ("SIGNATURE_MATCHED_THREAT", "INTELLIGENCE_CORROBORATED_THREAT")
    ):
        return None

    if enriched_row is not None:
        ed = enriched_row.enriched_decision
        if ed == "SIGNATURE_MATCHED_THREAT":
            return "Signature Matched Threat"
        if ed == "INTELLIGENCE_CORROBORATED_THREAT":
            if enriched_row.behaviour_category == "POSSIBLE_C2_COMMUNICATION":
                return "Possible C2 Communication"
            return "Intelligence Corroborated Threat"
        if ed == "BENIGN_ANOMALY" and not include_benign_anomalies:
            return None

    return event.attack_type or "Unclassified Anomaly"


def compute_threat_distribution(
    db: Session,
    data_source: Optional[str] = "all",
    session_id: Optional[str] = None,
    time_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    tz: str = DEFAULT_DISPLAY_TIMEZONE,
    classification_view: str = "effective",
    include_benign_anomalies: bool = False,
) -> list[dict]:
    """Deduplicated threat category counts (strictly 1 count per unique TrafficEvent.id)."""
    base_q = _apply_analytics_filters(db.query(TrafficEvent), db, data_source, session_id, time_range, start_date, end_date, tz)
    events = base_q.filter(TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY"))).all()
    if not events:
        return []
    rev_map, enr_map = load_effective_maps(db, [e.id for e in events])
    counts: Counter[str] = Counter()
    seen_ids: set[int] = set()
    for e in events:
        if e.id in seen_ids:
            continue
        seen_ids.add(e.id)
        lbl = effective_threat_label(
            e, rev_map.get(e.id), enr_map.get(e.id),
            classification_view=classification_view,
            include_benign_anomalies=include_benign_anomalies,
        )
        if lbl:
            counts[lbl] += 1
    return [{"name": name, "value": cnt} for name, cnt in counts.most_common()]


@router.get("/sessions")
def list_analytics_sessions(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    limit: int = Query(default=25, ge=1, le=100),
):
    """Return recent capture sessions with per-session event & unclassified counts."""
    sessions = db.query(MonitoringSession).order_by(desc(MonitoringSession.id)).limit(limit).all()
    sids = [s.id for s in sessions]
    total_map: dict[int, int] = {}
    unclass_map: dict[int, int] = {}
    susp_map: dict[int, int] = {}
    if sids:
        for sid, cnt in db.query(TrafficEvent.session_id, func.count(TrafficEvent.id)).filter(TrafficEvent.session_id.in_(sids)).group_by(TrafficEvent.session_id).all():
            total_map[int(sid)] = int(cnt)
        for sid, cnt in (
            db.query(TrafficEvent.session_id, func.count(TrafficEvent.id))
            .filter(TrafficEvent.session_id.in_(sids), TrafficEvent.decision == "UNCLASSIFIED_ANOMALY")
            .group_by(TrafficEvent.session_id)
            .all()
        ):
            unclass_map[int(sid)] = int(cnt)
        for sid, cnt in (
            db.query(TrafficEvent.session_id, func.count(TrafficEvent.id))
            .filter(
                TrafficEvent.session_id.in_(sids),
                TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY")),
                TrafficEvent.decision.notin_(NON_THREAT_DECISIONS),
            )
            .group_by(TrafficEvent.session_id)
            .all()
        ):
            susp_map[int(sid)] = int(cnt)
    return {
        "latest_session_id": resolve_session_id(db, "latest"),
        "sessions": [
            {
                "id": s.id,
                "interface_name": s.interface_name,
                "mode": s.mode,
                "started_at": serialize_utc(s.started_at, include_ms=True),
                "stopped_at": serialize_utc(s.stopped_at, include_ms=True),
                "event_count": total_map.get(s.id, 0),
                "suspicious_count": susp_map.get(s.id, 0),
                "unclassified_count": unclass_map.get(s.id, 0),
            }
            for s in sessions
        ],
    }


@router.get("/stage-breakdown")
def stage_breakdown(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="latest"),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    """Exact 12-step stage-by-stage detection funnel with explicit denominators."""
    resolved_sid = resolve_session_id(db, session_id)
    events = _apply_analytics_filters(db.query(TrafficEvent), db, data_source, session_id, time_range, start_date, end_date, tz).all()
    total = len(events)
    if total == 0:
        return {
            "session_id": resolved_sid,
            "data_source": data_source or "all",
            "total_eligible_flows": 0,
            "funnel": {},
            "rates": {},
            "by_model_version": {},
            "by_data_source": {},
        }

    rev_map, enr_map = load_effective_maps(db, [e.id for e in events])

    if_normal = 0
    if_anom = 0
    rf_benign = 0
    rf_attack = 0
    accepted_rf_attack = 0
    rejected_rf_candidate = 0
    disagreement = 0
    ctx_rule_matched = 0
    benign_anom_corr = 0
    ti_enriched = 0
    final_unclassified = 0

    for e in events:
        is_if_anom = bool(e.is_anomaly)
        if is_if_anom:
            if_anom += 1
        else:
            if_normal += 1

        is_rf_atk = e.prediction == "MALICIOUS" or e.decision in ("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK")
        if is_rf_atk:
            rf_attack += 1
            accepted_rf_attack += 1
        else:
            rf_benign += 1
            if e.decision_reason == "rf_attack_below_confidence_threshold":
                rejected_rf_candidate += 1

        if is_if_anom and not is_rf_atk:
            disagreement += 1

        if e.behaviour_category and e.behaviour_category not in ("UNKNOWN_ANOMALY",):
            ctx_rule_matched += 1
        if e.decision == "BENIGN_ANOMALY":
            benign_anom_corr += 1

        enr = enr_map.get(e.id)
        if enr is not None and enr.enrichment_status in ("COMPLETED", "PARTIAL"):
            ti_enriched += 1

        lbl = effective_threat_label(e, rev_map.get(e.id), enr, classification_view="effective", include_benign_anomalies=False)
        if lbl == "Unclassified Anomaly":
            final_unclassified += 1

    return {
        "session_id": resolved_sid,
        "data_source": data_source or "all",
        "total_eligible_flows": total,
        "funnel": {
            "total_completed_eligible_flows": total,
            "if_normal_predictions": if_normal,
            "if_anomaly_predictions": if_anom,
            "rf_benign_predictions": rf_benign,
            "rf_attack_predictions": rf_attack,
            "accepted_rf_attack_classifications": accepted_rf_attack,
            "rejected_rf_attack_candidates": rejected_rf_candidate,
            "if_rf_disagreement_cases": disagreement,
            "contextual_rule_matches": ctx_rule_matched,
            "corroborated_benign_anomalies": benign_anom_corr,
            "intelligence_enriched_events": ti_enriched,
            "final_unclassified_anomalies": final_unclassified,
        },
        "rates": {
            "if_anomaly_rate_pct": round(if_anom * 100.0 / total, 2),
            "rf_attack_rate_pct": round(rf_attack * 100.0 / total, 2),
            "model_disagreement_rate_pct": round(disagreement * 100.0 / total, 2),
            "contextual_coverage_of_if_anom_pct": round(ctx_rule_matched * 100.0 / if_anom, 2) if if_anom else 0.0,
            "intelligence_enrichment_coverage_pct": round(ti_enriched * 100.0 / total, 2),
            "final_unknown_anomaly_rate_pct": round(final_unclassified * 100.0 / total, 2),
        },
        "by_model_version": dict(Counter(e.model_version or "unknown" for e in events)),
        "by_data_source": dict(Counter(e.data_source or "unknown" for e in events)),
    }


ALL_TRAFFIC_BUCKETS: tuple[tuple[str, str], ...] = (
    ("NORMAL_TRAFFIC", "Normal Traffic"),
    ("BENIGN_ANOMALY", "Benign Anomaly (Corroborated)"),
    ("UNUSUAL_ACTIVITY", "Unusual Activity (Review)"),
    ("SUSPICIOUS_BEHAVIOUR", "Suspicious Behaviour"),
    ("KNOWN_ATTACK_PREDICTION", "Known Attack Prediction"),
    ("INTELLIGENCE_CORROBORATED_THREAT", "Intelligence-Supported Threat"),
    ("SIGNATURE_MATCHED_THREAT", "Signature-Matched Threat"),
    ("UNCLASSIFIED_ANOMALY", "Unclassified Anomaly"),
    ("INSUFFICIENT_DATA", "Insufficient Data"),
)
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
THREAT_ONLY_BUCKETS = {
    "UNUSUAL_ACTIVITY",
    "SUSPICIOUS_BEHAVIOUR",
    "KNOWN_ATTACK_PREDICTION",
    "INTELLIGENCE_CORROBORATED_THREAT",
    "SIGNATURE_MATCHED_THREAT",
    "UNCLASSIFIED_ANOMALY",
}


def classify_event_bucket(
    event: TrafficEvent,
    latest_review: Optional[EventReview],
    enriched_row: Optional[EnrichedClassification],
    classification_view: str = "effective",
) -> str:
    """Return ONE mutually exclusive classification bucket per unique TrafficEvent."""
    view = (classification_view or "effective").lower()
    if view == "original":
        dec = str(event.decision or "")
        if dec in ("INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE"):
            return "INSUFFICIENT_DATA"
        if event.prediction == "BENIGN" or dec == "NORMAL_TRAFFIC":
            return "NORMAL_TRAFFIC"
        if dec == "BENIGN_ANOMALY":
            return "BENIGN_ANOMALY"
        if dec in ("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK") or event.prediction == "MALICIOUS":
            return "KNOWN_ATTACK_PREDICTION"
        if dec == "SUSPICIOUS_BEHAVIOUR":
            return "SUSPICIOUS_BEHAVIOUR"
        if event.behaviour_category in ("UNUSUAL_OUTBOUND_TRANSFER", "UNUSUAL_CONNECTION_BEHAVIOUR"):
            return "UNUSUAL_ACTIVITY"
        return "UNCLASSIFIED_ANOMALY"

    # Effective view: analyst review -> enrichment -> contextual -> original ML
    if latest_review is not None:
        if latest_review.label in BENIGN_REVIEW_LABELS:
            return "BENIGN_ANOMALY"
        if latest_review.label == "confirmed_attack":
            return "KNOWN_ATTACK_PREDICTION"

    if event.decision in ("INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE"):
        return "INSUFFICIENT_DATA"

    if enriched_row is not None:
        ed = enriched_row.enriched_decision
        if ed == "SIGNATURE_MATCHED_THREAT":
            return "SIGNATURE_MATCHED_THREAT"
        if ed == "INTELLIGENCE_CORROBORATED_THREAT":
            return "INTELLIGENCE_CORROBORATED_THREAT"
        if ed == "BENIGN_ANOMALY":
            return "BENIGN_ANOMALY"

    if event.prediction == "BENIGN" or event.decision == "NORMAL_TRAFFIC":
        return "NORMAL_TRAFFIC"
    if event.decision == "BENIGN_ANOMALY":
        return "BENIGN_ANOMALY"
    if event.decision in ("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK") or event.prediction == "MALICIOUS":
        return "KNOWN_ATTACK_PREDICTION"
    if event.decision == "SUSPICIOUS_BEHAVIOUR":
        return "SUSPICIOUS_BEHAVIOUR"
    if event.behaviour_category in ("UNUSUAL_OUTBOUND_TRANSFER", "UNUSUAL_CONNECTION_BEHAVIOUR"):
        return "UNUSUAL_ACTIVITY"
    return "UNCLASSIFIED_ANOMALY"


@router.get("/classification-overview")
def classification_overview(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="latest"),
    time_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
    classification_view: str = Query(default="effective"),
):
    """
    Denominator-accurate overview separating:
      A. All-traffic mutually exclusive distribution (sum == total_eligible_flows)
      B. Threat-only distribution (dual percentages: % of detections & % of all flows)
      C. Original ML vs Latest Effective comparison
      D. Session anomaly & model disagreement metrics
    """
    resolved_sid = resolve_session_id(db, session_id)
    raw_events = _apply_analytics_filters(
        db.query(TrafficEvent), db, data_source, session_id, time_range, start_date, end_date, tz
    ).all()

    # Strictly deduplicate by unique TrafficEvent.id
    seen: set[int] = set()
    events: list[TrafficEvent] = []
    for e in raw_events:
        if e.id not in seen:
            seen.add(e.id)
            events.append(e)

    total = len(events)
    if total == 0:
        return {
            "session_id": resolved_sid,
            "data_source": data_source or "all",
            "classification_view": classification_view,
            "total_eligible_flows": 0,
            "all_traffic_distribution": [
                {"key": k, "label": lbl, "count": 0, "pct_of_all_flows": 0.0}
                for k, lbl in ALL_TRAFFIC_BUCKETS
            ],
            "threat_only_total": 0,
            "threat_only_pct_of_all_flows": 0.0,
            "threat_only_distribution": [],
            "original_vs_effective": [
                {"key": k, "label": lbl, "original_count": 0, "effective_count": 0, "delta": 0}
                for k, lbl in ALL_TRAFFIC_BUCKETS
            ],
            "session_metrics": {
                "if_anomaly_count": 0,
                "if_anomaly_rate_pct": 0.0,
                "rf_benign_count": 0,
                "rf_benign_rate_pct": 0.0,
                "rf_attack_count": 0,
                "rf_attack_rate_pct": 0.0,
                "model_disagreement_count": 0,
                "model_disagreement_rate_pct": 0.0,
                "unknown_anomaly_count": 0,
                "unknown_anomaly_rate_pct": 0.0,
                "benign_anomaly_count": 0,
                "benign_anomaly_rate_pct": 0.0,
            },
        }

    rev_map, enr_map = load_effective_maps(db, [e.id for e in events])
    eff_counts: Counter[str] = Counter()
    orig_counts: Counter[str] = Counter()
    threat_counts: Counter[str] = Counter()
    threat_max_sev: dict[str, str] = {}

    if_anom = 0
    rf_benign = 0
    rf_attack = 0
    disagree = 0

    for e in events:
        rev = rev_map.get(e.id)
        enr = enr_map.get(e.id)
        ob = classify_event_bucket(e, rev, enr, classification_view="original")
        eb = classify_event_bucket(e, rev, enr, classification_view="effective")
        orig_counts[ob] += 1
        eff_counts[eb] += 1

        is_if = bool(e.is_anomaly)
        is_rf_atk = e.prediction == "MALICIOUS" or e.decision in ("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK")
        if is_if:
            if_anom += 1
        if is_rf_atk:
            rf_attack += 1
        else:
            rf_benign += 1
        if is_if and not is_rf_atk:
            disagree += 1

        active_bucket = ob if (classification_view or "effective").lower() == "original" else eb
        if active_bucket in THREAT_ONLY_BUCKETS:
            lbl = effective_threat_label(
                e, rev, enr, classification_view=classification_view, include_benign_anomalies=False
            ) or (e.attack_type or "Unclassified Anomaly")
            threat_counts[lbl] += 1
            cur_sev = (e.severity or "LOW").upper()
            prev_sev = threat_max_sev.get(lbl, "LOW")
            if SEVERITY_RANK.get(cur_sev, 0) > SEVERITY_RANK.get(prev_sev, 0):
                threat_max_sev[lbl] = cur_sev

    active_counts = orig_counts if (classification_view or "effective").lower() == "original" else eff_counts
    threat_total = sum(threat_counts.values())
    unknown_cnt = active_counts.get("UNCLASSIFIED_ANOMALY", 0)
    ben_anom_cnt = active_counts.get("BENIGN_ANOMALY", 0)

    return {
        "session_id": resolved_sid,
        "data_source": data_source or "all",
        "classification_view": (classification_view or "effective").lower(),
        "total_eligible_flows": total,
        "all_traffic_distribution": [
            {
                "key": k,
                "label": lbl,
                "count": active_counts.get(k, 0),
                "pct_of_all_flows": round(active_counts.get(k, 0) * 100.0 / total, 2),
            }
            for k, lbl in ALL_TRAFFIC_BUCKETS
        ],
        "threat_only_total": threat_total,
        "threat_only_pct_of_all_flows": round(threat_total * 100.0 / total, 2),
        "threat_only_distribution": [
            {
                "name": name,
                "count": cnt,
                "pct_of_threats": round(cnt * 100.0 / threat_total, 2) if threat_total else 0.0,
                "pct_of_all_flows": round(cnt * 100.0 / total, 2),
                "max_severity": threat_max_sev.get(name, "LOW"),
            }
            for name, cnt in threat_counts.most_common()
        ],
        "original_vs_effective": [
            {
                "key": k,
                "label": lbl,
                "original_count": orig_counts.get(k, 0),
                "effective_count": eff_counts.get(k, 0),
                "delta": eff_counts.get(k, 0) - orig_counts.get(k, 0),
            }
            for k, lbl in ALL_TRAFFIC_BUCKETS
        ],
        "session_metrics": {
            "if_anomaly_count": if_anom,
            "if_anomaly_rate_pct": round(if_anom * 100.0 / total, 2),
            "rf_benign_count": rf_benign,
            "rf_benign_rate_pct": round(rf_benign * 100.0 / total, 2),
            "rf_attack_count": rf_attack,
            "rf_attack_rate_pct": round(rf_attack * 100.0 / total, 2),
            "model_disagreement_count": disagree,
            "model_disagreement_rate_pct": round(disagree * 100.0 / total, 2),
            "unknown_anomaly_count": unknown_cnt,
            "unknown_anomaly_rate_pct": round(unknown_cnt * 100.0 / total, 2),
            "benign_anomaly_count": ben_anom_cnt,
            "benign_anomaly_rate_pct": round(ben_anom_cnt * 100.0 / total, 2),
        },
    }


@router.get("/threat-distribution")
def threat_distribution(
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


@router.get("/hourly")
def hourly_traffic(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    try:
        zone = get_zone(tz)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now = utc_now()
    current_hour_utc = now.replace(minute=0, second=0, microsecond=0)
    since = current_hour_utc - timedelta(hours=23)

    events = _apply_analytics_filters(
        db.query(TrafficEvent).filter(TrafficEvent.timestamp >= since),
        db, data_source=data_source, session_id=session_id,
    ).all()
    buckets: dict[str, dict] = {}
    for i in range(24):
        bucket_utc = since + timedelta(hours=i)
        bkey = serialize_utc(bucket_utc) or ""
        label = bucket_utc.astimezone(zone).strftime("%H:00")
        buckets[bkey] = {
            "hour": label,
            "timestamp": bkey,
            "benign": 0,
            "malicious": 0,
            "risk": 0,
            "_risk_sum": 0,
            "_risk_n": 0,
        }

    for e in events:
        ts = ensure_utc(e.timestamp, assume_utc_if_naive=True)
        if ts is None:
            continue
        bkey = serialize_utc(ts.replace(minute=0, second=0, microsecond=0)) or ""
        if bkey in buckets:
            if e.prediction == "BENIGN" or e.decision in ("BENIGN_ANOMALY", "INSUFFICIENT_DATA"):
                buckets[bkey]["benign"] += 1
            elif e.prediction in ("MALICIOUS", "ANOMALY"):
                buckets[bkey]["malicious"] += 1
            buckets[bkey]["_risk_sum"] += e.risk_score or 0
            buckets[bkey]["_risk_n"] += 1

    result = []
    for b in buckets.values():
        b["risk"] = round(b["_risk_sum"] / b["_risk_n"], 1) if b["_risk_n"] > 0 else 0
        del b["_risk_sum"], b["_risk_n"]
        result.append(b)
    return result


@router.get("/severity-trend")
def severity_trend(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
    tz: str = Query(default=DEFAULT_DISPLAY_TIMEZONE),
):
    try:
        zone = get_zone(tz)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now = utc_now()
    current_hour_utc = now.replace(minute=0, second=0, microsecond=0)
    since = current_hour_utc - timedelta(hours=7)

    events = _apply_analytics_filters(
        db.query(TrafficEvent).filter(TrafficEvent.timestamp >= since),
        db, data_source=data_source, session_id=session_id,
    ).all()
    buckets: dict[str, dict] = {}
    for i in range(8):
        bucket_utc = since + timedelta(hours=i)
        bkey = serialize_utc(bucket_utc) or ""
        label = bucket_utc.astimezone(zone).strftime("%H:00")
        buckets[bkey] = {"time": label, "timestamp": bkey, "critical": 0, "high": 0, "medium": 0, "low": 0}

    for e in events:
        ts = ensure_utc(e.timestamp, assume_utc_if_naive=True)
        if ts is None:
            continue
        bkey = serialize_utc(ts.replace(minute=0, second=0, microsecond=0)) or ""
        if bkey in buckets:
            sev = (e.severity or "LOW").upper()
            if sev == "CRITICAL":
                buckets[bkey]["critical"] += 1
            elif sev == "HIGH":
                buckets[bkey]["high"] += 1
            elif sev == "MEDIUM":
                buckets[bkey]["medium"] += 1
            else:
                buckets[bkey]["low"] += 1
    return list(buckets.values())


@router.get("/radar")
def radar_coverage(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
    classification_view: str = Query(default="effective"),
):
    rows = compute_threat_distribution(
        db=db,
        data_source=data_source,
        session_id=session_id,
        classification_view=classification_view,
        include_benign_anomalies=False,
    )
    if not rows:
        return []
    CATEGORY_MAP = {
        "DDoS": "DDoS",
        "DoS Hulk": "DoS",
        "DoS GoldenEye": "DoS",
        "DoS Slowloris": "DoS",
        "DoS SlowHTTPTest": "DoS",
        "PortScan": "PortScan",
        "Bot": "Bot",
        "FTP-Patator": "Brute Force",
        "SSH-Patator": "Brute Force",
        "Web Attack-Brute Force": "Web Attack",
        "Web Attack-XSS": "Web Attack",
        "Web Attack-SQL Injection": "Web Attack",
        "Infiltration": "Infiltration",
        "Heartbleed": "Heartbleed",
    }
    merged: dict[str, int] = {}
    for row in rows:
        category = CATEGORY_MAP.get(row["name"], row["name"])
        merged[category] = merged.get(category, 0) + row["value"]
    max_merged = max(merged.values(), default=1)
    return [{"subject": cat, "A": round(cnt / max_merged * 100)} for cat, cnt in sorted(merged.items(), key=lambda x: -x[1])]


@router.get("/summary")
def analytics_summary(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    data_source: Optional[str] = Query(default="all"),
    session_id: Optional[str] = Query(default="all"),
):
    base_q = _apply_analytics_filters(db.query(TrafficEvent), db, data_source=data_source, session_id=session_id)
    total = base_q.count()
    malicious = base_q.filter(
        TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY")),
        TrafficEvent.decision.notin_(NON_THREAT_DECISIONS),
    ).count()
    benign_anom = base_q.filter(TrafficEvent.decision == "BENIGN_ANOMALY").count()
    benign = base_q.filter(TrafficEvent.prediction == "BENIGN").count()
    detection_rate = round(malicious / total * 100, 1) if total > 0 else 0.0

    avg_risk = base_q.with_entities(func.avg(TrafficEvent.risk_score)).filter(
        TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY")),
        TrafficEvent.decision.notin_(NON_THREAT_DECISIONS),
    ).scalar() or 0.0

    return {
        "data_source": data_source or "all",
        "session_id": resolve_session_id(db, session_id),
        "total_events": total,
        "benign": benign,
        "benign_anomalies": benign_anom,
        "malicious": malicious,
        "detection_rate": detection_rate,
        "avg_risk_score": round(float(avg_risk), 1),
    }
