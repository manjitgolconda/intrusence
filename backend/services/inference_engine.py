"""
Real-Time Inference Engine — integrates genuine Stage 1 (IsolationForest) and
Stage 2 (RandomForestClassifier) via ModelManager with dynamic risk scoring,
asset criticality lookup, recent attack frequency calculation, and event correlation.

Preserves backward-compatible function names (load_models, models_loaded,
predict_from_features, write_event_to_db) while upgrading to genuine batch inference.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import Alert, Asset, Incident, TrafficEvent
from backend.ml.model_manager import ATTACK_SEVERITY_MAP, model_manager
from backend.services.contextual_analyzer import analyze_contextual_anomaly
from backend.services.correlation_engine import correlate_event
from backend.services.host_baseline import host_baseline_service
from backend.services.risk_engine import calculate_risk_score

logger = logging.getLogger("ainids.inference")


def load_models() -> bool:
    """Load and validate genuine sklearn models + preprocessor from disk."""
    return model_manager.load()


def models_loaded() -> bool:
    return model_manager.loaded


def _lookup_asset_criticality(db: Session | None, dst_ip: str | None, default: float = 3.0) -> float:
    if db is None or not dst_ip:
        return default
    asset = db.query(Asset).filter(Asset.ip_address == dst_ip).first()
    return float(asset.criticality) if asset else default


def _bulk_asset_criticality(db: Session | None, dst_ips: set[str], default: float = 3.0) -> dict[str, float]:
    """Fetch criticality for all destination IPs in a single query (eliminates N+1)."""
    if db is None or not dst_ips:
        return {}
    rows = db.query(Asset.ip_address, Asset.criticality).filter(Asset.ip_address.in_(dst_ips)).all()
    out = {ip: default for ip in dst_ips}
    for ip, crit in rows:
        out[ip] = float(crit)
    return out


GENUINE_SUSPICIOUS_DECISIONS = (
    "KNOWN_ATTACK_PREDICTION",
    "STRONG_SUSPECTED_ATTACK",
    "SUSPECTED_KNOWN_ATTACK",
    "SUSPICIOUS_BEHAVIOUR",
    "INTELLIGENCE_CORROBORATED_THREAT",
    "SIGNATURE_MATCHED_THREAT",
)


def _recent_attack_frequency(db: Session | None, src_ip: str | None, window_seconds: int = 300) -> int:
    if db is None or not src_ip:
        return 0
    since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    return (
        db.query(TrafficEvent)
        .filter(
            TrafficEvent.source_ip == src_ip,
            TrafficEvent.decision.in_(GENUINE_SUSPICIOUS_DECISIONS),
            TrafficEvent.timestamp >= since,
        )
        .count()
    )


def _bulk_recent_attack_frequency(
    db: Session | None,
    src_ips: set[str],
    window_seconds: int = 300,
) -> dict[str, int]:
    """Count recent genuine suspicious events per source IP in a single GROUP BY query (eliminates N+1)."""
    if db is None or not src_ips:
        return {}
    since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    rows = (
        db.query(TrafficEvent.source_ip, func.count(TrafficEvent.id))
        .filter(
            TrafficEvent.source_ip.in_(src_ips),
            TrafficEvent.decision.in_(GENUINE_SUSPICIOUS_DECISIONS),
            TrafficEvent.timestamp >= since,
        )
        .group_by(TrafficEvent.source_ip)
        .all()
    )
    return {ip: int(cnt) for ip, cnt in rows if ip is not None}


def _apply_stage3_and_risk(
    flow_meta: dict[str, Any],
    features: dict[str, Any],
    ml_res: dict[str, Any],
    data_source: str,
    asset_criticality: float,
    attack_frequency: int,
    db: Session | None,
) -> dict[str, Any]:
    """Apply Stage 3 contextual analysis, host baselines, final decision mapping, and risk scoring."""
    src_ip = flow_meta.get("src_ip")
    dst_ip = flow_meta.get("dst_ip")
    dst_port = flow_meta.get("dst_port")
    if dst_port is None:
        dst_port = int(float(features.get("Destination Port", 0) or 0))
    protocol = flow_meta.get("protocol", "TCP")
    decision = ml_res["decision"]
    decision_reason = ml_res.get("decision_reason") or ""
    prediction = ml_res["prediction"]
    attack_type = ml_res.get("attack_type")
    contextual_assessment: dict[str, Any] | None = None
    behaviour_category: str | None = None

    if decision == "INFERENCE_UNAVAILABLE":
        final_dec = ml_res.get("error_code") or "MODEL_UNAVAILABLE"
        return {
            **ml_res,
            "decision": final_dec,
            "decision_reason": decision_reason or final_dec.lower(),
            "contextual_assessment": None,
            "behaviour_category": None,
            "risk_score": 0,
            "risk_components": None,
            "risk_contributions": None,
            "severity": "LOW",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "protocol": protocol,
            "flow_id": flow_meta.get("flow_id"),
            "data_source": data_source,
        }

    total_pkts = int(
        (flow_meta.get("fwd_packets") or 0) + (flow_meta.get("bwd_packets") or 0)
        or (float(features.get("Total Fwd Packets", 0) or 0) + float(features.get("Total Backward Packets", 0) or 0))
    )
    dur_s = float(
        flow_meta.get("duration_s")
        if flow_meta.get("duration_s") is not None
        else float(features.get("Flow Duration", 0) or 0) / 1e6
    )
    total_bytes = float(
        (flow_meta.get("fwd_bytes") or 0) + (flow_meta.get("bwd_bytes") or 0)
        or (float(features.get("Total Length of Fwd Packets", 0) or 0) + float(features.get("Total Length of Bwd Packets", 0) or 0))
    )
    has_syn = float(features.get("SYN Flag Count", 0) or 0) > 0

    if decision == "NORMAL_TRAFFIC":
        if total_pkts <= 1 and dur_s == 0.0 and not has_syn:
            decision = "INSUFFICIENT_DATA"
            decision_reason = "single_packet_zero_duration_non_syn"
        elif data_source == "live" and db is not None:
            host_baseline_service.observe_benign_flow(
                db=db,
                flow_meta=flow_meta,
                benign_probability=float(ml_res.get("benign_probability", 0.0)),
                anomaly_score=float(ml_res.get("anomaly_score", 100.0)),
                analyst_verified=False,
                commit=False,
            )
    elif decision in ("STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK"):
        strong = decision == "STRONG_SUSPECTED_ATTACK"
        decision = "KNOWN_ATTACK_PREDICTION"
        decision_reason = (
            "if_anomaly_and_rf_attack_accepted" if strong else "rf_attack_accepted_above_threshold"
        )
    elif decision == "UNCLASSIFIED_ANOMALY":
        base_eval = host_baseline_service.evaluate_host_deviation(
            db=db,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=int(dst_port),
            protocol=protocol,
            total_bytes=total_bytes,
        )
        ctx = analyze_contextual_anomaly(
            flow_meta=flow_meta,
            features=features,
            ml_result=ml_res,
            baseline_eval=base_eval,
            asset_criticality=asset_criticality,
            record_window=(data_source in ("live", "pcap")),
        )
        contextual_assessment = ctx
        behaviour_category = ctx["behaviour_category"]
        decision_reason = ctx["decision_reason"]

        benign_p = float(ml_res.get("benign_probability", 0.0) or 0.0)
        summed_atk_p = float(
            ml_res.get("summed_attack_probability")
            if ml_res.get("summed_attack_probability") is not None
            else max(0.0, 1.0 - benign_p)
        )

        if behaviour_category in ("BENIGN_ANOMALY", "NORMAL_OUTBOUND_TRANSFER"):
            decision = "BENIGN_ANOMALY"
            prediction = "ANOMALY"
            attack_type = ctx["behaviour_label"]
        elif behaviour_category == "UNKNOWN_ANOMALY":
            decision = "UNCLASSIFIED_ANOMALY"
            prediction = "ANOMALY"
            attack_type = "Unclassified Anomaly"
        elif (
            behaviour_category in ("UNUSUAL_CONNECTION_BEHAVIOUR", "UNUSUAL_OUTBOUND_TRANSFER")
            and ctx.get("evidence_strength") in ("LOW", "WEAK")
            and (
                (behaviour_category == "UNUSUAL_CONNECTION_BEHAVIOUR" and benign_p >= 0.95 and summed_atk_p < 0.05)
                or (behaviour_category == "UNUSUAL_OUTBOUND_TRANSFER" and benign_p >= 0.90 and summed_atk_p < 0.10)
            )
        ):
            # Strong benign RF + low-strength unusual quirk -> review item, NOT SUSPICIOUS_BEHAVIOUR
            decision = "UNCLASSIFIED_ANOMALY"
            prediction = "ANOMALY"
            attack_type = ctx["behaviour_label"]
        else:
            decision = "SUSPICIOUS_BEHAVIOUR"
            prediction = "ANOMALY"
            attack_type = ctx["behaviour_label"]

    is_malicious = prediction == "MALICIOUS"
    attack_severity = ATTACK_SEVERITY_MAP.get(attack_type or "BENIGN", 0) if is_malicious else 0
    threat_conf = float(ml_res.get("highest_attack_probability", ml_res.get("confidence", 0.0))) if is_malicious else 0.0

    # Phase 2–6: Passive Asset Discovery, Adaptive Baseline & Deviation Analysis (non-fatal)
    behaviour_eval: dict[str, Any] | None = None
    behaviour_deviations: list[dict[str, Any]] = []
    if db is not None and data_source in ("live", "pcap"):
        try:
            from backend.services.behaviour import (
                analyze_behaviour_deviations,
                baseline_engine,
                observe_asset_from_flow,
            )

            observe_asset_from_flow(db, flow_meta, data_source=data_source, commit=False)
            asset_base = baseline_engine.get_baseline(db, src_ip, provenance=data_source)
            behaviour_eval = analyze_behaviour_deviations(
                asset_base,
                flow_meta,
                features,
                contextual_assessment=contextual_assessment,
            )
            behaviour_deviations = list(behaviour_eval.get("deviations") or [])
            # Never override strong attack evidence just because host baseline looks normal
            if (is_malicious or decision in ("KNOWN_ATTACK_PREDICTION", "SUSPICIOUS_BEHAVIOUR")) and behaviour_eval.get("corroborated_benign"):
                behaviour_eval["conflicting_behaviour"] = True
            if contextual_assessment is not None:
                contextual_assessment["behaviour_profile"] = {
                    "baseline_status": behaviour_eval["baseline_status"],
                    "baseline_version": behaviour_eval["baseline_version"],
                    "sample_count": behaviour_eval["sample_count"],
                    "max_deviation_magnitude": behaviour_eval["max_deviation_magnitude"],
                    "conflicting_behaviour": behaviour_eval["conflicting_behaviour"],
                }
                contextual_assessment["behaviour_deviations"] = behaviour_deviations
            elif behaviour_deviations or behaviour_eval.get("conflicting_behaviour"):
                contextual_assessment = {
                    "behaviour_category": behaviour_category or ("NORMAL_BEHAVIOUR" if decision == "NORMAL_TRAFFIC" else "UNKNOWN_ANOMALY"),
                    "behaviour_profile": {
                        "baseline_status": behaviour_eval["baseline_status"],
                        "baseline_version": behaviour_eval["baseline_version"],
                        "sample_count": behaviour_eval["sample_count"],
                        "max_deviation_magnitude": behaviour_eval["max_deviation_magnitude"],
                        "conflicting_behaviour": behaviour_eval["conflicting_behaviour"],
                    },
                    "behaviour_deviations": behaviour_deviations,
                }
        except Exception as exc:
            logger.debug("Adaptive behaviour evaluation skipped: %s", exc)

    behaviour_ctx_for_risk = (
        {
            "baseline_status": behaviour_eval["baseline_status"],
            "deviation_count": len(behaviour_deviations),
            "max_deviation_magnitude": behaviour_eval["max_deviation_magnitude"],
            "conflicting_behaviour": behaviour_eval["conflicting_behaviour"],
        }
        if behaviour_eval is not None
        else None
    )

    risk_result = calculate_risk_score(
        attack_severity=attack_severity,
        model_confidence=threat_conf,
        anomaly_score=float(ml_res.get("anomaly_score", 0.0)) / 100.0,
        attack_frequency=attack_frequency if prediction != "BENIGN" else 0,
        asset_criticality=asset_criticality,
        decision=decision,
        evidence_strength=contextual_assessment.get("evidence_strength") if contextual_assessment else None,
        benign_probability=ml_res.get("benign_probability"),
        summed_attack_probability=ml_res.get("summed_attack_probability"),
        behaviour_context=behaviour_ctx_for_risk,
    )

    # Anti-poisoning admission or quarantine AFTER risk score is known (never blocks capture)
    if db is not None and data_source in ("live", "pcap"):
        try:
            from backend.services.behaviour import baseline_engine

            baseline_engine.observe_flow(
                db=db,
                flow_meta=flow_meta,
                features=features,
                data_source=data_source,
                decision=decision,
                benign_probability=ml_res.get("benign_probability"),
                anomaly_score=ml_res.get("anomaly_score"),
                risk_score=risk_result["risk_score"],
                commit=False,
            )
        except Exception as exc:
            logger.debug("Adaptive baseline update skipped: %s", exc)

    return {
        **ml_res,
        "decision": decision,
        "prediction": prediction,
        "attack_type": attack_type,
        "decision_reason": decision_reason,
        "contextual_assessment": contextual_assessment,
        "behaviour_category": behaviour_category,
        "behaviour_deviations": behaviour_deviations,
        "behaviour_conflicting": bool(behaviour_eval.get("conflicting_behaviour")) if behaviour_eval else False,
        "risk_score": int(round(risk_result["risk_score"])),
        "risk_components": risk_result["components_normalized"],
        "risk_contributions": risk_result["contributions"],
        "severity": risk_result["severity"],
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "protocol": protocol,
        "flow_id": flow_meta.get("flow_id"),
        "data_source": data_source,
    }


def predict_from_features(
    features: dict[str, Any],
    data_source: str = "live",
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    asset_criticality: float = 3.0,
    attack_frequency: int = 0,
    db: Session | None = None,
) -> dict[str, Any]:
    """Run full inference pipeline on a single feature dict (does NOT write to DB)."""
    if not model_manager.loaded:
        model_manager.load()

    if db is not None:
        asset_criticality = _lookup_asset_criticality(db, destination_ip, default=asset_criticality)
        attack_frequency = _recent_attack_frequency(db, source_ip)

    ml_res = model_manager.predict_batch([features], include_explanations=True, data_source=data_source)[0]
    meta = {
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "protocol": protocol or "TCP",
    }
    return _apply_stage3_and_risk(meta, features, ml_res, data_source, asset_criticality, attack_frequency, db)


def predict_batch_flows(
    flow_items: list[tuple[dict[str, Any], dict[str, Any]]],
    data_source: str = "live",
    db: Session | None = None,
) -> list[dict[str, Any]]:
    """
    Efficient batch inference for a list of (flow_meta_dict, features_dict) pairs.
    """
    if not flow_items:
        return []
    if not model_manager.loaded:
        model_manager.load()

    feature_list = [feats for _, feats in flow_items]
    ml_results = model_manager.predict_batch(feature_list, include_explanations=True, data_source=data_source)

    # Pre-fetch asset criticalities and recent suspicious event frequencies in 2 bulk queries
    eligible_dst_ips = {
        meta.get("dst_ip")
        for (meta, _), ml_res in zip(flow_items, ml_results)
        if ml_res["decision"] != "INFERENCE_UNAVAILABLE" and meta.get("dst_ip")
    }
    suspicious_src_ips = {
        meta.get("src_ip")
        for (meta, _), ml_res in zip(flow_items, ml_results)
        if ml_res["decision"] != "INFERENCE_UNAVAILABLE"
        and ml_res["prediction"] != "BENIGN"
        and meta.get("src_ip")
    }
    crit_map = _bulk_asset_criticality(db, eligible_dst_ips, default=3.0)
    freq_map = _bulk_recent_attack_frequency(db, suspicious_src_ips)

    enriched: list[dict[str, Any]] = []
    for (meta, feats), ml_res in zip(flow_items, ml_results):
        src_ip = meta.get("src_ip")
        dst_ip = meta.get("dst_ip")
        crit = crit_map.get(dst_ip, 3.0) if dst_ip else 3.0
        freq = freq_map.get(src_ip, 0) if (ml_res["prediction"] != "BENIGN" and src_ip) else 0
        enriched.append(_apply_stage3_and_risk(meta, feats, ml_res, data_source, crit, freq, db))
    return enriched


def write_event_to_db(
    db: Session,
    result: dict[str, Any],
    packet_count: Optional[int] = None,
    byte_count: Optional[int] = None,
    source_port: Optional[int] = None,
    destination_port: Optional[int] = None,
    session_id: Optional[int] = None,
    alert_threshold: int = 25,
    timestamp: datetime | None = None,
    commit: bool = True,
) -> tuple[TrafficEvent, Incident | None, Alert | None]:
    """
    Persist a TrafficEvent and run correlation for suspicious events.
    Returns (event, incident, alert).
    """
    ts = timestamp or datetime.now(timezone.utc)
    event = TrafficEvent(
        timestamp=ts,
        flow_id=result.get("flow_id"),
        source_ip=result.get("source_ip"),
        destination_ip=result.get("destination_ip"),
        source_port=source_port,
        destination_port=destination_port,
        protocol=result.get("protocol", "TCP"),
        packet_count=packet_count,
        byte_count=byte_count,
        prediction=result["prediction"],
        decision=result.get("decision"),
        decision_reason=result.get("decision_reason"),
        attack_type=result.get("attack_type"),
        confidence=result.get("confidence"),
        benign_probability=result.get("benign_probability"),
        highest_attack_class=result.get("highest_attack_class"),
        highest_attack_probability=result.get("highest_attack_probability"),
        anomaly_score=result.get("anomaly_score"),
        if_raw_score=result.get("if_raw_score"),
        if_score_samples=result.get("if_score_samples"),
        rf_probabilities=result.get("rf_top_probabilities"),
        contextual_assessment=result.get("contextual_assessment"),
        behaviour_category=result.get("behaviour_category"),
        inference_latency_ms=result.get("inference_latency_ms"),
        is_anomaly=bool(result.get("is_anomaly", False)),
        risk_score=int(result.get("risk_score", 0)),
        risk_components=result.get("risk_components"),
        explanation=result.get("explanation"),
        severity=result.get("severity", "LOW"),
        data_source=result.get("data_source", "live"),
        model_version=result.get("model_version", "v3.0-cicids2017"),
        session_id=session_id,
    )
    db.add(event)
    db.flush()

    devs = result.get("behaviour_deviations") or []
    if devs:
        try:
            from backend.services.behaviour import persist_deviations

            persist_deviations(
                db,
                event,
                devs,
                conflicting_evidence=bool(result.get("behaviour_conflicting")),
                commit=False,
            )
        except Exception as exc:
            logger.debug("Persisting behaviour deviations skipped: %s", exc)

    incident, alert = correlate_event(db, event, alert_threshold=alert_threshold)

    if commit:
        db.commit()
    return event, incident, alert
