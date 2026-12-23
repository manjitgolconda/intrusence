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

from sqlalchemy.orm import Session

from backend.db.models import Alert, Asset, Incident, TrafficEvent
from backend.ml.model_manager import ATTACK_SEVERITY_MAP, model_manager
from backend.services.correlation_engine import correlate_event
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


def _recent_attack_frequency(db: Session | None, src_ip: str | None, window_seconds: int = 300) -> int:
    if db is None or not src_ip:
        return 0
    since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    return (
        db.query(TrafficEvent)
        .filter(
            TrafficEvent.source_ip == src_ip,
            TrafficEvent.prediction.in_(("MALICIOUS", "ANOMALY")),
            TrafficEvent.timestamp >= since,
        )
        .count()
    )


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
    decision = ml_res["decision"]

    if decision == "INFERENCE_UNAVAILABLE":
        return {
            **ml_res,
            "risk_score": 0,
            "risk_components": None,
            "risk_contributions": None,
            "severity": "LOW",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "data_source": data_source,
        }

    is_malicious = ml_res["prediction"] == "MALICIOUS"
    attack_severity = ATTACK_SEVERITY_MAP.get(ml_res["attack_type"] or "BENIGN", 0)

    risk_result = calculate_risk_score(
        attack_severity=attack_severity,
        model_confidence=ml_res["confidence"] if is_malicious else 0.0,
        anomaly_score=ml_res["anomaly_score"] / 100.0,
        attack_frequency=attack_frequency,
        asset_criticality=asset_criticality,
        decision=decision,
    )

    return {
        **ml_res,
        "risk_score": int(round(risk_result["risk_score"])),
        "risk_components": risk_result["components_normalized"],
        "risk_contributions": risk_result["contributions"],
        "severity": risk_result["severity"],
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "data_source": data_source,
    }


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

    enriched: list[dict[str, Any]] = []
    for (meta, _), ml_res in zip(flow_items, ml_results):
        src_ip = meta.get("src_ip")
        dst_ip = meta.get("dst_ip")
        decision = ml_res["decision"]

        if decision == "INFERENCE_UNAVAILABLE":
            enriched.append({
                **ml_res,
                "risk_score": 0,
                "risk_components": None,
                "risk_contributions": None,
                "severity": "LOW",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "protocol": meta.get("protocol", "TCP"),
                "flow_id": meta.get("flow_id"),
                "data_source": data_source,
            })
            continue

        crit = _lookup_asset_criticality(db, dst_ip, default=3.0)
        freq = _recent_attack_frequency(db, src_ip) if ml_res["prediction"] != "BENIGN" else 0
        is_malicious = ml_res["prediction"] == "MALICIOUS"
        attack_severity = ATTACK_SEVERITY_MAP.get(ml_res["attack_type"] or "BENIGN", 0)

        risk_result = calculate_risk_score(
            attack_severity=attack_severity,
            model_confidence=ml_res["confidence"] if is_malicious else 0.0,
            anomaly_score=ml_res["anomaly_score"] / 100.0,
            attack_frequency=freq,
            asset_criticality=crit,
            decision=decision,
        )

        enriched.append({
            **ml_res,
            "risk_score": int(round(risk_result["risk_score"])),
            "risk_components": risk_result["components_normalized"],
            "risk_contributions": risk_result["contributions"],
            "severity": risk_result["severity"],
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "protocol": meta.get("protocol", "TCP"),
            "flow_id": meta.get("flow_id"),
            "data_source": data_source,
        })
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
        attack_type=result.get("attack_type"),
        confidence=result.get("confidence"),
        anomaly_score=result.get("anomaly_score"),
        if_raw_score=result.get("if_raw_score"),
        rf_probabilities=result.get("rf_top_probabilities"),
        inference_latency_ms=result.get("inference_latency_ms"),
        is_anomaly=bool(result.get("is_anomaly", False)),
        risk_score=int(result.get("risk_score", 0)),
        risk_components=result.get("risk_components"),
        explanation=result.get("explanation"),
        severity=result.get("severity", "LOW"),
        data_source=result.get("data_source", "live"),
        model_version=result.get("model_version", "v2.0"),
        session_id=session_id,
    )
    db.add(event)
    db.flush()

    incident, alert = correlate_event(db, event, alert_threshold=alert_threshold)

    if commit:
        db.commit()
    return event, incident, alert
