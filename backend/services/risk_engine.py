"""
Dynamic Risk Scoring Engine for Intrusence (0-100 Project Risk Score).

Initial formula:
    Risk = 0.30*Severity + 0.25*ThreatConfidence + 0.20*Anomaly + 0.15*Frequency + 0.10*Criticality

Key safeguards:
- High confidence in a BENIGN prediction NEVER inflates threat risk.
- Unclassified anomalies (abnormal Stage 1 + benign Stage 2) use dedicated scoring
  driven by anomaly score, frequency, and asset criticality.
- Risk bands: 0-24 LOW, 25-49 MEDIUM, 50-74 HIGH, 75-100 CRITICAL (configurable).
"""

from __future__ import annotations

from typing import Any

DEFAULT_WEIGHTS: dict[str, float] = {
    "attack_severity": 0.30,
    "model_confidence": 0.25,
    "anomaly_score": 0.20,
    "attack_frequency": 0.15,
    "asset_criticality": 0.10,
}

SEVERITY_BANDS: list[dict[str, Any]] = [
    {"label": "LOW", "min": 0, "max": 24},
    {"label": "MEDIUM", "min": 25, "max": 49},
    {"label": "HIGH", "min": 50, "max": 74},
    {"label": "CRITICAL", "min": 75, "max": 100},
]

ASSET_CATEGORIES: dict[str, dict[str, Any]] = {
    "general_workstation": {"label": "General Workstation", "criticality": 2.0},
    "personal_device": {"label": "Personal Device", "criticality": 1.5},
    "network_infrastructure": {"label": "Network Infrastructure", "criticality": 4.0},
    "application_server": {"label": "Application Server", "criticality": 3.5},
    "database_server": {"label": "Database Server", "criticality": 4.5},
    "critical_infrastructure": {"label": "Critical Infrastructure", "criticality": 5.0},
}


def normalize(value: float, min_val: float, max_val: float) -> float:
    if max_val == min_val:
        return 0.0
    val = (value - min_val) / (max_val - min_val) * 100.0
    return max(0.0, min(val, 100.0))


def get_severity_band(risk_score: float, bands: list[dict[str, Any]] | None = None) -> str:
    """Map a 0-100 Project Risk Score to its severity band."""
    if bands:
        for b in sorted(bands, key=lambda x: x["min"], reverse=True):
            if risk_score >= b["min"]:
                return str(b["label"]).upper()
    if risk_score >= 75:
        return "CRITICAL"
    if risk_score >= 50:
        return "HIGH"
    if risk_score >= 25:
        return "MEDIUM"
    return "LOW"


def calculate_risk_score(
    attack_severity: float,          # 0-10 based on threat type
    model_confidence: float,         # 0.0-1.0 (ONLY threat confidence; 0 for benign)
    anomaly_score: float,            # 0.0-1.0 (from Stage 1 Isolation Forest, higher = more anomalous)
    attack_frequency: float,         # observed recent security events in window (capped at 100)
    asset_criticality: float,        # 1.0-5.0 from asset inventory
    weights: dict[str, float] | None = None,
    decision: str | None = None,
    bands: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Calculate dynamic Project Risk Score (0-100) and individual contributions.
    """
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update(weights)

    norm_severity = normalize(attack_severity, 0.0, 10.0)
    norm_confidence = normalize(model_confidence, 0.0, 1.0)
    norm_anomaly = normalize(anomaly_score, 0.0, 1.0)
    norm_frequency = normalize(attack_frequency, 0.0, 100.0)
    norm_criticality = normalize(asset_criticality, 1.0, 5.0)

    if decision == "NORMAL_TRAFFIC":
        # Benign + non-anomalous traffic has minimal risk (no threat confidence/severity)
        contributions = {
            "attack_severity": 0.0,
            "model_confidence": 0.0,
            "anomaly_score": round(0.15 * norm_anomaly, 2),
            "attack_frequency": 0.0,
            "asset_criticality": round(0.05 * norm_criticality, 2),
        }
        risk_score = min(20.0, sum(contributions.values()))
    elif decision == "UNCLASSIFIED_ANOMALY":
        # Dedicated handling for Stage 1 anomaly with benign Stage 2 classification
        contributions = {
            "attack_severity": 0.0,
            "model_confidence": 0.0,
            "anomaly_score": round(0.55 * norm_anomaly, 2),
            "attack_frequency": round(0.25 * norm_frequency, 2),
            "asset_criticality": round(0.20 * norm_criticality, 2),
        }
        risk_score = sum(contributions.values())
    else:
        contributions = {
            "attack_severity": round(w["attack_severity"] * norm_severity, 2),
            "model_confidence": round(w["model_confidence"] * norm_confidence, 2),
            "anomaly_score": round(w["anomaly_score"] * norm_anomaly, 2),
            "attack_frequency": round(w["attack_frequency"] * norm_frequency, 2),
            "asset_criticality": round(w["asset_criticality"] * norm_criticality, 2),
        }
        risk_score = sum(contributions.values())

    risk_score = round(max(0.0, min(risk_score, 100.0)), 2)

    return {
        "risk_score": risk_score,
        "severity": get_severity_band(risk_score, bands=bands),
        "components_normalized": {
            "attack_severity": round(norm_severity, 2),
            "model_confidence": round(norm_confidence, 2),
            "anomaly_score": round(norm_anomaly, 2),
            "attack_frequency": round(norm_frequency, 2),
            "asset_criticality": round(norm_criticality, 2),
        },
        "contributions": contributions,
    }
