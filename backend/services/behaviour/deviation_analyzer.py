"""
Phase 4 — Evidence-Based Behaviour Deviation Analyzer.

Detects 9 structured behavioural deviations relative to an asset's robust baseline:
  1. UNUSUAL_OUTBOUND_VOLUME
  2. UNEXPECTED_DESTINATION_DIVERSITY
  3. UNUSUAL_CONNECTION_FREQUENCY
  4. NEW_SERVICE_OR_PROTOCOL
  5. UNUSUAL_COMMUNICATION_TIMING
  6. ABNORMAL_DNS_BEHAVIOUR
  7. POSSIBLE_SCANNING_BEHAVIOUR
  8. POSSIBLE_BEACONING_BEHAVIOUR
  9. TRAFFIC_DIRECTION_SHIFT

Every deviation includes: observed_value, expected_range, deviation_magnitude,
sample_count, baseline_maturity, evidence_confidence, and human-readable explanation.
A deviation alone NEVER confirms a cyberattack.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import AssetBaseline, BehaviourDeviation, TrafficEvent
from backend.services.behaviour.baseline_engine import _ensure_utc, _extract_flow_metrics, baseline_engine


def _maturity_confidence(status: str, sample_count: int) -> str:
    if status in ("ESTABLISHED", "DRIFT_DETECTED") and sample_count >= 50:
        return "HIGH"
    if status in ("ESTABLISHED", "DRIFT_DETECTED") and sample_count >= 20:
        return "MODERATE"
    if status == "LEARNING":
        return "LOW"
    return "INSUFFICIENT"


def _robust_z(val: float, stats: dict[str, Any], min_scale: float = 1.0) -> tuple[float, str]:
    med = float(stats.get("median") or 0.0)
    mad = float(stats.get("mad") or 0.0)
    iqr = float(stats.get("iqr") or 0.0)
    p95 = float(stats.get("p95") or 0.0)
    scale = max(mad, iqr / 1.349 if iqr > 0 else 0.0, abs(med) * 0.25, min_scale)
    z = abs(val - med) / scale
    hi = max(p95, med + 3.0 * scale)
    lo = max(0.0, med - 3.0 * scale)
    return z, f"{lo:.2f} – {hi:.2f} (med {med:.2f})" if min_scale < 1.0 else f"{lo:.1f} – {hi:.1f} (med {med:.1f})"


def analyze_behaviour_deviations(
    baseline: AssetBaseline | None,
    flow_meta: dict[str, Any],
    features: dict[str, Any] | None = None,
    contextual_assessment: dict[str, Any] | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """
    Evaluate a flow against its AssetBaseline without ever treating a deviation alone
    as a confirmed attack. Explicitly reports INSUFFICIENT_HISTORY / STALE / DISABLED.
    """
    now = _ensure_utc(now_utc)
    if baseline is None:
        return {
            "baseline_status": "INSUFFICIENT_HISTORY",
            "baseline_version": None,
            "sample_count": 0,
            "baseline_evidence": "UNCERTAIN_NO_BASELINE",
            "corroborated_benign": False,
            "deviations": [],
            "max_deviation_magnitude": 0.0,
            "conflicting_behaviour": False,
        }

    maturity = baseline_engine._effective_status(baseline, now)
    n = int(baseline.observation_count or 0)
    conf = _maturity_confidence(maturity, n)

    if maturity in ("INSUFFICIENT_HISTORY", "LEARNING", "STALE", "DISABLED"):
        return {
            "baseline_status": maturity,
            "baseline_version": baseline.version,
            "sample_count": n,
            "baseline_evidence": "UNCERTAIN_NO_BASELINE",
            "corroborated_benign": False,
            "deviations": [],
            "max_deviation_magnitude": 0.0,
            "conflicting_behaviour": False,
        }

    metrics = _extract_flow_metrics(flow_meta, features)
    long_stats = baseline.long_window_stats_json or {}
    devs: list[dict[str, Any]] = []
    proto = str(flow_meta.get("protocol") or "TCP").upper()
    dst_ip = str(flow_meta.get("dst_ip") or "")
    dst_port = int(flow_meta.get("dst_port") if flow_meta.get("dst_port") is not None else 0)
    ctx_cat = str((contextual_assessment or {}).get("behaviour_category") or "")

    def _add(dtype: str, obs: str, exp: str, mag: float, expl: str) -> None:
        devs.append({
            "deviation_type": dtype,
            "observed_value": obs,
            "expected_range": exp,
            "deviation_magnitude": round(float(mag), 3),
            "sample_count": n,
            "baseline_maturity": maturity,
            "evidence_confidence": conf,
            "explanation": expl + " Deviation alone does not confirm a cyberattack.",
        })

    # 1. Unusual outbound volume
    up_st = long_stats.get("upload_bytes") or {}
    if int(up_st.get("n") or 0) >= 10 and metrics["upload_bytes"] > 100_000:
        z, exp = _robust_z(metrics["upload_bytes"], up_st)
        if z >= 4.0:
            _add(
                "UNUSUAL_OUTBOUND_VOLUME",
                f"{metrics['upload_bytes']:,.0f} B",
                exp,
                z,
                f"Outbound flow volume ({metrics['upload_bytes']:,.0f} B) exceeds asset's normal range.",
            )

    # 2. Traffic direction shift (outbound_ratio is bounded in [0.0, 1.0] — use min_scale=0.05)
    or_st = long_stats.get("outbound_ratio") or {}
    if int(or_st.get("n") or 0) >= 10 and (metrics["upload_bytes"] + metrics["download_bytes"]) >= 10_000:
        z_or, exp_or = _robust_z(metrics["outbound_ratio"], or_st, min_scale=0.05)
        if z_or >= 3.5 and abs(metrics["outbound_ratio"] - float(or_st.get("median") or 0.5)) >= 0.45:
            _add(
                "TRAFFIC_DIRECTION_SHIFT",
                f"{metrics['outbound_ratio']:.2f}",
                exp_or,
                z_or,
                "Flow outbound/inbound ratio shifted significantly from this asset's typical direction.",
            )

    # 3. New service or protocol
    common_protos = baseline.common_protocols_json or {}
    common_ports = baseline.common_dst_ports_json or {}
    if proto and common_protos and proto not in common_protos:
        _add(
            "NEW_SERVICE_OR_PROTOCOL",
            f"protocol={proto}",
            f"seen={', '.join(sorted(common_protos.keys()))}",
            2.5,
            f"Asset initiated previously unobserved protocol '{proto}'.",
        )
    elif dst_port and dst_port < 1024 and common_ports and str(dst_port) not in common_ports:
        _add(
            "NEW_SERVICE_OR_PROTOCOL",
            f"port={dst_port}/{proto}",
            f"top={', '.join(list(common_ports.keys())[:5])}",
            2.0,
            f"Asset contacted previously unseen well-known service port {dst_port}/{proto}.",
        )

    # 4. Unusual communication timing (UTC hour never observed in established baseline)
    active_hours = baseline.active_hours_json or {}
    hour_key = str(now.hour)
    if len(active_hours) >= 4 and hour_key not in active_hours:
        _add(
            "UNUSUAL_COMMUNICATION_TIMING",
            f"UTC hour {now.hour:02d}:00",
            f"active UTC hours={','.join(sorted(active_hours.keys(), key=int))}",
            1.8,
            f"Activity occurred at UTC hour {now.hour:02d}:00, outside the asset's observed operating hours.",
        )

    # 5. Unusual connection frequency / destination diversity / DNS (from contextual observations)
    ctx_obs = " ".join(str(x) for x in ((contextual_assessment or {}).get("supporting_observations") or []))
    if ctx_cat == "POSSIBLE_SCANNING_ACTIVITY":
        _add(
            "POSSIBLE_SCANNING_BEHAVIOUR",
            ctx_cat,
            "normal established client traffic",
            4.5,
            f"Contextual analysis flagged scanning-like probe behaviour. {ctx_obs}".strip(),
        )
        _add(
            "UNEXPECTED_DESTINATION_DIVERSITY",
            "elevated distinct targets/ports",
            f"baseline unique_peers={baseline.unique_peers_count}",
            3.5,
            "Connection pattern contacted an unusual spread of destination ports or hosts.",
        )
    elif ctx_cat == "POSSIBLE_BEACONING_ACTIVITY":
        _add(
            "POSSIBLE_BEACONING_BEHAVIOUR",
            ctx_cat,
            "non-periodic interactive timing",
            4.0,
            "Periodic repeated connection intervals deviated from typical interactive timing.",
        )
    elif ctx_cat == "SUSPICIOUS_DNS_ACTIVITY":
        _add(
            "ABNORMAL_DNS_BEHAVIOUR",
            ctx_cat,
            f"baseline dns/5m={(long_stats.get('dns_queries_per_5m') or {}).get('median', 0)}",
            3.8,
            "DNS query activity deviated significantly from the asset's baseline.",
        )
    elif ctx_cat == "POSSIBLE_FLOODING_ACTIVITY":
        _add(
            "UNUSUAL_CONNECTION_FREQUENCY",
            ctx_cat,
            f"baseline conn/5m={(long_stats.get('conn_per_5m') or {}).get('median', 0)}",
            4.2,
            "Burst packet/connection rate exceeded typical established behaviour.",
        )

    max_mag = max((float(d["deviation_magnitude"]) for d in devs), default=0.0)
    corroborated_benign = len(devs) == 0 and maturity == "ESTABLISHED" and (not dst_ip or dst_ip in (baseline.frequent_destinations_json or {}))

    return {
        "baseline_status": maturity,
        "baseline_version": baseline.version,
        "sample_count": n,
        "baseline_evidence": "CONFIRMS_NORMAL" if corroborated_benign else ("CONFIRMS_UNUSUAL" if devs else "UNCERTAIN_NO_BASELINE"),
        "corroborated_benign": corroborated_benign,
        "deviations": devs,
        "max_deviation_magnitude": round(max_mag, 3),
        "conflicting_behaviour": False,
    }


def persist_deviations(
    db: Session,
    event: TrafficEvent,
    deviations: list[dict[str, Any]],
    conflicting_evidence: bool = False,
    commit: bool = False,
) -> int:
    count = 0
    for d in deviations:
        db.add(BehaviourDeviation(
            event_id=event.id,
            flow_id=event.flow_id,
            session_id=event.session_id,
            asset_ip=str(event.source_ip or "unknown"),
            baseline_version=None,
            baseline_maturity=d.get("baseline_maturity", "INSUFFICIENT_HISTORY"),
            deviation_type=d["deviation_type"],
            observed_value=str(d["observed_value"])[:120],
            expected_range=str(d["expected_range"])[:120],
            deviation_magnitude=float(d.get("deviation_magnitude") or 0.0),
            sample_count=int(d.get("sample_count") or 0),
            evidence_confidence=str(d.get("evidence_confidence") or "INSUFFICIENT"),
            explanation=str(d["explanation"]),
            conflicting_evidence=bool(conflicting_evidence),
            data_source=str(event.data_source or "live"),
            timestamp=event.timestamp,
        ))
        count += 1
    if commit and count:
        db.commit()
    return count
