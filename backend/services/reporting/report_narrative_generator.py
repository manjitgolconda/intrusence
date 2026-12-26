"""
Report Narrative Generator — orchestrates snapshot construction, security
assessments, recommendation generation, executive summary, style tailoring
(executive | detailed | technical), and automated consistency validation.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.config.branding import DEVELOPERS, get_branding_metadata
from backend.services.reporting.recommendation_engine import build_recommendations_and_action_plan
from backend.services.reporting.report_evidence_builder import build_report_snapshot
from backend.services.reporting.report_summary_engine import (
    build_executive_summary,
    validate_report_consistency,
)
from backend.services.reporting.security_assessment_engine import (
    build_anomaly_assessment,
    build_incident_narratives,
    build_network_activity_summary,
    build_risk_assessment,
    build_threat_assessments,
    build_threat_intelligence_summary,
)
from backend.utils.datetime_utils import DEFAULT_DISPLAY_TIMEZONE


def _build_alert_management_summary(db: Session, snapshot: dict[str, Any]) -> dict[str, Any]:
    """Phase 11 — Report-scoped alert management metrics, SLA averages, and recommendations."""
    alerts = snapshot.get("alerts") or []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    status_counts = {"NEW": 0, "ACKNOWLEDGED": 0, "INVESTIGATING": 0, "RESOLVED": 0, "FALSE_POSITIVE": 0}
    ack_mins: list[float] = []
    res_mins: list[float] = []
    asset_hits: dict[str, int] = {}
    pattern_hits: dict[str, int] = {}
    unresolved_critical = 0

    for a in alerts:
        sev = str(a.get("severity") or "LOW").upper()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        st = str(a.get("status") or "NEW").upper()
        status_counts[st] = status_counts.get(st, 0) + 1
        if sev == "CRITICAL" and st not in ("RESOLVED", "FALSE_POSITIVE"):
            unresolved_critical += 1

        occ = int(a.get("occurrence_count") or 1)
        atk = str(a.get("attack_type") or "Unclassified Anomaly")
        if occ > 1:
            pattern_hits[atk] = pattern_hits.get(atk, 0) + occ
        for ip in (a.get("source_ip"), a.get("destination_ip")):
            if ip:
                asset_hits[str(ip)] = asset_hits.get(str(ip), 0) + 1

        t0 = a.get("first_seen_dt") or a.get("ts_dt")
        t_ack = a.get("acknowledged_dt")
        t_res = a.get("resolved_dt")
        if t0 is not None and t_ack is not None:
            d = (t_ack - t0).total_seconds() / 60.0
            if d >= 0:
                ack_mins.append(d)
        if t0 is not None and t_res is not None:
            d = (t_res - t0).total_seconds() / 60.0
            if d >= 0:
                res_mins.append(d)

    total = len(alerts)
    repeated_patterns = [
        {"category": k, "total_observations": v}
        for k, v in sorted(pattern_hits.items(), key=lambda kv: kv[1], reverse=True)[:8]
    ]
    most_affected_assets = [
        {"ip_address": k, "alert_count": v}
        for k, v in sorted(asset_hits.items(), key=lambda kv: kv[1], reverse=True)[:8]
    ]

    recs: list[str] = []
    if unresolved_critical > 0:
        recs.append(f"Immediately triage {unresolved_critical} unresolved CRITICAL alert(s) with supporting flow and endpoint evidence.")
    if status_counts.get("NEW", 0) > 0:
        recs.append(f"Acknowledge and assign {status_counts['NEW']} NEW unacknowledged alert(s) to reduce mean time to acknowledge.")
    if repeated_patterns:
        recs.append(f"Investigate repeated alert pattern '{repeated_patterns[0]['category']}' ({repeated_patterns[0]['total_observations']} correlated observations).")
    if not recs:
        recs.append("No urgent unresolved alert backlogs observed in the selected reporting scope.")

    return {
        "total_alerts": total,
        "by_severity": sev_counts,
        "by_status": status_counts,
        "new_alerts": status_counts.get("NEW", 0),
        "acknowledged_alerts": status_counts.get("ACKNOWLEDGED", 0),
        "resolved_alerts": status_counts.get("RESOLVED", 0),
        "false_positive_alerts": status_counts.get("FALSE_POSITIVE", 0),
        "unresolved_critical_alerts": unresolved_critical,
        "avg_acknowledgement_minutes": round(sum(ack_mins) / len(ack_mins), 2) if ack_mins else None,
        "avg_resolution_minutes": round(sum(res_mins) / len(res_mins), 2) if res_mins else None,
        "repeated_patterns": repeated_patterns,
        "most_affected_assets": most_affected_assets,
        "supporting_evidence_summary": (
            f"{len(snapshot.get('evidence_items') or [])} TI evidence record(s) and "
            f"{len(snapshot.get('signature_alerts') or [])} sensor observation(s) in scope."
        ),
        "recommendations": recs,
    }


def _build_asset_behaviour_summary(db: Session) -> dict[str, Any]:
    """Phase 9 — Build factual Asset Behaviour & Baseline summary for detailed reports."""
    try:
        from sqlalchemy import desc, func
        from backend.db.models import (
            AssetBaseline,
            AssetProfile,
            BaselineQuarantine,
            BehaviourDeviation,
        )

        profiled = db.query(AssetProfile).count()
        mat_rows = db.query(AssetBaseline.status, func.count(AssetBaseline.id)).group_by(AssetBaseline.status).all()
        mat_dist = {str(st): int(cnt) for st, cnt in mat_rows}
        quar_cnt = db.query(BaselineQuarantine).count()
        dev_total = db.query(BehaviourDeviation).count()
        conflicting_devs = db.query(BehaviourDeviation).filter(BehaviourDeviation.conflicting_evidence.is_(True)).count()
        top_devs = (
            db.query(BehaviourDeviation)
            .order_by(desc(BehaviourDeviation.deviation_magnitude), desc(BehaviourDeviation.timestamp))
            .limit(8)
            .all()
        )
        affected_assets = sorted({d.asset_ip for d in top_devs})
        recommendations = []
        if mat_dist.get("DRIFT_DETECTED", 0) > 0:
            recommendations.append("Review assets in DRIFT_DETECTED state to confirm legitimate workload change vs compromise before approving updated baselines.")
        if quar_cnt > 0:
            recommendations.append(f"Inspect {quar_cnt} quarantined observation(s) blocked from poisoning trusted baselines.")
        if mat_dist.get("ESTABLISHED", 0) == 0:
            recommendations.append("Continue authorized benign monitoring to accumulate >= 20 corroborated observations per host before relying on baseline familiarity.")
        if conflicting_devs > 0:
            recommendations.append("Prioritize manual investigation of events with conflicting behavioural vs threat/ML evidence.")
        if not recommendations:
            recommendations.append("Maintain periodic analyst review of asset baseline drift and identity uncertainty (DHCP/NAT/IPv6 privacy).")

        return {
            "profiled_assets": profiled,
            "maturity_distribution": mat_dist,
            "established_baselines": mat_dist.get("ESTABLISHED", 0),
            "learning_baselines": mat_dist.get("LEARNING", 0),
            "insufficient_history": mat_dist.get("INSUFFICIENT_HISTORY", 0),
            "drift_detected": mat_dist.get("DRIFT_DETECTED", 0),
            "stale_baselines": mat_dist.get("STALE", 0),
            "disabled_baselines": mat_dist.get("DISABLED", 0),
            "quarantined_observations": quar_cnt,
            "total_deviations": dev_total,
            "conflicting_evidence_count": conflicting_devs,
            "affected_assets": affected_assets,
            "significant_deviations": [
                {
                    "asset_ip": d.asset_ip,
                    "deviation_type": d.deviation_type,
                    "observed_value": d.observed_value,
                    "expected_range": d.expected_range,
                    "deviation_magnitude": d.deviation_magnitude,
                    "sample_count": d.sample_count,
                    "baseline_maturity": d.baseline_maturity,
                    "evidence_confidence": d.evidence_confidence,
                    "conflicting_evidence": d.conflicting_evidence,
                    "explanation": d.explanation,
                }
                for d in top_devs
            ],
            "recommendations": recommendations,
            "limitations": (
                "Behavioural deviations never confirm cyberattacks on their own. "
                "Assets with INSUFFICIENT_HISTORY, LEARNING, STALE, or DISABLED baselines are treated as uncertain."
            ),
        }
    except Exception:
        return {
            "profiled_assets": 0,
            "maturity_distribution": {},
            "established_baselines": 0,
            "quarantined_observations": 0,
            "total_deviations": 0,
            "conflicting_evidence_count": 0,
            "affected_assets": [],
            "significant_deviations": [],
            "recommendations": [],
            "limitations": "Asset behaviour tables unavailable for this report snapshot.",
        }


def build_intelligent_report(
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
    """Generate a single validated, style-aware intelligent security report."""
    snapshot = build_report_snapshot(
        db=db,
        report_type=report_type,
        report_style=report_style,
        data_source=data_source,
        session_id=session_id,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        tz_name=tz_name,
        incident_ids=incident_ids,
        now_override=now_override,
    )

    network_activity = build_network_activity_summary(snapshot)
    threat_assessments = build_threat_assessments(snapshot)
    anomaly_assessment = build_anomaly_assessment(snapshot)
    ti_summary = build_threat_intelligence_summary(snapshot)
    risk_assessment = build_risk_assessment(snapshot, threat_assessments, ti_summary)
    incident_narratives = build_incident_narratives(snapshot)

    recommendations, action_plan = build_recommendations_and_action_plan(
        snapshot=snapshot,
        network_activity=network_activity,
        threat_assessments=threat_assessments,
        anomaly_assessment=anomaly_assessment,
        ti_summary=ti_summary,
        risk_assessment=risk_assessment,
    )

    executive_summary = build_executive_summary(
        snapshot=snapshot,
        network_activity=network_activity,
        threat_assessments=threat_assessments,
        anomaly_assessment=anomaly_assessment,
        ti_summary=ti_summary,
        risk_assessment=risk_assessment,
        recommendations=recommendations,
    )

    buckets = {b["key"]: b["count"] for b in snapshot["all_traffic_buckets"]}
    total_events = len(snapshot["events"])
    benign_events = sum(1 for e in snapshot["events"] if e["prediction"] == "BENIGN")
    malicious_events = sum(1 for e in snapshot["events"] if e["prediction"] == "MALICIOUS")
    anomaly_events = sum(1 for e in snapshot["events"] if e["prediction"] == "ANOMALY")

    # Preserve legacy top-level keys for 100% backward compatibility
    threat_distribution = [
        {"attack_type": ta["category"], "count": ta["event_count"]}
        for ta in threat_assessments
    ]
    top_incidents = [
        {
            "id": i["id"],
            "title": i["title"],
            "attack_type": i["attack_type"],
            "severity": i["severity"],
            "highest_risk_score": i["highest_risk_score"],
            "status": i["status"],
            "event_count": i["event_count"],
            "primary_source_ip": i["primary_source_ip"],
            "target_ip": i["target_ip"],
            "data_source": i["data_source"],
        }
        for i in snapshot["incidents"]
    ]

    ml_status = snapshot["ml_model"]
    report: dict[str, Any] = {
        "report_id": snapshot["report_id"],
        "report_type": snapshot["report_type"],
        "report_style": snapshot["report_style"],
        "powered_by": list(DEVELOPERS),
        "branding": get_branding_metadata(),
        "generated_at": snapshot["generated_at"],
        "generated_at_display": snapshot["generated_at_display"],
        "display_timezone": snapshot["display_timezone"],
        "period_start": snapshot["period_start"],
        "period_end": snapshot["period_end"],
        "period_start_display": snapshot["period_start_display"],
        "period_end_display": snapshot["period_end_display"],
        "data_source_filter": snapshot["data_source_filter"],
        "session_scope": snapshot["session_scope"],
        "summary": {
            "total_events": total_events,
            "benign_events": benign_events,
            "malicious_events": malicious_events,
            "unclassified_anomalies": anomaly_events,
            "effective_normal_traffic": buckets.get("NORMAL_TRAFFIC", 0),
            "effective_benign_anomalies": buckets.get("BENIGN_ANOMALY", 0),
            "effective_unclassified_anomalies": buckets.get("UNCLASSIFIED_ANOMALY", 0),
            "effective_threat_events": sum(b["count"] for b in snapshot["all_traffic_buckets"] if b["is_threat_bucket"]),
            "total_alerts": len(snapshot["alerts"]),
            "total_incidents": snapshot["total_incidents_count"],
        },
        "total_incidents_count": snapshot["total_incidents_count"],
        "all_traffic_buckets": snapshot["all_traffic_buckets"],
        "original_bucket_counts": snapshot["original_bucket_counts"],
        "threat_distribution": threat_distribution,
        "severity_distribution": snapshot["severity_counts"],
        "top_incidents": top_incidents,
        "ml_model": {
            "loaded": ml_status.get("loaded", False),
            "model_version": ml_status.get("model_version", "unavailable"),
            "dataset_type": ml_status.get("dataset_type", "unavailable"),
            "dataset_warning": ml_status.get("dataset_warning"),
            "metrics": ml_status.get("metrics", {}),
        },
        "system_health": snapshot["system_health"],
        "limitations": executive_summary["limitations"],
        # Intelligent Report Sections
        "executive_summary": executive_summary,
        "network_activity": network_activity,
        "threat_assessments": threat_assessments,
        "anomaly_assessment": anomaly_assessment,
        "threat_intelligence_summary": ti_summary,
        "risk_assessment": risk_assessment,
        "incident_narratives": incident_narratives,
        "recommendations": recommendations,
        "action_plan": action_plan,
        "asset_behaviour_summary": _build_asset_behaviour_summary(db),
        "alert_management_summary": _build_alert_management_summary(db, snapshot),
    }

    if snapshot["report_style"] == "technical":
        report["technical_appendix"] = {
            "sessions": [
                {
                    "id": s["id"],
                    "mode": s["mode"],
                    "interface_name": s["interface_name"],
                    "started_at": s["started_at"],
                    "stopped_at": s["stopped_at"],
                    "packets_observed": s["packets_observed"],
                    "flows_analyzed": s["flows_analyzed"],
                    "dropped_packets": s["dropped_packets"],
                }
                for s in snapshot["sessions"]
            ],
            "baselines_summary": snapshot["baselines_summary"],
            "drift_snapshot": snapshot["drift_snapshot"],
            "raw_event_samples": [
                {
                    "event_id": e["id"],
                    "timestamp": e["timestamp"],
                    "flow_id": e["flow_id"],
                    "source_ip": e["source_ip"],
                    "destination_ip": e["destination_ip"],
                    "protocol": e["protocol"],
                    "if_raw_score": e["if_raw_score"],
                    "if_score_samples": e["if_score_samples"],
                    "anomaly_score": e["anomaly_score"],
                    "benign_probability": e["benign_probability"],
                    "highest_attack_class": e["highest_attack_class"],
                    "highest_attack_probability": e["highest_attack_probability"],
                    "behaviour_category": e["behaviour_category"],
                    "evidence_strength": e["evidence_strength"],
                    "effective_bucket": e["effective_bucket"],
                    "risk_score": e["effective_risk_score"],
                    "model_version": e["model_version"],
                }
                for e in sorted(snapshot["events"], key=lambda x: x["effective_risk_score"], reverse=True)[:25]
            ],
        }

    report["validation"] = validate_report_consistency(report)
    return report
