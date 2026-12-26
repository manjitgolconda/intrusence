"""
Report Summary & Automated Consistency Validation Engine.

Produces dynamic, factual Executive Summary narratives strictly from the
single report snapshot and verifies cross-section mathematical and semantic
integrity before export.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from backend.utils.datetime_utils import serialize_utc, utc_now

NON_PROOF_CAVEAT = (
    "No threats were observed within the monitored scope and timeframe; "
    "this does not prove the network is free of compromise."
)


def _format_duration_human(seconds: float | None) -> str:
    if seconds is None:
        return "unavailable"
    s = int(round(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        m, rem = divmod(s, 60)
        return f"{m}m {rem}s"
    h, rem = divmod(s, 3600)
    m = rem // 60
    return f"{h}h {m}m"


def build_executive_summary(
    snapshot: dict[str, Any],
    network_activity: dict[str, Any],
    threat_assessments: list[dict[str, Any]],
    anomaly_assessment: dict[str, Any],
    ti_summary: dict[str, Any],
    risk_assessment: dict[str, Any],
    recommendations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Section 2 — Comprehensive, data-bound Executive Summary."""
    buckets = {b["key"]: b["count"] for b in snapshot["all_traffic_buckets"]}
    total = len(snapshot["events"])
    normal = buckets.get("NORMAL_TRAFFIC", 0)
    benign_anom = buckets.get("BENIGN_ANOMALY", 0)
    suspicious = buckets.get("SUSPICIOUS_BEHAVIOUR", 0) + buckets.get("UNUSUAL_ACTIVITY", 0)
    known_atk = buckets.get("KNOWN_ATTACK_PREDICTION", 0)
    intel_sig = buckets.get("INTELLIGENCE_CORROBORATED_THREAT", 0) + buckets.get("SIGNATURE_MATCHED_THREAT", 0)
    unclassified = buckets.get("UNCLASSIFIED_ANOMALY", 0)
    insufficient = buckets.get("INSUFFICIENT_DATA", 0)
    threat_total = suspicious + known_atk + intel_sig + unclassified

    scope = snapshot["session_scope"]
    dur_label = _format_duration_human(snapshot.get("monitoring_duration_seconds"))
    ifaces = ", ".join(scope["interfaces_monitored"]) if scope["interfaces_monitored"] else "none recorded"
    prov = ", ".join(f"{k}={v}" for k, v in scope["data_provenance"].items()) if scope["data_provenance"] else "none"
    sess_desc = (
        f"Session #{scope['resolved_session_id']}"
        if scope["resolved_session_id"] is not None
        else f"{scope['session_count']} session(s)"
    )

    overview_paragraph = (
        f"This {snapshot['report_style']} {snapshot['report_type'].replace('_', ' ')} covers "
        f"{snapshot['period_start_display']} to {snapshot['period_end_display']} "
        f"(monitored duration: {dur_label}; scope: {sess_desc}; interfaces: {ifaces}; data provenance: {prov}). "
        f"Intrusence evaluated {total} unique flow event(s): {normal} normal, {benign_anom} corroborated benign "
        f"anomaly(ies), {suspicious} suspicious/unusual behaviour event(s), {known_atk} known attack prediction(s), "
        f"{intel_sig} intelligence/signature-supported threat(s), {unclassified} unclassified anomaly(ies), "
        f"and {insufficient} insufficient-data record(s)."
    )

    if total == 0:
        detection_paragraph = (
            "No traffic events were recorded in the selected scope, so no statistical anomaly rate or "
            "threat distribution could be calculated. " + NON_PROOF_CAVEAT
        )
    else:
        detection_paragraph = (
            f"Stage 1 Isolation Forest flagged {anomaly_assessment['if_anomalies']} of {total} eligible flow(s) "
            f"({anomaly_assessment['if_anomaly_pct']}%) as statistically anomalous, while Stage 2 Random Forest "
            f"predicted {anomaly_assessment['rf_benign_predictions']} benign and {anomaly_assessment['rf_attack_predictions']} "
            f"attack-class flow(s) (model disagreement: {anomaly_assessment['model_disagreement_count']}, "
            f"{anomaly_assessment['model_disagreement_pct']}%). Contextual analysis corroborated {benign_anom} "
            f"anomaly(ies) as benign, leaving {unclassified} unclassified anomaly(ies) for analyst triage."
        )
        if threat_total == 0:
            detection_paragraph += " " + NON_PROOF_CAVEAT

    overall = risk_assessment["overall_security_assessment"]
    risk_paragraph = (
        f"Overall security assessment: {overall}. {risk_assessment['assessment_rationale']} "
        f"A total of {len(recommendations)} prioritized defensive recommendation(s) were generated "
        f"({sum(1 for r in recommendations if r['priority'] == 'P1')} P1, "
        f"{sum(1 for r in recommendations if r['priority'] == 'P2')} P2, "
        f"{sum(1 for r in recommendations if r['priority'] == 'P3')} P3, "
        f"{sum(1 for r in recommendations if r['priority'] == 'P4')} P4)."
    )

    limitations: list[str] = [
        "Passive monitoring only; Intrusence does not perform automated blocking or modify network devices.",
        "Encrypted traffic (TLS/HTTPS/QUIC) is evaluated solely from flow metadata without payload decryption.",
        ti_summary["absence_disclaimer"],
        anomaly_assessment["fpr_note"],
    ]
    if snapshot["ml_model"].get("dataset_warning"):
        limitations.append(str(snapshot["ml_model"]["dataset_warning"]))
    if threat_total == 0:
        limitations.append(NON_PROOF_CAVEAT)
    if network_activity.get("dropped_packets") is not None and network_activity["dropped_packets"] > 0:
        limitations.append(
            f"Capture telemetry recorded {network_activity['dropped_packets']} dropped packet(s), which may omit traffic."
        )
    if snapshot.get("monitoring_duration_seconds") is not None and 0 < snapshot["monitoring_duration_seconds"] < 300:
        limitations.append(
            f"Short monitoring duration ({snapshot['monitoring_duration_seconds']:.0f}s) limits visibility into periodic or slow-rate activity."
        )
    if ti_summary["unconfigured_providers"]:
        limitations.append(
            f"External TI provider(s) not configured: {', '.join(ti_summary['unconfigured_providers'])}."
        )

    major_observations: list[str] = []
    for ta in threat_assessments[:5]:
        major_observations.append(
            f"{ta['category']}: {ta['event_count']} event(s) ({ta['pct_of_all_flows']}% of eligible flows), "
            f"max risk {ta['max_risk_score']}/100."
        )
    if not major_observations and total > 0:
        major_observations.append(
            f"All {total} evaluated flow(s) were classified as normal or corroborated benign anomalies within this window."
        )
    elif not major_observations:
        major_observations.append("No traffic observations were recorded within this reporting scope.")

    unresolved_concerns: list[str] = []
    if unclassified > 0:
        unresolved_concerns.append(f"{unclassified} unclassified anomaly(ies) require analyst triage before closing.")
    if ti_summary["conflicting_evidence_count"] > 0:
        unresolved_concerns.append(f"{ti_summary['conflicting_evidence_count']} event(s) have conflicting multi-source evidence.")
    open_incs = [i for i in snapshot["incidents"] if i["status"] not in ("RESOLVED", "FALSE_POSITIVE")]
    if open_incs:
        unresolved_concerns.append(f"{len(open_incs)} correlated incident(s) remain open or under investigation.")
    if ti_summary["unavailable_providers"]:
        unresolved_concerns.append(f"Threat intelligence provider(s) unavailable: {', '.join(ti_summary['unavailable_providers'])}.")
    if ti_summary["pending_enrichment"] > 0:
        unresolved_concerns.append(f"{ti_summary['pending_enrichment']} enrichment job(s) are still pending completion.")

    return {
        "overall_security_assessment": overall,
        "overview_paragraph": overview_paragraph,
        "detection_significance_paragraph": detection_paragraph,
        "risk_posture_paragraph": risk_paragraph,
        "limitations_paragraph": " ".join(limitations),
        "scope_summary": {
            "reporting_period_start": snapshot["period_start"],
            "reporting_period_end": snapshot["period_end"],
            "monitoring_duration_seconds": snapshot["monitoring_duration_seconds"],
            "monitoring_duration_display": dur_label,
            "sessions_included": scope["sessions_included"],
            "interfaces_monitored": scope["interfaces_monitored"],
            "data_provenance": scope["data_provenance"],
        },
        "key_metrics": {
            "total_eligible_flows": total,
            "normal_traffic": normal,
            "benign_anomalies": benign_anom,
            "suspicious_and_unusual": suspicious,
            "known_attack_predictions": known_atk,
            "intelligence_and_signature_threats": intel_sig,
            "unclassified_anomalies": unclassified,
            "insufficient_data": insufficient,
            "threat_events_total": threat_total,
        },
        "major_observations": major_observations,
        "unresolved_concerns": unresolved_concerns,
        "limitations": limitations,
    }


def validate_report_consistency(report: dict[str, Any]) -> dict[str, Any]:
    """Section 14 — Verify internal counts, denominators, timestamps, and safety rules."""
    issues: list[str] = []
    checks_run = 0
    checks_passed = 0

    def check(condition: bool, msg: str) -> None:
        nonlocal checks_run, checks_passed
        checks_run += 1
        if condition:
            checks_passed += 1
        else:
            issues.append(msg)

    total = int(report["summary"]["total_events"])
    buckets = report.get("all_traffic_buckets") or []
    bucket_sum = sum(int(b["count"]) for b in buckets)
    check(bucket_sum == total, f"All-traffic bucket sum ({bucket_sum}) != summary.total_events ({total}).")

    sev_sum = sum(int(v) for v in (report.get("severity_distribution") or {}).values())
    check(sev_sum == total, f"Severity distribution sum ({sev_sum}) != summary.total_events ({total}).")

    threat_bucket_sum = sum(int(b["count"]) for b in buckets if b.get("is_threat_bucket"))
    threat_assess_sum = sum(int(t["event_count"]) for t in (report.get("threat_assessments") or []))
    check(
        threat_assess_sum == threat_bucket_sum,
        f"Threat assessment sum ({threat_assess_sum}) != threat-only bucket sum ({threat_bucket_sum}).",
    )

    pct_ok = all(0.0 <= float(b["pct_of_all_flows"]) <= 100.0 for b in buckets)
    if total > 0:
        pct_sum = sum(float(b["pct_of_all_flows"]) for b in buckets)
        pct_ok = pct_ok and (99.0 <= pct_sum <= 101.0)
    check(pct_ok, "All-traffic bucket percentages are out of valid bounds or do not sum to ~100%.")

    # Timestamp ordering check
    try:
        ps = datetime.fromisoformat(str(report["period_start"]).replace("Z", "+00:00"))
        pe = datetime.fromisoformat(str(report["period_end"]).replace("Z", "+00:00"))
        check(ps <= pe, f"period_start ({report['period_start']}) > period_end ({report['period_end']}).")
    except Exception as exc:
        check(False, f"Invalid report period ISO timestamp: {exc}")

    # Priority safety check: no P1 solely for weak/unclassified anomalies
    recs = report.get("recommendations") or []
    bad_p1 = [
        r["id"] for r in recs
        if r.get("priority") == "P1"
        and (
            "unclassified" in str(r.get("related_finding") or "").lower()
            or r.get("category") == "ANOMALY_TRIAGE"
        )
    ]
    check(len(bad_p1) == 0, f"Weak/unclassified anomaly wrongly assigned P1: {bad_p1}.")

    # Action plan references & unique recommendation IDs
    rec_ids = [r["id"] for r in recs]
    rec_id_set = set(rec_ids)
    plan = report.get("action_plan") or {}
    plan_ids = [
        item["id"]
        for key in ("immediate_actions", "short_term_improvements", "long_term_improvements")
        for item in (plan.get(key) or [])
    ]
    check(
        len(rec_ids) == len(rec_id_set) and all(pid in rec_id_set for pid in plan_ids),
        "Recommendation IDs must be unique and match action_plan entries.",
    )

    # Zero-threat caveat check
    if threat_bucket_sum == 0:
        combined_text = " ".join([
            str(report.get("executive_summary", {}).get("detection_significance_paragraph", "")),
            str(report.get("executive_summary", {}).get("risk_posture_paragraph", "")),
            " ".join(report.get("limitations") or []),
        ]).lower()
        check(
            "does not prove the network is free of compromise" in combined_text,
            "Zero-threat report missing explicit non-proof caveat.",
        )
    else:
        check(True, "")

    # Incident count consistency
    check(
        int(report["summary"]["total_incidents"]) == int(report.get("total_incidents_count", report["summary"]["total_incidents"])),
        "summary.total_incidents mismatch against total_incidents_count.",
    )

    return {
        "passed": len(issues) == 0,
        "checks_run": checks_run,
        "checks_passed": checks_passed,
        "issues": issues,
        "checked_at": serialize_utc(utc_now(), include_ms=True),
    }
