"""
Phase 3 & 7 — Multi-Source Evidence Correlation Engine.

Combines original ML outputs, contextual behavioural analysis, Threat Intelligence
evidence (deduplicated by `feed_lineage` to prevent double-counting ThreatFox + URLhaus),
and optional Suricata/Zeek sensor alerts into an explainable enriched decision.

Core principles:
  - Preserves original ML decision & original 5-factor risk score UNCHANGED.
  - Weak IP reputation alone NEVER establishes a specific attack type.
  - Missing intelligence NEVER proves traffic is benign.
  - Expired IOCs NEVER assert active threats.
  - Conflicting sources (e.g., GreyNoise RIOT benign infra vs AbuseIPDB report) remain visible.
  - Does NOT invent fake confidence percentages.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import EnrichedClassification, EventEvidence, SignatureAlert, TrafficEvent

RISK_FORMULA_VERSION = "v2.1-ti-aware"

C2_CATEGORIES = {"botnet_cc", "c2", "command_and_control", "malware_infrastructure", "malware_distribution"}
KNOWN_BENIGN_INFRA = {"known_benign_infrastructure"}
REPUTATION_ONLY_CATS = {"reported_malicious_infrastructure", "previously_reported_abusive_ip", "suspicious_infrastructure", "background_internet_scanner", "internet_background_scanner_malicious"}


def _is_active_evidence(ev: dict[str, Any], now: datetime) -> bool:
    raw = ev.get("raw_normalized") or {}
    if raw.get("expired"):
        return False
    exp = ev.get("expires_at")
    if isinstance(exp, str) and exp.strip():
        try:
            exp_dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt <= now:
                return False
        except ValueError:
            pass
    return True


def correlate_evidence(
    event_data: dict[str, Any],
    evidence_items: list[dict[str, Any]],
    signature_alerts: list[dict[str, Any]] | None = None,
    enrichment_status: str = "COMPLETED",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Pure, deterministic correlation function used both in runtime & 7-experiment eval."""
    now = now_utc or datetime.now(timezone.utc)
    orig_dec = str(event_data.get("decision") or "UNCLASSIFIED_ANOMALY")
    orig_risk = int(event_data.get("risk_score") or 0)
    ctx_cat = str(event_data.get("behaviour_category") or "")
    sigs = list(signature_alerts or [])

    active_hits = [e for e in evidence_items if e.get("hit") and _is_active_evidence(e, now)]

    # Group by independent feed_lineage so ThreatFox + URLhaus + Local abuse.ch count ONCE
    ioc_lineages: set[str] = set()
    c2_lineages: set[str] = set()
    rep_lineages: set[str] = set()
    benign_infra_lineages: set[str] = set()
    mal_sources: list[str] = []
    benign_sources: list[str] = []

    for e in active_hits:
        lin = str(e.get("feed_lineage") or e.get("source") or e.get("provider") or "unknown")
        src = str(e.get("source") or e.get("provider") or lin)
        cat = str(e.get("proposed_category") or "").lower()
        etype = str(e.get("evidence_type") or "")

        if cat in KNOWN_BENIGN_INFRA:
            benign_infra_lineages.add(lin)
            benign_sources.append(src)
        elif etype == "ioc_match":
            ioc_lineages.add(lin)
            mal_sources.append(src)
            if cat in C2_CATEGORIES:
                c2_lineages.add(lin)
        elif cat in REPUTATION_ONLY_CATS or etype == "reputation":
            rep_lineages.add(lin)
            mal_sources.append(src)

    # Separate Suricata (signature) vs Zeek (behavioural/protocol metadata) alerts
    suricata_sigs = [s for s in sigs if str(s.get("sensor", "")).lower() == "suricata"]
    zeek_events = [s for s in sigs if str(s.get("sensor", "")).lower() == "zeek"]
    has_strong_sig = any(str(s.get("severity", "")).upper() in ("HIGH", "CRITICAL") for s in suricata_sigs)

    conflicting = bool(benign_infra_lineages and (ioc_lineages or rep_lineages or suricata_sigs))
    total_indep_mal_lineages = len(ioc_lineages | rep_lineages)

    # Check behavioural corroboration
    is_beacon = ctx_cat in ("POSSIBLE_BEACONING_ACTIVITY", "POSSIBLE_BEACONING", "POSSIBLE_C2_COMMUNICATION")
    is_scan_or_flood = ctx_cat in ("POSSIBLE_SCANNING_ACTIVITY", "POSSIBLE_PORT_SCAN", "POSSIBLE_FLOODING_ACTIVITY", "POSSIBLE_FLOODING", "REPEATED_AUTHENTICATION_CONNECTIONS")
    is_exfil_or_dns = ctx_cat in ("UNUSUAL_OUTBOUND_TRANSFER", "SUSPICIOUS_OUTBOUND_DATA_TRANSFER", "POSSIBLE_DATA_EXFILTRATION", "SUSPICIOUS_DNS_ACTIVITY", "PROTOCOL_ANOMALY")
    has_local_behaviour = is_beacon or is_scan_or_flood or is_exfil_or_dns

    # Decision synthesis (strictly preserving invalid/unavailable/normal rules)
    enriched_decision = orig_dec
    behaviour_out = ctx_cat or None
    strength = "INSUFFICIENT"
    reasons: list[str] = []
    enhanced_risk = orig_risk

    if orig_dec in ("INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE"):
        strength = "INSUFFICIENT"
        reasons.append(f"Preserved {orig_dec}; external TI never fabricates predictions for invalid/unavailable ML states.")
    elif orig_dec == "INSUFFICIENT_DATA":
        if suricata_sigs or ioc_lineages:
            enriched_decision = "SIGNATURE_MATCHED_THREAT" if suricata_sigs else "INTELLIGENCE_CORROBORATED_THREAT"
            strength = "MODERATE"
            reasons.append("Corroborated by external signature/IOC despite short flow metadata.")
        else:
            strength = "INSUFFICIENT"
            reasons.append("Insufficient flow data and no corroborating external signature or IOC.")
    elif conflicting:
        enriched_decision = "SUSPICIOUS_BEHAVIOUR" if has_local_behaviour else "UNCLASSIFIED_ANOMALY"
        strength = "CONFLICTING"
        reasons.append(
            f"Conflicting sources: benign infrastructure ({', '.join(sorted(set(benign_sources)))}) "
            f"vs threat indicators ({', '.join(sorted(set(mal_sources + [s.get('sensor','sensor') for s in suricata_sigs])))})."
        )
        # Keep risk visible but do NOT escalate blindly on conflict
        enhanced_risk = max(orig_risk, 35)
    elif suricata_sigs and (has_strong_sig or orig_dec in ("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK", "SUSPICIOUS_BEHAVIOUR", "UNCLASSIFIED_ANOMALY")):
        enriched_decision = "SIGNATURE_MATCHED_THREAT"
        if ctx_cat in ("UNUSUAL_OUTBOUND_TRANSFER", "SUSPICIOUS_OUTBOUND_DATA_TRANSFER"):
            behaviour_out = "POSSIBLE_DATA_EXFILTRATION"
        strength = "STRONG" if (has_strong_sig and (ioc_lineages or has_local_behaviour or orig_dec == "KNOWN_ATTACK_PREDICTION")) else "MODERATE"
        reasons.append(f"Matched {len(suricata_sigs)} Suricata signature alert(s) correlated on canonical flow tuple/timestamp.")
        enhanced_risk = min(100, max(orig_risk, 68 if has_strong_sig else 55) + (10 if ioc_lineages else 0))
    elif orig_dec in ("KNOWN_ATTACK_PREDICTION", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK"):
        enriched_decision = "KNOWN_ATTACK_PREDICTION"
        if ioc_lineages or suricata_sigs:
            strength = "STRONG"
            reasons.append(f"ML attack prediction corroborated by {len(ioc_lineages)} independent IOC lineage(s).")
            enhanced_risk = min(100, orig_risk + 12)
        elif rep_lineages:
            strength = "MODERATE"
            reasons.append(f"ML attack prediction supported by IP reputation ({len(rep_lineages)} lineage(s)).")
            enhanced_risk = min(100, orig_risk + 6)
        else:
            strength = "MODERATE"
            reasons.append("Retained validated ML known-attack prediction (no active external IOC hit).")
    elif c2_lineages and is_beacon:
        enriched_decision = "INTELLIGENCE_CORROBORATED_THREAT"
        behaviour_out = "POSSIBLE_C2_COMMUNICATION"
        strength = "STRONG"
        reasons.append(
            f"Periodic outbound beaconing behaviour corroborated by {len(c2_lineages)} independent C2/malware IOC lineage(s)."
        )
        enhanced_risk = min(100, max(orig_risk, 78))
    elif ioc_lineages and (has_local_behaviour or orig_dec in ("UNCLASSIFIED_ANOMALY", "SUSPICIOUS_BEHAVIOUR")):
        enriched_decision = "INTELLIGENCE_CORROBORATED_THREAT"
        if ctx_cat in ("UNUSUAL_OUTBOUND_TRANSFER", "SUSPICIOUS_OUTBOUND_DATA_TRANSFER"):
            behaviour_out = "POSSIBLE_DATA_EXFILTRATION"
        strength = "STRONG" if (has_local_behaviour or len(ioc_lineages) >= 2) else "MODERATE"
        reasons.append(
            f"Matched {len(ioc_lineages)} independent active IOC lineage(s) ({', '.join(sorted(set(mal_sources)))})."
        )
        enhanced_risk = min(100, max(orig_risk, 65 if has_local_behaviour else 58))
    elif rep_lineages and has_local_behaviour:
        enriched_decision = "SUSPICIOUS_BEHAVIOUR"
        strength = "MODERATE"
        reasons.append(
            f"Local behavioural pattern ({ctx_cat}) supported by IP reputation ({len(rep_lineages)} lineage(s))."
        )
        enhanced_risk = min(100, max(orig_risk, 50))
    elif rep_lineages and not has_local_behaviour:
        # Weak IP reputation alone NEVER establishes a specific attack type!
        enriched_decision = "UNCLASSIFIED_ANOMALY" if orig_dec != "NORMAL_TRAFFIC" else "SUSPICIOUS_BEHAVIOUR"
        strength = "WEAK"
        reasons.append(
            f"Weak IP reputation evidence only ({', '.join(sorted(set(mal_sources)))}); insufficient alone to assert a specific attack category."
        )
        enhanced_risk = min(100, max(orig_risk, 32))
    elif orig_dec == "BENIGN_ANOMALY":
        enriched_decision = "BENIGN_ANOMALY"
        strength = "MODERATE" if benign_infra_lineages else "LOW"
        reasons.append("Corroborated benign anomaly with no active IOC or signature hits.")
        enhanced_risk = min(24, orig_risk)
    elif orig_dec == "NORMAL_TRAFFIC":
        enriched_decision = "NORMAL_TRAFFIC"
        strength = "MODERATE" if benign_infra_lineages else "INSUFFICIENT"
        reasons.append(
            "Normal ML traffic; missing external threat intelligence does not prove benign status."
            if not benign_infra_lineages
            else "Normal ML traffic matched known benign infrastructure."
        )
    elif zeek_events and has_local_behaviour:
        enriched_decision = "SUSPICIOUS_BEHAVIOUR"
        strength = "MODERATE"
        reasons.append(f"Correlated {len(zeek_events)} Zeek metadata notice(s) with local behaviour ({ctx_cat}).")
        enhanced_risk = min(100, max(orig_risk, 45))
    elif has_local_behaviour:
        enriched_decision = "SUSPICIOUS_BEHAVIOUR"
        strength = "MODERATE" if is_scan_or_flood else "WEAK"
        reasons.append(f"Contextual behavioural rule ({ctx_cat}) without external IOC corroboration.")
    else:
        enriched_decision = "UNCLASSIFIED_ANOMALY"
        strength = "INSUFFICIENT"
        reasons.append("No active external IOC, signature, or behavioural rule provided sufficient evidence; retained for analyst review.")

    # Normalize LOW label if used
    if strength == "LOW":
        strength = "WEAK"

    return {
        "original_ml_decision": orig_dec,
        "original_risk_score": orig_risk,
        "enriched_decision": enriched_decision,
        "behaviour_category": behaviour_out,
        "evidence_strength": strength,
        "enrichment_status": enrichment_status,
        "conflicting_evidence": conflicting,
        "independent_malicious_lineages": total_indep_mal_lineages,
        "benign_infra_lineages": len(benign_infra_lineages),
        "suricata_alert_count": len(suricata_sigs),
        "zeek_event_count": len(zeek_events),
        "explanation": " ".join(reasons),
        "enhanced_risk_score": int(max(0, min(100, enhanced_risk))),
        "risk_formula_version": RISK_FORMULA_VERSION,
    }


def persist_correlation_result(
    db: Session,
    event: TrafficEvent,
    corr: dict[str, Any],
    commit: bool = True,
) -> EnrichedClassification:
    """Persist EnrichedClassification and sync summary columns on TrafficEvent without altering original ML fields."""
    row = db.query(EnrichedClassification).filter(EnrichedClassification.event_id == event.id).first()
    if row is None:
        row = EnrichedClassification(
            event_id=event.id,
            flow_id=event.flow_id,
            original_ml_decision=corr["original_ml_decision"],
            original_risk_score=corr["original_risk_score"],
            enriched_decision=corr["enriched_decision"],
            behaviour_category=corr["behaviour_category"],
            evidence_strength=corr["evidence_strength"],
            enrichment_status=corr["enrichment_status"],
            explanation=corr["explanation"],
            conflicting_evidence=corr["conflicting_evidence"],
            enhanced_risk_score=corr["enhanced_risk_score"],
            risk_formula_version=corr["risk_formula_version"],
        )
        db.add(row)
    else:
        row.enriched_decision = corr["enriched_decision"]
        row.behaviour_category = corr["behaviour_category"]
        row.evidence_strength = corr["evidence_strength"]
        row.enrichment_status = corr["enrichment_status"]
        row.explanation = corr["explanation"]
        row.conflicting_evidence = corr["conflicting_evidence"]
        row.enhanced_risk_score = corr["enhanced_risk_score"]
        row.risk_formula_version = corr["risk_formula_version"]

    # Update summary enrichment columns only (NEVER mutate prediction/decision/attack_type/confidence/risk_score)
    event.enrichment_status = corr["enrichment_status"]
    event.enriched_decision = corr["enriched_decision"]
    event.evidence_strength = corr["evidence_strength"]

    if commit:
        db.commit()
    return row
