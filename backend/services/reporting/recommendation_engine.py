"""
Intelligent Recommendation Engine — generates prioritized, passive defensive
recommendations (P1–P4) and a deduplicated Short-/Long-Term Action Plan strictly
grounded in observed findings and telemetry.

Safety rules:
  - Strictly passive & defensive guidance (never auto-blocks, deletes, or edits).
  - Never assigns P1 to weak, unconfirmed, or unclassified anomalies.
  - Emits system health recommendations ONLY when observed telemetry warrants them.
"""

from __future__ import annotations

from typing import Any

PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}

# Passive defensive templates keyed by lowercase substring match
_THREAT_PLAYBOOKS: list[tuple[tuple[str, ...], dict[str, str]]] = [
    (
        ("scan", "portscan"),
        {
            "title": "Review suspected host or service scanning activity",
            "action": (
                "Verify whether the source host is an authorized vulnerability scanner or monitoring tool. "
                "Inspect firewall accept/deny logs for repeated probe patterns and confirm only required "
                "services are exposed on targeted internal assets."
            ),
            "role": "SOC Analyst",
            "benefit": "Reduces reconnaissance blind spots and confirms unintended service exposure.",
            "verification": "All flagged source IPs are documented as authorized scanners or escalated for manual containment review.",
        },
    ),
    (
        ("auth", "patator", "ssh-", "ftp-"),
        {
            "title": "Audit authentication logs for repeated login attempts",
            "action": (
                "Review SSH, FTP, or directory service authentication logs on affected destination hosts "
                "for repeated failures or brute-force patterns. Verify MFA, account lockout policies, "
                "and key-based authentication are enforced."
            ),
            "role": "System Administrator",
            "benefit": "Detects credential-guessing attempts early and hardens exposed login surfaces.",
            "verification": "Authentication logs reviewed and affected services confirmed to enforce strong authentication controls.",
        },
    ),
    (
        ("flood", "ddos", "dos "),
        {
            "title": "Assess traffic burst and service availability impact",
            "action": (
                "Correlate peak flow windows with server CPU, socket counts, and upstream link utilization. "
                "Confirm whether traffic originated from legitimate bulk transfers/updates or potential "
                "availability pressure."
            ),
            "role": "Network Engineer",
            "benefit": "Distinguishes capacity spikes from denial-of-service pressure without disrupting services.",
            "verification": "Target host availability metrics and peak-window traffic ownership are documented.",
        },
    ),
    (
        ("c2", "beacon", "bot"),
        {
            "title": "Investigate potential periodic command-and-control communication",
            "action": (
                "Identify the initiating process and user context on the internal host, review destination "
                "domain/IP ownership, and inspect DNS/proxy logs for sustained periodic callbacks."
            ),
            "role": "SOC Analyst",
            "benefit": "Validates whether repeated outbound connections belong to legitimate telemetry or unwanted software.",
            "verification": "Initiating application and destination legitimacy are confirmed and recorded in the incident ticket.",
        },
    ),
    (
        ("exfiltration", "outbound"),
        {
            "title": "Verify authorization of asymmetric outbound data transfers",
            "action": (
                "Confirm whether the destination belongs to an approved cloud storage, backup, or collaboration "
                "service and verify the owning host/application before classifying the transfer as unauthorized."
            ),
            "role": "SOC Analyst",
            "benefit": "Protects against unapproved data movement while avoiding false alarms on legitimate uploads.",
            "verification": "Transfer owner, destination service, and business justification are documented.",
        },
    ),
    (
        ("dns",),
        {
            "title": "Inspect unusual DNS query patterns",
            "action": (
                "Review DNS resolver logs for high-frequency queries, unusual record types, or repeated "
                "NXDOMAIN responses from the affected host. Confirm no misconfigured client or suspicious domain lookup exists."
            ),
            "role": "Network Engineer",
            "benefit": "Identifies misconfigured resolvers or potential domain-based covert activity.",
            "verification": "Flagged DNS query patterns are explained by legitimate resolution or escalated for investigation.",
        },
    ),
    (
        ("protocol anomaly",),
        {
            "title": "Review abnormal protocol flags and packet transitions",
            "action": (
                "Inspect correlated flow records for unexpected TCP flag combinations, asymmetrical resets, "
                "or middlebox interference. Compare with known NAT/firewall behaviour in the monitored segment."
            ),
            "role": "Network Engineer",
            "benefit": "Separates benign middlebox quirks from crafted network probing packets.",
            "verification": "Source of anomalous flag combinations is traced to specific device/middlebox behaviour or escalated.",
        },
    ),
    (
        ("web attack", "infiltration", "heartbleed"),
        {
            "title": "Correlate predicted attack flows with application and endpoint logs",
            "action": (
                "Inspect web server access/error logs, TLS version configuration, and endpoint security telemetry "
                "for the affected destination during the flagged timestamp window."
            ),
            "role": "Security Engineer",
            "benefit": "Validates model predictions against authoritative application-layer evidence.",
            "verification": "Application logs and patch levels reviewed with findings recorded in the incident history.",
        },
    ),
    (
        ("signature matched", "intelligence corroborated"),
        {
            "title": "Validate correlated signature and threat intelligence matches",
            "action": (
                "Review the specific rule ID or IOC provider metadata, check indicator recency and shared-hosting "
                "likelihood, and inspect endpoint telemetry on the involved internal asset."
            ),
            "role": "SOC Analyst",
            "benefit": "Ensures externally corroborated alerts are accurately triaged without over-trusting stale IOCs.",
            "verification": "Matched rule/IOC evidence is verified against host logs and analyst feedback is submitted.",
        },
    ),
]


def _match_playbook(category: str) -> dict[str, str]:
    low = category.lower()
    for keys, pb in _THREAT_PLAYBOOKS:
        if any(k in low for k in keys):
            return pb
    return {
        "title": f"Investigate {category} detections",
        "action": (
            f"Review correlated flows, involved hosts, and supporting model/contextual observations for "
            f"'{category}' events. Document analyst feedback once verified."
        ),
        "role": "SOC Analyst",
        "benefit": "Improves detection clarity and captures verified analyst feedback for future calibration.",
        "verification": "Representative events reviewed and labelled in the Intrusence review workflow.",
    }


def _priority_for_threat(assessment: dict[str, Any]) -> tuple[str, str, str]:
    """Return (priority, horizon, timeframe) with strict weak-anomaly guardrails."""
    cat_low = assessment["category"].lower()
    bucket = assessment["bucket"]
    max_risk = int(assessment["max_risk_score"])
    ev_breakdown = assessment.get("evidence_strength_breakdown") or {}
    has_strong = ev_breakdown.get("STRONG", 0) > 0

    # NEVER assign P1 to unclassified or weak/unconfirmed anomalies
    if "unclassified" in cat_low or bucket == "UNCLASSIFIED_ANOMALY":
        return ("P3", "SHORT_TERM", "Within 7 days")
    if bucket == "UNUSUAL_ACTIVITY":
        return ("P3", "SHORT_TERM", "Within 7 days")
    if has_strong and max_risk >= 75:
        return ("P1", "IMMEDIATE", "Within 1 hour")
    if bucket in ("SIGNATURE_MATCHED_THREAT", "INTELLIGENCE_CORROBORATED_THREAT", "KNOWN_ATTACK_PREDICTION") and max_risk >= 50:
        return ("P2", "IMMEDIATE", "Within 4 hours")
    if max_risk >= 50 and has_strong:
        return ("P2", "IMMEDIATE", "Within 4 hours")
    if bucket == "SUSPICIOUS_BEHAVIOUR" or max_risk >= 25:
        return ("P2" if has_strong else "P3", "SHORT_TERM", "Within 24 hours" if has_strong else "Within 3–7 days")
    return ("P4", "LONG_TERM", "Within 30 days")


def build_recommendations_and_action_plan(
    snapshot: dict[str, Any],
    network_activity: dict[str, Any],
    threat_assessments: list[dict[str, Any]],
    anomaly_assessment: dict[str, Any],
    ti_summary: dict[str, Any],
    risk_assessment: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build prioritized, deduplicated recommendations and action plan."""
    raw_recs: list[dict[str, Any]] = []

    # 1. Threat-specific passive defensive recommendations (ONLY for observed categories)
    for ta in threat_assessments:
        cat = ta["category"]
        prio, horizon, timeframe = _priority_for_threat(ta)
        if cat.lower() == "unclassified anomaly":
            raw_recs.append({
                "category": "ANOMALY_TRIAGE",
                "related_finding": cat,
                "title": "Triage unclassified statistical anomalies",
                "priority": prio,
                "horizon": horizon,
                "supporting_event_ids": ta["supporting_event_ids"][:15],
                "supporting_incident_ids": ta["related_incident_ids"][:10],
                "explanation": (
                    f"{ta['event_count']} flow(s) were flagged by Isolation Forest without a confirmed "
                    "attack category or strong corroborating evidence. Prioritized below confirmed threats "
                    "to prevent alert fatigue."
                ),
                "recommended_action": (
                    "Sample representative unclassified flows, verify destination legitimacy, and submit "
                    "analyst feedback labels (Benign, False Positive, Suspicious, or Confirmed Attack)."
                ),
                "responsible_role": "SOC Analyst",
                "timeframe": timeframe,
                "expected_benefit": "Builds verified feedback data and reduces recurring unknown anomalies.",
                "verification_criteria": "Representative unclassified anomaly sample reviewed and labelled.",
            })
        else:
            pb = _match_playbook(cat)
            raw_recs.append({
                "category": "THREAT_RESPONSE",
                "related_finding": cat,
                "title": pb["title"],
                "priority": prio,
                "horizon": horizon,
                "supporting_event_ids": ta["supporting_event_ids"][:15],
                "supporting_incident_ids": ta["related_incident_ids"][:10],
                "explanation": (
                    f"Observed {ta['event_count']} event(s) classified as '{cat}' "
                    f"(max risk {ta['max_risk_score']}/100, status {ta['investigation_status']})."
                ),
                "recommended_action": pb["action"],
                "responsible_role": pb["role"],
                "timeframe": timeframe,
                "expected_benefit": pb["benefit"],
                "verification_criteria": pb["verification"],
            })

    # 2. Conflicting evidence adjudication
    if ti_summary["conflicting_evidence_count"] > 0:
        conflict_ids = [
            e["id"] for e in snapshot["events"]
            if e.get("conflicting_evidence") or e.get("evidence_strength") == "CONFLICTING"
        ][:15]
        raw_recs.append({
            "category": "ANOMALY_TRIAGE",
            "related_finding": "Conflicting Multi-Source Evidence",
            "title": "Adjudicate events with conflicting evidence signals",
            "priority": "P2" if any(e["effective_risk_score"] >= 50 for e in snapshot["events"] if e["id"] in conflict_ids) else "P3",
            "horizon": "SHORT_TERM",
            "supporting_event_ids": conflict_ids,
            "supporting_incident_ids": [],
            "explanation": (
                f"{ti_summary['conflicting_evidence_count']} event(s) contain contradictory signals "
                "between ML models, contextual analysis, or threat intelligence."
            ),
            "recommended_action": (
                "Inspect each evidence item side-by-side in the Security Investigation Drawer and record "
                "an analyst adjudication note explaining which signal reflects ground truth."
            ),
            "responsible_role": "SOC Analyst",
            "timeframe": "Within 48 hours",
            "expected_benefit": "Resolves uncertainty without prematurely suppressing genuine risks or escalating benign anomalies.",
            "verification_criteria": "All conflicting-evidence events have recorded analyst review outcomes.",
        })

    # 3. Condition-gated System Health & Coverage Recommendations
    health = snapshot["system_health"]
    drops = network_activity.get("dropped_packets")
    if drops is not None and drops > 0:
        raw_recs.append({
            "category": "SYSTEM_HEALTH",
            "related_finding": "Packet Capture Drops",
            "title": "Investigate packet capture drops during monitoring",
            "priority": "P2" if (network_activity.get("drop_rate_pct") or 0.0) >= 5.0 else "P3",
            "horizon": "SHORT_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": (
                f"Capture telemetry recorded {drops} dropped packet(s) "
                f"({network_activity.get('drop_rate_pct')}% drop rate), reducing monitoring completeness."
            ),
            "recommended_action": (
                "Review host CPU load, capture queue depth, and Npcap buffer settings during peak traffic windows."
            ),
            "responsible_role": "Network Engineer",
            "timeframe": "Within 3 days",
            "expected_benefit": "Improves flow reconstruction accuracy and reduces missed packet metadata.",
            "verification_criteria": "Subsequent 5-minute capture test records zero or < 0.5% packet drops.",
        })

    cpu = health.get("cpu_percent")
    if cpu is not None and cpu >= 80.0:
        raw_recs.append({
            "category": "SYSTEM_HEALTH",
            "related_finding": "High CPU Utilization",
            "title": "Reduce CPU pressure on the monitoring host",
            "priority": "P3",
            "horizon": "SHORT_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": f"System health snapshot recorded elevated CPU utilization ({cpu:.1f}%).",
            "recommended_action": "Inspect concurrent host workloads and tune capture/inference batch settings if sustained.",
            "responsible_role": "System Administrator",
            "timeframe": "Within 7 days",
            "expected_benefit": "Prevents capture buffer overflows and stabilizes inference latency.",
            "verification_criteria": "Sustained CPU utilization remains below 75% during active capture.",
        })

    ram = health.get("ram_percent")
    if ram is not None and ram >= 85.0:
        raw_recs.append({
            "category": "SYSTEM_HEALTH",
            "related_finding": "High Memory Utilization",
            "title": "Address elevated memory consumption on the monitoring host",
            "priority": "P3",
            "horizon": "SHORT_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": f"System health snapshot recorded elevated RAM utilization ({ram:.1f}%).",
            "recommended_action": "Review memory-intensive processes and active flow table limits; ensure retention policies are running.",
            "responsible_role": "System Administrator",
            "timeframe": "Within 7 days",
            "expected_benefit": "Lowers risk of service instability or OS memory pressure during long captures.",
            "verification_criteria": "Host memory usage stabilizes below 80% under normal monitoring load.",
        })

    if not snapshot["ml_model"].get("loaded"):
        raw_recs.append({
            "category": "SYSTEM_HEALTH",
            "related_finding": "ML Model Unavailable",
            "title": "Restore machine learning detection models",
            "priority": "P2",
            "horizon": "IMMEDIATE",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": "The ML model manager reported no loaded model artifacts during report generation.",
            "recommended_action": "Verify trained model files exist under models/v3.0-cicids2017/ and reload via System → Model Management.",
            "responsible_role": "Security Engineer",
            "timeframe": "Within 4 hours",
            "expected_benefit": "Restores Stage 1 Isolation Forest and Stage 2 Random Forest detection coverage.",
            "verification_criteria": "Model status endpoint reports loaded=true with expected version and schema.",
        })

    unavail = ti_summary.get("unavailable_providers") or []
    unconf = ti_summary.get("unconfigured_providers") or []
    if unavail:
        raw_recs.append({
            "category": "SYSTEM_HEALTH",
            "related_finding": "Unavailable Threat Intelligence Providers",
            "title": "Restore unavailable threat intelligence integrations",
            "priority": "P3",
            "horizon": "SHORT_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": f"One or more providers reported degraded/unavailable state: {', '.join(unavail)}.",
            "recommended_action": "Check provider connectivity, API quota limits, and circuit-breaker status in Threat Intelligence settings.",
            "responsible_role": "Security Engineer",
            "timeframe": "Within 7 days",
            "expected_benefit": "Restores full multi-source indicator enrichment coverage.",
            "verification_criteria": "Affected providers report READY status during a health check.",
        })
    elif unconf:
        raw_recs.append({
            "category": "COVERAGE_IMPROVEMENT",
            "related_finding": "External Threat Intelligence Coverage",
            "title": "Optionally configure external threat intelligence API keys",
            "priority": "P4",
            "horizon": "LONG_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": (
                f"External provider(s) are unconfigured ({', '.join(unconf)}). "
                "Local IOC matching remains available, but external public-IP reputation enrichment is inactive."
            ),
            "recommended_action": "Supply API credentials via environment variables only if external indicator lookups are approved by policy.",
            "responsible_role": "Security Engineer",
            "timeframe": "Within 30 days",
            "expected_benefit": "Expands contextual reputation evidence for suspicious public endpoints.",
            "verification_criteria": "Configured providers display READY status and respect local-only privacy controls.",
        })

    if ti_summary.get("expired_or_stale_count", 0) > 0:
        raw_recs.append({
            "category": "COVERAGE_IMPROVEMENT",
            "related_finding": "Expired Threat Intelligence Indicators",
            "title": "Refresh expired or stale local IOC entries",
            "priority": "P4",
            "horizon": "LONG_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": f"Detected {ti_summary['expired_or_stale_count']} expired/stale IOC or evidence record(s).",
            "recommended_action": "Import refreshed IOC feeds or prune expired local indicators so stale intelligence does not skew investigations.",
            "responsible_role": "Security Engineer",
            "timeframe": "Within 14 days",
            "expected_benefit": "Keeps local IOC correlation current and reduces false reputation hits.",
            "verification_criteria": "Active local IOC inventory contains current expiration windows.",
        })

    dur = snapshot.get("monitoring_duration_seconds")
    if dur is not None and 0 < dur < 300:
        raw_recs.append({
            "category": "COVERAGE_IMPROVEMENT",
            "related_finding": "Short Monitoring Duration",
            "title": "Conduct an extended monitoring window for stronger baselines",
            "priority": "P4",
            "horizon": "LONG_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": f"Monitored duration was only {dur:.0f} seconds, limiting visibility into periodic or slow-rate activity.",
            "recommended_action": "Run continuous monitoring for at least 15–30 minutes across representative workloads before drawing trend conclusions.",
            "responsible_role": "SOC Analyst",
            "timeframe": "Within 7 days",
            "expected_benefit": "Improves host baseline establishment and detection of periodic behaviours.",
            "verification_criteria": "Follow-up report spans >= 15 minutes of continuous authorized capture.",
        })

    if len(snapshot["events"]) == 0:
        raw_recs.append({
            "category": "SYSTEM_HEALTH",
            "related_finding": "No Recorded Traffic",
            "title": "Verify packet capture interface and monitoring scope",
            "priority": "P3",
            "horizon": "SHORT_TERM",
            "supporting_event_ids": [],
            "supporting_incident_ids": [],
            "explanation": "No traffic events were recorded during the selected reporting window.",
            "recommended_action": "Confirm the selected network adapter is active, Npcap permissions are valid, and capture was started for the intended timeframe.",
            "responsible_role": "Network Engineer",
            "timeframe": "Within 24 hours",
            "expected_benefit": "Restores visibility so security assessments have measurable telemetry.",
            "verification_criteria": "A bounded capture session records live packets and persisted flows.",
        })

    # Deduplicate by (category, related_finding) keeping highest priority item
    dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in raw_recs:
        key = (rec["category"], rec["related_finding"])
        if key not in dedup or PRIORITY_ORDER[rec["priority"]] < PRIORITY_ORDER[dedup[key]["priority"]]:
            dedup[key] = rec

    ordered = sorted(
        dedup.values(),
        key=lambda r: (PRIORITY_ORDER[r["priority"]], r["category"], r["title"]),
    )

    recommendations: list[dict[str, Any]] = []
    for idx, rec in enumerate(ordered, start=1):
        recommendations.append({
            "id": f"REC-{idx:03d}",
            **rec,
        })

    action_plan = {
        "immediate_actions": [
            {"id": r["id"], "priority": r["priority"], "title": r["title"], "role": r["responsible_role"], "timeframe": r["timeframe"]}
            for r in recommendations if r["horizon"] == "IMMEDIATE"
        ],
        "short_term_improvements": [
            {"id": r["id"], "priority": r["priority"], "title": r["title"], "role": r["responsible_role"], "timeframe": r["timeframe"]}
            for r in recommendations if r["horizon"] == "SHORT_TERM"
        ],
        "long_term_improvements": [
            {"id": r["id"], "priority": r["priority"], "title": r["title"], "role": r["responsible_role"], "timeframe": r["timeframe"]}
            for r in recommendations if r["horizon"] == "LONG_TERM"
        ],
    }
    return recommendations, action_plan
