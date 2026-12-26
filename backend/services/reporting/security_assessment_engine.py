"""
Security Assessment Engine — builds deterministic, evidence-backed assessments
for Network Activity, Threat Categories, Anomaly/FP Diagnostics, Threat
Intelligence, 5-Factor Risk Assessment, and Incident Investigation Narratives.
"""

from __future__ import annotations

import ipaddress
import statistics
from collections import Counter, defaultdict
from typing import Any

from backend.api.routers.analytics import THREAT_ONLY_BUCKETS
from backend.services.risk_engine import DEFAULT_WEIGHTS, RISK_FORMULA_VERSION, SEVERITY_BANDS
from backend.utils.datetime_utils import serialize_utc

THREAT_GLOSSARY: dict[str, str] = {
    "Possible Scanning Activity": (
        "Possible scanning activity indicates a pattern of connections that may be associated "
        "with service or host discovery. The available evidence should be reviewed to distinguish "
        "malicious reconnaissance from legitimate network troubleshooting or application discovery."
    ),
    "Possible Flooding Activity": (
        "Possible flooding activity reflects an unusually high burst of packets or connections "
        "within a short window. Review whether this stems from legitimate high-throughput workloads "
        "(such as downloads or backups) or potential denial-of-service pressure."
    ),
    "Repeated Auth Connections": (
        "Repeated authentication connections indicate frequent attempts against login or directory "
        "services (such as SSH, RDP, or FTP). This pattern can reflect credential-guessing attempts "
        "or misconfigured automated clients retrying failed credentials."
    ),
    "Possible Beaconing Activity": (
        "Possible beaconing activity denotes repeated, periodic connections to an external endpoint. "
        "While consistent with some command-and-control channels, legitimate polling services, "
        "telemetry agents, and software updaters can exhibit similar timing."
    ),
    "Possible C2 Communication": (
        "Possible command-and-control (C2) communication represents traffic correlated with "
        "external indicators or periodic behavioural signals associated with remote control channels. "
        "Treat this as an investigation priority rather than proof of host compromise."
    ),
    "Suspicious Outbound Data Transfer": (
        "Suspicious outbound data transfer flags flows sending substantially more data outward "
        "than received, accompanied by additional corroborating indicators. Verify whether the "
        "transfer belongs to an authorized cloud upload, backup, or collaboration tool."
    ),
    "Unusual Outbound Transfer": (
        "Unusual outbound transfer highlights asymmetric upload volume that exceeded normal flow "
        "thresholds without strong malicious corroboration. Confirm the destination and owning "
        "application before escalating."
    ),
    "Possible Data Exfiltration": (
        "Possible data exfiltration reflects high-volume outbound transfer supported by multiple "
        "independent risk signals. Preserve logs and confirm authorization of the transfer immediately."
    ),
    "Suspicious DNS Activity": (
        "Suspicious DNS activity indicates unusual domain lookup volume, failure rates, or query "
        "characteristics. Investigate whether an application is misconfigured or attempting covert "
        "domain-based communication."
    ),
    "Protocol Anomaly": (
        "A protocol anomaly indicates unexpected header flags, malformed combinations, or unusual "
        "state transitions (for example atypical TCP flag patterns). Middleboxes, packet loss, or "
        "crafted probing traffic can all produce these observations."
    ),
    "Unusual Connection Behaviour": (
        "Unusual connection behaviour identifies flows that diverge from typical connection patterns "
        "without matching a known attack signature. Analyst review determines whether it reflects "
        "new benign software or emerging suspicious activity."
    ),
    "Intelligence Corroborated Threat": (
        "This finding combines network flow telemetry with matching external or local threat "
        "intelligence indicators. Reputation and IOC matches require contextual validation against "
        "shared hosting, CDNs, and indicator recency."
    ),
    "Signature Matched Threat": (
        "A passive signature sensor (such as Suricata or Zeek) generated an alert correlating to "
        "this specific flow. Verify the rule context, packet direction, and whether the rule is prone "
        "to false positives in this environment."
    ),
    "Unclassified Anomaly": (
        "An unclassified anomaly means the Stage 1 Isolation Forest flagged the flow as statistically "
        "unusual while Stage 2 Random Forest and contextual rules could not confirm a known attack. "
        "It must NOT be treated as a confirmed attack without further analyst investigation."
    ),
    "DDoS": (
        "A DDoS prediction indicates flow characteristics resembling distributed denial-of-service "
        "traffic learned during model training. Confirm traffic volume and source diversity before "
        "concluding an active outage attempt."
    ),
    "DoS Hulk": (
        "A DoS Hulk prediction resembles high-rate HTTP request flooding patterns from benchmark "
        "training data. Verify target service health and web server logs."
    ),
    "DoS GoldenEye": (
        "A DoS GoldenEye prediction resembles slow or resource-exhausting HTTP request patterns. "
        "Correlate with application server thread and connection pool telemetry."
    ),
    "DoS Slowloris": (
        "A DoS Slowloris prediction resembles long-lived partial HTTP connections attempting to "
        "hold server sockets open. Review server timeout and concurrent connection metrics."
    ),
    "DoS Slowhttptest": (
        "A DoS Slowhttptest prediction resembles slow-rate HTTP exhaustion traffic. Verify whether "
        "affected web endpoints experienced latency or socket saturation."
    ),
    "PortScan": (
        "A PortScan prediction indicates flow patterns similar to systematic port probing. Confirm "
        "whether the source is an authorized vulnerability scanner or an unexpected host."
    ),
    "FTP-Patator": (
        "An FTP-Patator prediction indicates traffic resembling automated FTP credential guessing. "
        "Check FTP authentication logs for repeated failures."
    ),
    "SSH-Patator": (
        "An SSH-Patator prediction indicates traffic resembling automated SSH credential guessing. "
        "Review SSH daemon logs and verify whether key-based authentication is enforced."
    ),
    "Bot": (
        "A Bot prediction resembles automated malware/botnet communication patterns in training data. "
        "Inspect the initiating process and destination reputation before escalation."
    ),
    "Web Attack": (
        "A Web Attack prediction resembles anomalous HTTP/web application requests (such as brute "
        "force, XSS, or SQL injection patterns). Correlate with web application logs."
    ),
    "Infiltration": (
        "An Infiltration prediction resembles post-exploitation or lateral movement flow traits. "
        "Review endpoint logs and verify account activity on involved internal hosts."
    ),
    "Heartbleed": (
        "A Heartbleed prediction resembles anomalous TLS heartbeat exchanges. Confirm TLS library "
        "versions and patch status on the target service."
    ),
}

DEFAULT_THREAT_EXPLANATION = (
    "This category represents flow behaviour or a model prediction that warrants analyst review. "
    "Evaluate the supporting evidence, involved assets, and related logs before confirming malicious intent."
)


def _is_internal_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _fmt_category_explanation(category: str) -> str:
    if category in THREAT_GLOSSARY:
        return THREAT_GLOSSARY[category]
    low = category.lower()
    for key, text in THREAT_GLOSSARY.items():
        if key.lower() in low or low in key.lower():
            return text
    return DEFAULT_THREAT_EXPLANATION


def build_network_activity_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Section 3 — Comprehensive network activity summary using genuine telemetry."""
    events = snapshot["events"]
    flows = snapshot["flows"]
    sessions = snapshot["sessions"]
    tstats = snapshot["traffic_stats"]

    # Packets & drop telemetry (never fabricate 0 when telemetry unavailable)
    sess_with_pkts = [s for s in sessions if s.get("packets_observed") is not None]
    if sess_with_pkts:
        captured_packets: int | None = sum(int(s["packets_observed"]) for s in sess_with_pkts)
        dropped_packets: int | None = sum(int(s["dropped_packets"] or 0) for s in sess_with_pkts)
        denom = captured_packets + dropped_packets
        drop_rate_pct: float | None = round(dropped_packets * 100.0 / denom, 2) if denom > 0 else 0.0
    elif flows:
        captured_packets = sum(int(f["fwd_packets"] + f["bwd_packets"]) for f in flows)
        dropped_packets = None
        drop_rate_pct = None
    elif events:
        captured_packets = sum(int(e.get("packet_count") or 0) for e in events)
        dropped_packets = None
        drop_rate_pct = None
    else:
        captured_packets = None
        dropped_packets = None
        drop_rate_pct = None

    processed_packets: int | None = (
        sum(int(f["fwd_packets"] + f["bwd_packets"]) for f in flows)
        if flows
        else (sum(int(e.get("packet_count") or 0) for e in events) if events else None)
    )

    completed_flows = len(flows) if flows else len(events)
    partial_flows = sum(1 for f in flows if f.get("is_partial"))
    health_active_flows = snapshot["system_health"].get("active_flows")
    active_flows: int | None = (
        int(health_active_flows)
        if health_active_flows is not None
        else (max(t["active_flows"] for t in tstats) if tstats else None)
    )

    # Inbound / outbound bytes
    if flows:
        outbound_bytes = sum(int(f["fwd_bytes"] or 0) for f in flows)
        inbound_bytes = sum(int(f["bwd_bytes"] or 0) for f in flows)
    elif tstats:
        outbound_bytes = sum(int(t["outbound_bytes"] or 0) for t in tstats)
        inbound_bytes = sum(int(t["inbound_bytes"] or 0) for t in tstats)
    elif events:
        outbound_bytes = sum(int(e.get("byte_count") or 0) for e in events if _is_internal_ip(e.get("source_ip")))
        inbound_bytes = sum(int(e.get("byte_count") or 0) for e in events if not _is_internal_ip(e.get("source_ip")))
    else:
        outbound_bytes = 0
        inbound_bytes = 0

    # Protocol distribution
    proto_source = flows if flows else events
    proto_counts = Counter(item["protocol"] for item in proto_source if item.get("protocol"))
    proto_total = sum(proto_counts.values())
    protocol_distribution = [
        {
            "protocol": p,
            "count": int(c),
            "pct": round(c * 100.0 / proto_total, 2) if proto_total > 0 else 0.0,
        }
        for p, c in proto_counts.most_common()
    ]

    # Rates & throughput (compute from TrafficStatistic samples, or session/flow duration fallback)
    if tstats:
        pps_vals = [t["packets_per_sec"] for t in tstats]
        bps_vals = [t["bytes_per_sec"] for t in tstats]
        avg_pps: float | None = round(sum(pps_vals) / len(pps_vals), 2)
        peak_pps: float | None = round(max(pps_vals), 2)
        avg_bps: float | None = round(sum(bps_vals) / len(bps_vals), 2)
        peak_bps: float | None = round(max(bps_vals), 2)
    else:
        dur = snapshot.get("monitoring_duration_seconds")
        if dur and dur > 0 and processed_packets is not None:
            total_b = inbound_bytes + outbound_bytes
            avg_pps = round(processed_packets / dur, 2)
            peak_pps = None
            avg_bps = round(total_b / dur, 2)
            peak_bps = None
        else:
            avg_pps = None
            peak_pps = None
            avg_bps = None
            peak_bps = None

    # Internal hosts & external endpoints
    internal_counts: Counter[str] = Counter()
    external_counts: Counter[str] = Counter()
    dest_stats: dict[str, dict[str, Any]] = {}
    for item in proto_source:
        sip = item.get("source_ip")
        dip = item.get("destination_ip")
        proto = item.get("protocol") or "UNKNOWN"
        b = int((item.get("fwd_bytes", 0) + item.get("bwd_bytes", 0)) if flows else (item.get("byte_count") or 0))
        if sip:
            (internal_counts if _is_internal_ip(sip) else external_counts)[sip] += 1
        if dip:
            (internal_counts if _is_internal_ip(dip) else external_counts)[dip] += 1
            ds = dest_stats.setdefault(dip, {"ip": dip, "flows": 0, "bytes": 0, "protocols": set()})
            ds["flows"] += 1
            ds["bytes"] += b
            ds["protocols"].add(proto)

    frequently_contacted_destinations = [
        {
            "ip": d["ip"],
            "flows": d["flows"],
            "bytes": d["bytes"],
            "protocols": sorted(d["protocols"]),
            "scope": "internal" if _is_internal_ip(d["ip"]) else "external",
        }
        for d in sorted(dest_stats.values(), key=lambda x: (x["flows"], x["bytes"]), reverse=True)[:10]
    ]

    # Long-lived connections (>= 90 seconds)
    long_lived_connections = [
        {
            "flow_id": f["flow_id"],
            "source_ip": f["source_ip"],
            "destination_ip": f["destination_ip"],
            "destination_port": f["destination_port"],
            "protocol": f["protocol"],
            "duration_s": round(f["duration_s"], 2),
            "total_bytes": int(f["fwd_bytes"] + f["bwd_bytes"]),
        }
        for f in sorted((fl for fl in flows if fl["duration_s"] >= 90.0), key=lambda x: x["duration_s"], reverse=True)[:10]
    ]

    # Narrative observations
    narrative_points: list[str] = []
    if not events and not flows:
        narrative_points.append("No network flows or traffic events were recorded within the selected reporting scope.")
    else:
        if protocol_distribution:
            top_p = protocol_distribution[0]
            narrative_points.append(
                f"Dominant protocol was {top_p['protocol']} ({top_p['count']} flows, {top_p['pct']}% of observed activity)."
            )
        narrative_points.append(
            f"Observed {len(internal_counts)} internal host(s) communicating with {len(external_counts)} external endpoint(s)."
        )
        if dropped_packets is not None and dropped_packets > 0:
            narrative_points.append(
                f"Capture telemetry recorded {dropped_packets} dropped packet(s) ({drop_rate_pct}% drop rate), which may reduce visibility."
            )
        if partial_flows > 0:
            narrative_points.append(
                f"{partial_flows} flow(s) were recorded as partial/incomplete (e.g., active at session stop or timeout)."
            )
        if long_lived_connections:
            narrative_points.append(
                f"Identified {len(long_lived_connections)} long-lived connection(s) lasting 90 seconds or longer."
            )
        if snapshot["previous_period"]["comparison_available"]:
            pc = snapshot["previous_period"]
            narrative_points.append(
                f"Compared with the preceding equal-length window ({pc['prior_total_events']} events), "
                f"observed event volume changed by {pc['event_delta_pct']:+.2f}%."
            )
        else:
            narrative_points.append(
                "No comparable prior-period baseline exists in the database; historical volume trends are not reported."
            )

    return {
        "captured_packets": captured_packets,
        "processed_packets": processed_packets,
        "dropped_packets": dropped_packets,
        "drop_rate_pct": drop_rate_pct,
        "completed_flows": completed_flows,
        "partial_flows": partial_flows,
        "active_flows": active_flows,
        "inbound_bytes": inbound_bytes,
        "outbound_bytes": outbound_bytes,
        "total_bytes": inbound_bytes + outbound_bytes,
        "protocol_distribution": protocol_distribution,
        "avg_packet_rate_pps": avg_pps,
        "peak_packet_rate_pps": peak_pps,
        "avg_throughput_bps": avg_bps,
        "peak_throughput_bps": peak_bps,
        "internal_hosts_count": len(internal_counts),
        "external_endpoints_count": len(external_counts),
        "top_internal_hosts": [{"ip": ip, "flows": cnt} for ip, cnt in internal_counts.most_common(10)],
        "top_external_endpoints": [{"ip": ip, "flows": cnt} for ip, cnt in external_counts.most_common(10)],
        "frequently_contacted_destinations": frequently_contacted_destinations,
        "long_lived_connections": long_lived_connections,
        "previous_period_comparison": snapshot["previous_period"],
        "interfaces_monitored": snapshot["session_scope"]["interfaces_monitored"],
        "narrative_points": narrative_points,
    }


def build_threat_assessments(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Section 4 — Detailed threat & behaviour category assessments."""
    events = snapshot["events"]
    total_events = len(events)
    alerts_by_event: dict[int, list[int]] = defaultdict(list)
    for a in snapshot["alerts"]:
        if a.get("event_id") is not None:
            alerts_by_event[int(a["event_id"])].append(int(a["id"]))

    threat_events = [e for e in events if e["effective_bucket"] in THREAT_ONLY_BUCKETS]
    threat_total = len(threat_events)
    if threat_total == 0:
        return []

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in threat_events:
        lbl = e.get("effective_threat_label") or "Unclassified Anomaly"
        grouped[lbl].append(e)

    assessments: list[dict[str, Any]] = []
    for category, items in sorted(grouped.items(), key=lambda kv: len(kv[1]), reverse=True):
        cnt = len(items)
        risk_scores = [int(i["effective_risk_score"]) for i in items]
        sev_dist = dict(Counter(i["severity"] for i in items))
        ev_str_dist = dict(Counter(i["evidence_strength"] for i in items))
        bucket_mode = Counter(i["effective_bucket"] for i in items).most_common(1)[0][0]
        sources = sorted({
            s
            for i in items
            for s in (
                ["Isolation Forest"] if i["is_anomaly"] else [],
                ["Random Forest"] if i["prediction"] == "MALICIOUS" else [],
                ["Contextual Analyzer"] if i.get("behaviour_category") else [],
                ["Threat Intelligence"] if i.get("enriched_decision") in ("INTELLIGENCE_CORROBORATED_THREAT",) else [],
                ["Signature Sensor"] if i.get("enriched_decision") == "SIGNATURE_MATCHED_THREAT" else [],
            )
            for s in s
        })
        affected_assets = sorted({i["destination_ip"] for i in items if i.get("destination_ip")})[:15]
        source_ips = sorted({i["source_ip"] for i in items if i.get("source_ip")})[:15]
        dts = [i["ts_dt"] for i in items if i.get("ts_dt") is not None]
        related_alert_ids = sorted({aid for i in items for aid in alerts_by_event.get(i["id"], [])})[:25]
        related_inc_ids = sorted({int(i["incident_id"]) for i in items if i.get("incident_id") is not None})[:25]
        reviewed_cnt = sum(1 for i in items if i.get("review_label"))
        if reviewed_cnt == cnt:
            inv_status = "REVIEWED"
        elif reviewed_cnt > 0:
            inv_status = "PARTIALLY_REVIEWED"
        elif related_inc_ids:
            inv_status = "ESCALATED_TO_INCIDENT"
        else:
            inv_status = "PENDING_REVIEW"

        assessments.append({
            "category": category,
            "bucket": bucket_mode,
            "event_count": cnt,
            "pct_of_all_flows": round(cnt * 100.0 / total_events, 2) if total_events > 0 else 0.0,
            "pct_of_threat_events": round(cnt * 100.0 / threat_total, 2),
            "detection_sources": sources or ["Unknown"],
            "affected_assets": affected_assets,
            "source_ips": source_ips,
            "first_seen": serialize_utc(min(dts), include_ms=True) if dts else None,
            "last_seen": serialize_utc(max(dts), include_ms=True) if dts else None,
            "severity_distribution": sev_dist,
            "max_risk_score": max(risk_scores),
            "avg_risk_score": round(sum(risk_scores) / len(risk_scores), 2),
            "related_alert_ids": related_alert_ids,
            "related_incident_ids": related_inc_ids,
            "supporting_event_ids": [i["id"] for i in items[:25]],
            "evidence_strength_breakdown": ev_str_dist,
            "investigation_status": inv_status,
            "plain_english_explanation": _fmt_category_explanation(category),
            "observations_summary": (
                f"{cnt} event(s) ({round(cnt * 100.0 / total_events, 2)}% of {total_events} eligible flows) "
                f"with max risk {max(risk_scores)}/100 and average risk {round(sum(risk_scores) / len(risk_scores), 1)}/100."
            ),
            "compromise_disclaimer": (
                "An ML prediction, contextual flag, or anomaly observation does not by itself confirm "
                "a successful attack or system compromise."
            ),
        })
    return assessments


def build_anomaly_assessment(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Section 5 — Evidence-based anomaly & false-positive analysis."""
    events = snapshot["events"]
    flows = snapshot["flows"]
    total = len(events)

    if_anomalies = sum(1 for e in events if e["is_anomaly"])
    rf_benign = sum(1 for e in events if e["prediction"] != "MALICIOUS")
    rf_attack = sum(1 for e in events if e["prediction"] == "MALICIOUS")
    disagreement = sum(1 for e in events if e["is_anomaly"] and e["prediction"] != "MALICIOUS")
    corroborated_benign = sum(1 for e in events if e["effective_bucket"] == "BENIGN_ANOMALY")
    unclassified = sum(1 for e in events if e["effective_bucket"] == "UNCLASSIFIED_ANOMALY")
    insufficient = sum(1 for e in events if e["effective_bucket"] == "INSUFFICIENT_DATA")
    ctx_counts = dict(Counter(
        e["behaviour_category"]
        for e in events
        if e.get("behaviour_category") and e["behaviour_category"] not in ("UNKNOWN_ANOMALY",)
    ))

    reviewed_total = sum(1 for e in events if e.get("review_label"))
    reviewed_fp = sum(1 for e in events if e.get("review_label") == "false_positive")
    reviewed_benign = sum(1 for e in events if e.get("review_label") in ("benign", "benign_unusual_activity"))
    reviewed_confirmed = sum(1 for e in events if e.get("review_label") == "confirmed_attack")

    # Evidence-gated explanations (ONLY include what actual records support)
    explanations: list[dict[str, str]] = []
    https_anom = sum(
        1 for e in events
        if e["is_anomaly"] and e["protocol"] == "TCP" and e.get("destination_port") == 443
    )
    quic_anom = sum(
        1 for e in events
        if e["is_anomaly"] and e["protocol"] == "UDP" and e.get("destination_port") == 443
    )
    dns_anom = sum(
        1 for e in events
        if e["is_anomaly"] and (e.get("destination_port") == 53 or e.get("source_port") == 53)
    )
    short_anom = sum(
        1 for e in events
        if e["is_anomaly"] and (e.get("packet_count") is not None and e["packet_count"] <= 2)
    )
    partial_count = sum(1 for f in flows if f.get("is_partial"))
    no_baseline_anom = sum(
        1 for e in events
        if e["is_anomaly"] and str((e.get("contextual_assessment") or {}).get("baseline_evidence") or "") == "UNCERTAIN_NO_BASELINE"
    )
    drift = snapshot.get("drift_snapshot")

    if https_anom > 0:
        explanations.append({
            "factor": "Modern HTTPS/TLS Behaviour",
            "evidence": f"{https_anom} anomalous TCP/443 flow(s) observed; legitimate CDN multiplexing, resets, or TLS keep-alives often deviate from 2017 training baselines.",
        })
    if quic_anom > 0:
        explanations.append({
            "factor": "QUIC / HTTP/3 Traffic",
            "evidence": f"{quic_anom} anomalous UDP/443 flow(s) observed; encrypted QUIC was largely absent from CIC-IDS2017 training data.",
        })
    if dns_anom > 0:
        explanations.append({
            "factor": "DNS Resolution Patterns",
            "evidence": f"{dns_anom} anomalous port-53 DNS flow(s) observed; rapid resolver lookups can appear statistically unusual in Isolation Forest.",
        })
    if short_anom > 0 or partial_count > 0:
        explanations.append({
            "factor": "Short or Incomplete Flows",
            "evidence": f"{short_anom} anomalous flow(s) had <= 2 packets and {partial_count} flow(s) were marked partial/incomplete.",
        })
    if no_baseline_anom > 0:
        explanations.append({
            "factor": "Missing Host Behavioural Baseline",
            "evidence": f"{no_baseline_anom} anomalous flow(s) lacked an established host baseline and were treated as uncertain rather than malicious.",
        })
    if drift and drift.get("max_psi", 0.0) >= 0.2:
        explanations.append({
            "factor": "Feature Distribution Shift",
            "evidence": f"Latest drift snapshot reported max PSI {drift['max_psi']:.3f} ({drift.get('status')}); live traffic diverges from training distributions.",
        })

    return {
        "total_eligible_flows": total,
        "if_anomalies": if_anomalies,
        "if_anomaly_pct": round(if_anomalies * 100.0 / total, 2) if total > 0 else 0.0,
        "rf_benign_predictions": rf_benign,
        "rf_attack_predictions": rf_attack,
        "model_disagreement_count": disagreement,
        "model_disagreement_pct": round(disagreement * 100.0 / total, 2) if total > 0 else 0.0,
        "corroborated_benign_anomalies": corroborated_benign,
        "contextual_behaviour_classifications": ctx_counts,
        "unclassified_anomalies": unclassified,
        "insufficient_data_records": insufficient,
        "analyst_reviewed_total": reviewed_total,
        "analyst_reviewed_false_positives": reviewed_fp,
        "analyst_reviewed_benign": reviewed_benign,
        "analyst_reviewed_confirmed_attacks": reviewed_confirmed,
        "ground_truth_fpr_available": False,
        "fpr_note": (
            "Operational false-positive rate is intentionally not calculated because independent "
            "ground-truth labels are not available for all live/monitored flows. Analyst-reviewed "
            f"false-positive counts ({reviewed_fp} of {reviewed_total} reviewed event(s)) are reported separately."
        ),
        "evidence_backed_explanations": explanations,
        "unclassified_disclaimer": (
            "Unclassified anomalies represent statistical deviations awaiting review and must not be "
            "interpreted as confirmed cyberattacks."
        ),
    }


def build_threat_intelligence_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Section 6 — Threat Intelligence coverage, provider status, and IOC matches."""
    ti_status = snapshot["threat_intel_status"]
    providers = ti_status["providers"]
    sensors = ti_status["sensors"]
    evidence_items = snapshot["evidence_items"]
    enrichment_jobs = snapshot["enrichment_jobs"]
    events = snapshot["events"]
    ioc_inv = snapshot["ioc_inventory"]

    external_events_checked = [
        e for e in events
        if e.get("enrichment_status") in ("COMPLETED", "PARTIAL", "QUEUED", "CHECKING", "UNAVAILABLE")
    ]
    successfully_enriched = sum(1 for e in events if e.get("enrichment_status") in ("COMPLETED", "PARTIAL"))
    pending_enrichment = sum(1 for j in enrichment_jobs if j["status"] in ("QUEUED", "CHECKING"))
    unavailable_enrichment = sum(1 for e in events if e.get("enrichment_status") == "UNAVAILABLE")
    conflicting_count = sum(1 for e in events if e.get("conflicting_evidence") or e.get("evidence_strength") == "CONFLICTING")
    strong_corroborated = sum(
        1 for e in events
        if e["effective_bucket"] in ("INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT")
        and e.get("evidence_strength") == "STRONG"
    )
    weak_rep_only = sum(
        1 for e in events
        if e.get("evidence_strength") == "WEAK"
        and e.get("enrichment_status") in ("COMPLETED", "PARTIAL")
    )

    # Aggregate matched IOC evidence
    ti_sources = {"local_ioc", "abuseipdb", "virustotal", "greynoise", "threatfox", "urlhaus", "suricata", "zeek"}
    ioc_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    expired_matches = 0
    for evi in evidence_items:
        if evi["source"] not in ti_sources:
            continue
        if evi["is_expired"]:
            expired_matches += 1
        key = (
            str(evi.get("indicator_value") or "unknown"),
            str(evi["source"]),
            str(evi.get("proposed_category") or "unknown"),
        )
        grp = ioc_groups.setdefault(key, {
            "indicator_value": key[0],
            "provider": key[1],
            "proposed_category": key[2],
            "provider_confidence": evi.get("provider_confidence"),
            "last_observed": evi.get("evidence_timestamp") or evi.get("retrieved_at"),
            "related_event_ids": set(),
            "is_expired": bool(evi["is_expired"]),
            "remaining_uncertainty": (
                evi.get("limitations")
                or "External reputation or IOC match alone does not prove active compromise; verify host and flow context."
            ),
            "recommended_action": (
                "Inspect the correlated flows and validate whether this indicator represents shared CDN/cloud "
                "infrastructure or confirmed malicious activity."
            ),
        })
        grp["related_event_ids"].add(evi["event_id"])
        if evi.get("is_expired"):
            grp["is_expired"] = True
        if evi.get("provider_confidence") is not None:
            prev_c = grp["provider_confidence"]
            grp["provider_confidence"] = max(float(prev_c), float(evi["provider_confidence"])) if prev_c is not None else float(evi["provider_confidence"])

    matched_iocs = [
        {
            **g,
            "related_event_ids": sorted(g["related_event_ids"])[:25],
        }
        for g in sorted(ioc_groups.values(), key=lambda x: (len(x["related_event_ids"]), float(x["provider_confidence"] or 0.0)), reverse=True)[:20]
    ]

    active_sensor_statuses = ("READY", "READY_OFFLINE_PCAP", "OFFLINE_PCAP", "LOG_TAILING", "LIVE_RUNNING")
    all_sources_status = list(providers) + [
        {
            "name": "suricata",
            "display_name": "Suricata EVE Sensor",
            "enabled": bool(sensors["suricata"].get("installed") or sensors["suricata"].get("status") in active_sensor_statuses),
            "configured": bool(sensors["suricata"].get("installed") or sensors["suricata"].get("eve_path_configured")),
            "status": sensors["suricata"].get("status", "OPTIONAL_NOT_INSTALLED"),
            "last_error": sensors["suricata"].get("last_error"),
            "optional": True,
        },
        {
            "name": "zeek",
            "display_name": "Zeek Behaviour Sensor",
            "enabled": bool(sensors["zeek"].get("installed") or sensors["zeek"].get("status") in active_sensor_statuses),
            "configured": bool(sensors["zeek"].get("installed") or sensors["zeek"].get("log_dir_configured")),
            "status": sensors["zeek"].get("status", "OPTIONAL_NOT_INSTALLED"),
            "last_error": sensors["zeek"].get("last_error"),
            "optional": True,
        },
    ]

    unavailable_providers = [
        p["name"] for p in all_sources_status
        if p["status"] in ("UNAVAILABLE", "RATE_LIMITED", "CIRCUIT_OPEN")
    ]
    unconfigured_providers = [
        p["name"] for p in providers
        if p["status"] == "UNCONFIGURED"
    ]

    return {
        "ti_enabled": ti_status["ti_enabled"],
        "local_only": ti_status["local_only"],
        "providers_status": all_sources_status,
        "ioc_inventory": ioc_inv,
        "eligible_indicators": len(external_events_checked),
        "successfully_enriched": successfully_enriched,
        "pending_enrichment": pending_enrichment,
        "unavailable_enrichment": unavailable_enrichment,
        "matched_indicators_count": len(matched_iocs),
        "conflicting_evidence_count": conflicting_count,
        "expired_or_stale_count": expired_matches + int(ioc_inv.get("expired_iocs") or 0),
        "strong_corroborated_count": strong_corroborated,
        "weak_reputation_only_count": weak_rep_only,
        "signature_alerts_count": len(snapshot["signature_alerts"]),
        "sensor_alerts_summary": {
            "suricata_correlated": sum(1 for sa in snapshot["signature_alerts"] if sa["sensor"] == "suricata" and sa.get("event_id") is not None),
            "suricata_unmatched": sum(1 for sa in snapshot["signature_alerts"] if sa["sensor"] == "suricata" and sa.get("event_id") is None),
            "zeek_correlated": sum(1 for sa in snapshot["signature_alerts"] if sa["sensor"] == "zeek" and sa.get("event_id") is not None),
            "zeek_unmatched": sum(1 for sa in snapshot["signature_alerts"] if sa["sensor"] == "zeek" and sa.get("event_id") is None),
        },
        "matched_iocs": matched_iocs,
        "unavailable_providers": unavailable_providers,
        "unconfigured_providers": unconfigured_providers,
        "absence_disclaimer": (
            "Absence of a Threat Intelligence match does not prove that an IP address, domain, or flow is benign or safe."
        ),
    }


def build_risk_assessment(
    snapshot: dict[str, Any],
    threat_assessments: list[dict[str, Any]],
    ti_summary: dict[str, Any],
) -> dict[str, Any]:
    """Section 7 — Five-factor risk assessment and holistic overall posture."""
    events = snapshot["events"]
    asset_map = snapshot["asset_map"]
    incidents = snapshot["incidents"]
    ml_loaded = bool(snapshot["ml_model"].get("loaded"))

    scores = [int(e["effective_risk_score"]) for e in events]
    if scores:
        sorted_scores = sorted(scores)
        p95_idx = min(len(sorted_scores) - 1, int(len(sorted_scores) * 0.95))
        dist = {
            "min": sorted_scores[0],
            "median": round(float(statistics.median(sorted_scores)), 2),
            "avg": round(sum(sorted_scores) / len(sorted_scores), 2),
            "p95": sorted_scores[p95_idx],
            "max": sorted_scores[-1],
        }
    else:
        dist = {"min": None, "median": None, "avg": None, "p95": None, "max": None}

    # Top highest-risk events with per-component contribution analysis
    top_events_out: list[dict[str, Any]] = []
    for e in sorted(events, key=lambda x: (x["effective_risk_score"], x["anomaly_score"] or 0.0), reverse=True)[:10]:
        if e["effective_risk_score"] <= 0 and e["effective_bucket"] == "NORMAL_TRAFFIC":
            continue
        rc = e.get("risk_components") or {}
        contribs = rc.get("contributions") if isinstance(rc.get("contributions"), dict) else rc
        numeric_contribs = {
            k: float(v)
            for k, v in contribs.items()
            if isinstance(v, (int, float))
        }
        dominant = max(numeric_contribs.items(), key=lambda kv: kv[1])[0] if numeric_contribs else None
        asset = asset_map.get(e.get("destination_ip") or "") or asset_map.get(e.get("source_ip") or "")
        crit_val = float(asset["criticality"]) if asset else None
        freq_val = numeric_contribs.get("attack_frequency", 0.0)
        top_events_out.append({
            "event_id": e["id"],
            "timestamp": e["timestamp"],
            "source_ip": e["source_ip"],
            "destination_ip": e["destination_ip"],
            "effective_bucket": e["effective_bucket"],
            "category": e.get("effective_threat_label") or e["effective_bucket"],
            "risk_score": e["effective_risk_score"],
            "severity": e["severity"],
            "evidence_strength": e["evidence_strength"],
            "contributions": numeric_contribs,
            "dominant_component": dominant,
            "repeated_activity_impact": freq_val >= 5.0,
            "critical_asset_involved": bool(crit_val is not None and crit_val >= 3.5),
            "asset_criticality": crit_val,
            "independent_corroboration": e["effective_bucket"] in ("INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT")
            or e["evidence_strength"] == "STRONG",
        })

    # Determine holistic overall security assessment (NEVER from average risk alone)
    has_sig_or_ti = any(
        e["effective_bucket"] in ("INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT")
        for e in events
    )
    has_confirmed_attack = any(e.get("review_label") == "confirmed_attack" for e in events)
    has_critical_strong = any(
        (e["severity"] == "CRITICAL" or e["effective_risk_score"] >= 75)
        and (
            e["evidence_strength"] == "STRONG"
            or e["effective_bucket"] in ("INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT")
        )
        for e in events
    )
    has_high_or_known = any(
        e["effective_bucket"] in ("KNOWN_ATTACK_PREDICTION", "INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT")
        or (e["effective_bucket"] in THREAT_ONLY_BUCKETS and e["effective_risk_score"] >= 50)
        for e in events
    )
    open_high_incidents = sum(
        1 for i in incidents
        if i["status"] not in ("RESOLVED", "FALSE_POSITIVE") and i["severity"] in ("HIGH", "CRITICAL")
    )
    has_suspicious_or_unclass = any(
        e["effective_bucket"] in ("SUSPICIOUS_BEHAVIOUR", "UNUSUAL_ACTIVITY", "UNCLASSIFIED_ANOMALY")
        or (e["effective_bucket"] in THREAT_ONLY_BUCKETS and e["effective_risk_score"] >= 25)
        for e in events
    )
    has_conflict = ti_summary["conflicting_evidence_count"] > 0

    rationale_parts: list[str] = []
    if len(events) == 0:
        overall = "Insufficient evidence for assessment"
        rationale_parts.append("No eligible traffic events were recorded within the selected reporting scope.")
    elif not ml_loaded and not has_sig_or_ti:
        overall = "Insufficient evidence for assessment"
        rationale_parts.append("ML models were not loaded and no signature/TI detections were present to assess traffic.")
    elif has_confirmed_attack or has_critical_strong:
        overall = "Critical security concern"
        if has_confirmed_attack:
            rationale_parts.append("One or more events were analyst-confirmed as malicious attacks.")
        if has_critical_strong:
            rationale_parts.append("One or more critical-risk findings (>= 75/100) are backed by strong corroborating evidence.")
    elif has_high_or_known or open_high_incidents > 0:
        overall = "High-priority investigation required"
        if has_high_or_known:
            rationale_parts.append("Known attack predictions, intelligence/signature-backed threats, or high-risk (>= 50/100) detections were observed.")
        if open_high_incidents > 0:
            rationale_parts.append(f"{open_high_incidents} open HIGH/CRITICAL incident(s) require active investigation.")
    elif has_suspicious_or_unclass or has_conflict:
        overall = "Elevated suspicious activity"
        if has_suspicious_or_unclass:
            rationale_parts.append("Suspicious behaviour, unusual activity, or unclassified anomalies were observed without confirmed critical attacks.")
        if has_conflict:
            rationale_parts.append(f"{ti_summary['conflicting_evidence_count']} event(s) carry conflicting evidence requiring analyst adjudication.")
    else:
        overall = "Low observed security risk"
        rationale_parts.append(
            "Only normal traffic and/or corroborated benign anomalies were observed within the monitored scope and timeframe. "
            "This does not prove the network is free of compromise."
        )

    if snapshot["monitoring_duration_seconds"] is not None and 0 < snapshot["monitoring_duration_seconds"] < 300:
        rationale_parts.append(
            f"Assessment confidence is bounded by the short monitoring duration ({snapshot['monitoring_duration_seconds']:.0f}s)."
        )

    return {
        "formula_version": RISK_FORMULA_VERSION,
        "weights": dict(DEFAULT_WEIGHTS),
        "severity_bands": list(SEVERITY_BANDS),
        "distribution": dist,
        "severity_counts": dict(snapshot["severity_counts"]),
        "overall_security_assessment": overall,
        "assessment_rationale": " ".join(rationale_parts),
        "top_risk_events": top_events_out,
        "metric_distinctions": {
            "project_risk_score": "0–100 composite prioritization metric weighted across severity, threat confidence, anomaly score, frequency, and asset criticality.",
            "ml_classification_probability": "Supervised Random Forest class probability estimate (not a guarantee of malicious intent).",
            "anomaly_score": "Isolation Forest statistical deviation score (0–100); high values alone do NOT represent attack probability.",
            "evidence_strength": "Qualitative rating (STRONG, MODERATE, WEAK, CONFLICTING, INSUFFICIENT) summarizing independent corroboration.",
            "confirmed_compromise_status": "Determined solely through analyst investigation and endpoint/log verification — never by model prediction alone.",
        },
    }


def build_incident_narratives(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Section 8 — Structured chronological investigation narratives per incident."""
    events_by_inc: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for e in snapshot["events"]:
        if e.get("incident_id") is not None:
            events_by_inc[int(e["incident_id"])].append(e)

    alerts_by_inc: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for a in snapshot["alerts"]:
        if a.get("incident_id") is not None:
            alerts_by_inc[int(a["incident_id"])].append(a)

    evi_by_ev: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for evi in snapshot["evidence_items"]:
        evi_by_ev[int(evi["event_id"])].append(evi)

    narratives: list[dict[str, Any]] = []
    for inc in snapshot["incidents"]:
        inc_events = sorted(events_by_inc.get(inc["id"], []), key=lambda x: x["ts_dt"])
        inc_alerts = sorted(alerts_by_inc.get(inc["id"], []), key=lambda x: x["ts_dt"])
        ev_ids = {e["id"] for e in inc_events}

        # Chronological timeline strictly from recorded timestamps
        timeline: list[dict[str, str]] = []
        if inc_events:
            first_ev = inc_events[0]
            timeline.append({
                "timestamp": first_ev["timestamp"],
                "stage": "FIRST_EVENT",
                "summary": f"Event #{first_ev['id']} observed ({first_ev['source_ip']} -> {first_ev['destination_ip']}, {first_ev['protocol']}, risk {first_ev['effective_risk_score']}/100).",
            })
        else:
            timeline.append({
                "timestamp": inc["first_seen"],
                "stage": "FIRST_DETECTED",
                "summary": f"Incident #{inc['id']} first detected ({inc['title']}).",
            })

        for al in inc_alerts[:10]:
            timeline.append({
                "timestamp": al["timestamp"],
                "stage": "ALERT_GENERATED",
                "summary": f"Alert #{al['id']} ({al['severity']}, risk {al['risk_score']}/100): {(al.get('description') or '')[:140]}",
            })

        ti_evidence: list[dict[str, Any]] = []
        ctx_evidence: list[str] = []
        for eid in sorted(ev_ids):
            for evi in evi_by_ev.get(eid, []):
                if evi["source"] in ("contextual", "baseline"):
                    for obs in evi.get("observations") or []:
                        if str(obs) not in ctx_evidence:
                            ctx_evidence.append(str(obs))
                else:
                    ti_evidence.append({
                        "event_id": eid,
                        "source": evi["source"],
                        "indicator": evi.get("indicator_value"),
                        "category": evi.get("proposed_category"),
                        "confidence": evi.get("provider_confidence"),
                    })
                    timeline.append({
                        "timestamp": evi["retrieved_at"],
                        "stage": "EVIDENCE_CORRELATED",
                        "summary": f"{evi['source']} evidence linked to Event #{eid} ({evi.get('proposed_category') or evi['evidence_type']}).",
                    })

        analyst_actions: list[dict[str, Any]] = []
        for h in inc.get("history", []):
            analyst_actions.append({
                "timestamp": h["timestamp"],
                "actor": h["actor"],
                "action": h["action"],
                "detail": h.get("note") or f"{h.get('old_value') or ''} -> {h.get('new_value') or ''}".strip(" ->"),
            })
            timeline.append({
                "timestamp": h["timestamp"],
                "stage": f"ANALYST_{h['action']}",
                "summary": f"{h['actor']} performed {h['action']}: {h.get('note') or h.get('new_value') or ''}".strip(),
            })

        for ev in inc_events:
            if ev.get("review_label"):
                analyst_actions.append({
                    "timestamp": ev["review_created_at"],
                    "actor": ev["review_analyst"] or "analyst",
                    "action": "EVENT_REVIEW",
                    "detail": f"Event #{ev['id']} labelled '{ev['review_label']}'" + (f": {ev['review_notes']}" if ev.get("review_notes") else ""),
                })
                timeline.append({
                    "timestamp": ev["review_created_at"],
                    "stage": "EVENT_REVIEW",
                    "summary": f"{ev['review_analyst'] or 'analyst'} reviewed Event #{ev['id']} as {ev['review_label']}.",
                })

        timeline.sort(key=lambda t: t["timestamp"] or "")

        pred_counts = Counter(e.get("effective_threat_label") or e["effective_bucket"] for e in inc_events)
        ml_summary = (
            ", ".join(f"{k}: {v}" for k, v in pred_counts.most_common(5))
            if pred_counts
            else f"Incident attack category: {inc.get('attack_type') or 'Unspecified'} (event records outside current window)."
        )

        unresolved: list[str] = []
        if inc["status"] not in ("RESOLVED", "FALSE_POSITIVE"):
            unresolved.append(f"Incident status remains '{inc['status']}'; root cause is not yet closed.")
        if not analyst_actions:
            unresolved.append("No analyst investigation actions or review notes have been recorded yet.")
        if not ti_evidence:
            unresolved.append("No external or local threat intelligence matches are correlated with this incident.")
        if any(e.get("conflicting_evidence") for e in inc_events):
            unresolved.append("Conflicting evidence exists across correlated sources and requires manual adjudication.")

        narratives.append({
            "incident_id": inc["id"],
            "title": inc["title"],
            "observed_activity": inc.get("attack_type") or inc["title"],
            "first_detected": inc["first_seen"],
            "last_detected": inc["last_seen"],
            "repeated": inc["event_count"] > 1,
            "event_count": inc["event_count"],
            "affected_assets": inc["affected_assets"] or ([inc["target_ip"]] if inc.get("target_ip") else []),
            "source_ips": inc["unique_sources"] or ([inc["primary_source_ip"]] if inc.get("primary_source_ip") else []),
            "ml_predictions_summary": ml_summary,
            "contextual_evidence": ctx_evidence[:10],
            "intelligence_evidence": ti_evidence[:10],
            "related_alert_ids": [a["id"] for a in inc_alerts][:25],
            "current_status": inc["status"],
            "severity": inc["severity"],
            "highest_risk_score": inc["highest_risk_score"],
            "assigned_to": inc.get("assigned_to"),
            "analyst_actions": analyst_actions,
            "analyst_actions_note": (
                "No analyst actions recorded yet." if not analyst_actions else f"{len(analyst_actions)} action(s) recorded."
            ),
            "unresolved_questions": unresolved,
            "chronological_timeline": timeline,
        })
    return narratives
