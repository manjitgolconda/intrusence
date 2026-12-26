"""
Event Correlation & Alert Aggregation Engine.

Prevents alert flooding by correlating related suspicious flows within a configurable
time window into Incident records and updating existing open alerts rather than
generating thousands of duplicates.

Operates strictly in passive defensive mode — attaches analyst-reviewed response
recommendations without modifying firewall rules or disconnecting hosts.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import Alert, Incident, IncidentHistory, TrafficEvent

# Attack types commonly distributed across multiple source IPs -> correlate by target + category
DISTRIBUTED_CATEGORIES = {"DDoS", "DoS Hulk", "DoS GoldenEye", "DoS Slowloris", "DoS SlowHTTPTest"}

RECOMMENDATIONS_BY_CATEGORY: dict[str, list[str]] = {
    "DDoS": [
        "Verify traffic spike against upstream netflow/ISP telemetry.",
        "Review rate-limiting or DDoS mitigation policies on the perimeter gateway.",
        "Capture a bounded PCAP sample on the target segment for post-incident review.",
    ],
    "PortScan": [
        "Confirm whether the source host belongs to an authorised vulnerability scanner.",
        "Review exposed ports and unnecessary listening services on the target asset.",
        "Inspect subsequent flows from the same source for follow-on exploitation.",
    ],
    "SSH-Patator": [
        "Audit SSH authentication logs on the target host for failed/successful logins.",
        "Verify key-based authentication and fail2ban/lockout policies.",
    ],
    "FTP-Patator": [
        "Inspect FTP authentication logs and confirm whether legacy FTP is required.",
        "Evaluate migrating file transfer to SFTP/FTPS.",
    ],
    "Bot": [
        "Inspect outbound connections and DNS queries from the source host.",
        "Run endpoint EDR/antimalware verification on the affected asset.",
    ],
    "Infiltration": [
        "Isolate and investigate the target host using endpoint telemetry (analyst-approved).",
        "Review lateral movement indicators across neighbouring internal hosts.",
    ],
    "Web Attack-SQL Injection": [
        "Inspect web application and database logs for the corresponding request timestamps.",
        "Verify parameterised queries and WAF rule coverage on the application server.",
    ],
    "Web Attack-XSS": [
        "Review web server access logs and verify output encoding / Content-Security-Policy.",
    ],
    "Web Attack-Brute Force": [
        "Inspect application authentication logs and verify rate-limiting / MFA.",
    ],
    "Unclassified Anomaly": [
        "Review the supporting flow features and compare against normal host baselines.",
        "Confirm whether a new legitimate service, backup job, or software update explains the deviation.",
    ],
    "Possible Scanning Activity": [
        "Confirm whether the source IP belongs to an authorised vulnerability scanner.",
        "Inspect firewall logs for denied connections across the contacted destination ports.",
    ],
    "Possible Flooding Activity": [
        "Check upstream link utilization and confirm whether the burst matches a legitimate transfer.",
        "Evaluate passive rate-limiting alerts on the target host segment.",
    ],
    "Repeated Authentication Connections": [
        "Audit authentication logs (SSH/RDP/SMB/FTP) on the target asset for failed logins.",
        "Confirm MFA/key-based authentication and lockout thresholds are enabled.",
    ],
    "Possible Beaconing Activity": [
        "Identify the local process making periodic outbound connections.",
        "Verify whether the destination belongs to an expected update, telemetry, or monitoring service.",
    ],
    "Suspicious Outbound Data Transfer": [
        "Confirm with the asset owner whether a backup, sync, or large upload was initiated.",
        "Inspect outbound destination reputation and endpoint file-access logs.",
    ],
    "Suspicious DNS Activity": [
        "Inspect DNS query names and record types for potential tunnelling or bulk lookup tools.",
    ],
    "Protocol Anomaly": [
        "Review packet capture headers for malformed flags or non-standard protocol usage.",
    ],
}

DEFAULT_RECOMMENDATIONS = [
    "Review the correlated network flows and measured feature attributions.",
    "Verify asset ownership and confirm whether the observed traffic is authorised.",
    "Document investigation findings in the incident notes before resolving.",
]


def _correlation_key(event: TrafficEvent) -> str:
    atk = event.attack_type or "Unclassified Anomaly"
    proto = (event.protocol or "ANY").upper()
    dst = event.destination_ip or "unknown"
    src = event.source_ip or "unknown"
    if atk in DISTRIBUTED_CATEGORIES:
        return f"dist|{event.data_source}|{atk}|{dst}|{proto}"
    return f"pair|{event.data_source}|{atk}|{src}|{dst}|{proto}"


def correlate_event(
    db: Session,
    event: TrafficEvent,
    alert_threshold: int = 25,
    window_seconds: int = 300,
) -> tuple[Incident | None, Alert | None]:
    """
    Correlate a suspicious TrafficEvent into an Incident + Alert (deduplicated within window).
    Returns (incident, alert). Does nothing for NORMAL_TRAFFIC or UNAVAILABLE.
    """
    if event.decision in ("BENIGN_ANOMALY", "INSUFFICIENT_DATA", "INVALID_FEATURES", "MODEL_UNAVAILABLE", "INFERENCE_UNAVAILABLE"):
        return None, None
    if event.prediction not in ("MALICIOUS", "ANOMALY") or (event.risk_score or 0) < alert_threshold:
        return None, None

    now = event.timestamp or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    cutoff = now - timedelta(seconds=window_seconds)

    ckey = _correlation_key(event)
    open_statuses = ("NEW", "ACKNOWLEDGED", "UNDER_INVESTIGATION")

    incident = (
        db.query(Incident)
        .filter(
            Incident.correlation_key == ckey,
            Incident.status.in_(open_statuses),
            Incident.last_seen >= cutoff,
        )
        .order_by(Incident.last_seen.desc())
        .first()
    )

    if incident is None:
        atk = event.attack_type or "Unclassified Anomaly"
        incident = Incident(
            correlation_key=ckey,
            title=f"{atk} targeting {event.destination_ip or 'unknown'}",
            attack_type=atk,
            primary_source_ip=event.source_ip,
            target_ip=event.destination_ip,
            protocol=event.protocol,
            first_seen=now,
            last_seen=now,
            event_count=1,
            total_packets=int(event.packet_count or 0),
            total_bytes=int(event.byte_count or 0),
            unique_sources=[event.source_ip] if event.source_ip else [],
            affected_assets=[event.destination_ip] if event.destination_ip else [],
            highest_risk_score=int(event.risk_score or 0),
            severity=event.severity or "MEDIUM",
            status="NEW",
            data_source=event.data_source,
            explanation=event.explanation,
            recommendations=RECOMMENDATIONS_BY_CATEGORY.get(atk, DEFAULT_RECOMMENDATIONS),
        )
        db.add(incident)
        db.flush()
        db.add(IncidentHistory(
            incident_id=incident.id,
            actor="system",
            action="CREATED",
            new_value="NEW",
            note=f"Correlated initial {event.data_source.upper()} detection (risk={event.risk_score}).",
        ))
    else:
        incident.last_seen = now
        incident.event_count = int(incident.event_count or 0) + 1
        incident.total_packets = int(incident.total_packets or 0) + int(event.packet_count or 0)
        incident.total_bytes = int(incident.total_bytes or 0) + int(event.byte_count or 0)
        sources = list(incident.unique_sources or [])
        if event.source_ip and event.source_ip not in sources:
            sources.append(event.source_ip)
        incident.unique_sources = sources
        assets = list(incident.affected_assets or [])
        if event.destination_ip and event.destination_ip not in assets:
            assets.append(event.destination_ip)
        incident.affected_assets = assets
        if int(event.risk_score or 0) > int(incident.highest_risk_score or 0):
            old_risk = int(incident.highest_risk_score or 0)
            old_sev = incident.severity
            incident.highest_risk_score = int(event.risk_score or 0)
            incident.severity = event.severity or incident.severity
            if event.explanation:
                incident.explanation = event.explanation
            db.add(IncidentHistory(
                incident_id=incident.id,
                actor="system",
                action="RISK_ESCALATION",
                old_value=str(old_risk),
                new_value=str(incident.highest_risk_score),
                note=f"Correlated event escalated risk from {old_risk} to {incident.highest_risk_score}.",
            ))
            if incident.severity != old_sev:
                db.add(IncidentHistory(
                    incident_id=incident.id,
                    actor="system",
                    action="SEVERITY_CHANGE",
                    old_value=old_sev,
                    new_value=incident.severity,
                    note=f"Severity changed {old_sev} -> {incident.severity}.",
                ))

    event.incident_id = incident.id

    # Deduplicate / aggregate open Alert tied to this incident (including ACKNOWLEDGED)
    alert = (
        db.query(Alert)
        .filter(
            Alert.incident_id == incident.id,
            Alert.status.in_(("NEW", "ACKNOWLEDGED", "INVESTIGATING")),
        )
        .order_by(Alert.timestamp.desc())
        .first()
    )

    if event.prediction == "MALICIOUS":
        prob_text = f"attack_prob={(event.highest_attack_probability or event.confidence or 0)*100:.1f}%"
    else:
        prob_text = (
            f"rf_benign={(event.benign_probability or 0)*100:.1f}%, "
            f"rf_attack={(event.highest_attack_probability or 0)*100:.1f}%"
        )

    desc = (
        f"{event.attack_type or 'Unclassified Anomaly'} [{event.data_source.upper()}] "
        f"from {event.source_ip or 'unknown'} -> {event.destination_ip or 'unknown'} "
        f"({prob_text}, anomaly={event.anomaly_score or 0:.1f}/100, "
        f"risk={event.risk_score}/100)."
    )

    sev_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    eff_dec = event.enriched_decision or event.decision

    if alert is None:
        alert = Alert(
            event_id=event.id,
            incident_id=incident.id,
            first_seen=now,
            timestamp=now,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            source_port=event.source_port,
            destination_port=event.destination_port,
            protocol=event.protocol,
            attack_type=event.attack_type,
            severity=event.severity,
            confidence=event.confidence,
            anomaly_score=event.anomaly_score,
            risk_score=event.risk_score,
            risk_components=event.risk_components,
            explanation=event.explanation,
            description=desc,
            status="NEW",
            occurrence_count=1,
            data_source=event.data_source,
            original_decision=event.decision,
            effective_decision=eff_dec,
            enrichment_status=event.enrichment_status or "NOT_REQUESTED",
        )
        db.add(alert)
        db.flush()
        alert._notify_action = "ALERT_CREATED"  # type: ignore[attr-defined]
        alert._previous_severity = None  # type: ignore[attr-defined]
    else:
        old_sev = (alert.severity or "LOW").upper()
        new_sev = (event.severity or old_sev).upper()
        if alert.first_seen is None:
            alert.first_seen = alert.timestamp
        alert.occurrence_count = int(alert.occurrence_count or 1) + 1
        alert.timestamp = now
        if alert.source_port is None and event.source_port is not None:
            alert.source_port = event.source_port
        if alert.destination_port is None and event.destination_port is not None:
            alert.destination_port = event.destination_port
        if not alert.data_source:
            alert.data_source = event.data_source
        if eff_dec:
            alert.effective_decision = eff_dec
        if event.enrichment_status:
            alert.enrichment_status = event.enrichment_status

        if int(event.risk_score or 0) > int(alert.risk_score or 0):
            alert.risk_score = event.risk_score
            alert.severity = new_sev
            alert.risk_components = event.risk_components
            alert.explanation = event.explanation
            alert.description = desc
            if sev_order.get(new_sev, 1) > sev_order.get(old_sev, 1):
                alert.previous_severity = old_sev
                alert._notify_action = "ALERT_ESCALATED"  # type: ignore[attr-defined]
                alert._previous_severity = old_sev  # type: ignore[attr-defined]
            else:
                alert._notify_action = "ALERT_UPDATED"  # type: ignore[attr-defined]
                alert._previous_severity = old_sev  # type: ignore[attr-defined]
        else:
            alert._notify_action = "ALERT_UPDATED"  # type: ignore[attr-defined]
            alert._previous_severity = old_sev  # type: ignore[attr-defined]

    return incident, alert
