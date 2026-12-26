"""
Unified Alert Serialization, Notification Persistence, Flood Control & Post-Commit Broadcast Service.

Key invariants:
  - Uses the authoritative backend severity (never recalculated on the frontend).
  - LOW alerts and demo/dataset provenance NEVER set `is_live_popup_eligible = True`.
  - Non-escalating ALERT_UPDATED records for the same alert_id are deduplicated within a
    10-second window to prevent notification flooding during burst traffic.
  - ALERT_CREATED and severity escalations (LOW->MEDIUM, MEDIUM->HIGH, HIGH->CRITICAL)
    are ALWAYS persisted and broadcast — never silently discarded.
  - Broadcasts MUST only be called AFTER the database transaction commits.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import (
    Alert,
    AlertNotification,
    TrafficEvent,
    UserNotificationPreference,
    UserNotificationState,
)
from backend.utils.datetime_utils import serialize_utc, utc_now
from backend.websocket.connection_manager import ws_manager

logger = logging.getLogger("ainids.notifications")

SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

ALERT_UPDATE_DEDUP_SECONDS = 10

DEFAULT_NOTIFICATION_PREFERENCES: dict[str, Any] = {
    "min_popup_severity": "MEDIUM",
    "sound_enabled": False,
    "sound_volume": 0.5,
    "medium_duration_sec": 8,
    "high_duration_sec": 15,
    "critical_persistent": True,
    "max_visible_popups": 3,
    "display_mode": "detailed",
    "browser_notifications_enabled": False,
    "quiet_mode": False,
    "critical_override_quiet": True,
}


def severity_rank(severity: str | None) -> int:
    return SEVERITY_RANK.get((severity or "LOW").upper(), 1)


def is_popup_eligible(data_source: str | None, severity: str | None) -> bool:
    """LOW and demonstration/dataset alerts never trigger automatic live popups."""
    src = (data_source or "demo").lower()
    sev = (severity or "LOW").upper()
    return src in ("live", "pcap") and sev in ("MEDIUM", "HIGH", "CRITICAL")


def serialize_alert(alert: Alert, event: TrafficEvent | None = None) -> dict[str, Any]:
    """Serialize an Alert with backward-compatible fields plus full SOC triage metadata."""
    ev = event if event is not None else getattr(alert, "event", None)
    data_source = (alert.data_source or (ev.data_source if ev else None) or "demo").lower()
    orig_decision = alert.original_decision or (ev.decision if ev else None)
    eff_decision = alert.effective_decision or (ev.enriched_decision if ev and ev.enriched_decision else orig_decision)
    enrich_status = alert.enrichment_status or (ev.enrichment_status if ev else None) or "NOT_REQUESTED"
    first_seen = alert.first_seen or alert.timestamp

    return {
        "id": alert.id,
        "event_id": alert.event_id,
        "incident_id": alert.incident_id,
        "first_seen": serialize_utc(first_seen, include_ms=True) if first_seen else None,
        "timestamp": serialize_utc(alert.timestamp, include_ms=True),
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "source_port": alert.source_port if alert.source_port is not None else (ev.source_port if ev else None),
        "destination_port": alert.destination_port if alert.destination_port is not None else (ev.destination_port if ev else None),
        "protocol": alert.protocol or (ev.protocol if ev else None),
        "attack_type": alert.attack_type or "Unclassified Anomaly",
        "severity": (alert.severity or "LOW").upper(),
        "previous_severity": alert.previous_severity,
        "confidence": alert.confidence,
        "anomaly_score": alert.anomaly_score if alert.anomaly_score is not None else (ev.anomaly_score if ev else None),
        "risk_score": int(alert.risk_score or 0),
        "risk_components": alert.risk_components,
        "explanation": alert.explanation,
        "status": alert.status,
        "description": alert.description,
        "occurrence_count": int(alert.occurrence_count or 1),
        "data_source": data_source,
        "original_prediction": ev.prediction if ev else None,
        "original_decision": orig_decision,
        "effective_decision": eff_decision,
        "benign_probability": ev.benign_probability if ev else None,
        "highest_attack_probability": ev.highest_attack_probability if ev else None,
        "enrichment_status": enrich_status,
        "evidence_strength": ev.evidence_strength if ev else None,
        "behaviour_category": ev.behaviour_category if ev else None,
        "acknowledged_at": serialize_utc(alert.acknowledged_at, include_ms=True) if alert.acknowledged_at else None,
        "acknowledged_by": alert.acknowledged_by,
        "resolved_at": serialize_utc(alert.resolved_at, include_ms=True) if alert.resolved_at else None,
        "resolved_by": alert.resolved_by,
        "notes": alert.notes,
        "updated_by": alert.updated_by,
        "updated_at": serialize_utc(alert.updated_at, include_ms=True) if alert.updated_at else serialize_utc(alert.timestamp, include_ms=True),
    }


def serialize_notification(
    notif: AlertNotification,
    state: UserNotificationState | None = None,
) -> dict[str, Any]:
    return {
        "id": notif.id,
        "alert_id": notif.alert_id,
        "event_id": notif.event_id,
        "incident_id": notif.incident_id,
        "event_type": notif.event_type,
        "severity": (notif.severity or "LOW").upper(),
        "previous_severity": notif.previous_severity,
        "risk_score": int(notif.risk_score or 0),
        "title": notif.title,
        "description": notif.description,
        "source_ip": notif.source_ip,
        "destination_ip": notif.destination_ip,
        "source_port": notif.source_port,
        "destination_port": notif.destination_port,
        "protocol": notif.protocol,
        "data_source": notif.data_source,
        "occurrence_count": int(notif.occurrence_count or 1),
        "is_live_popup_eligible": bool(notif.is_live_popup_eligible),
        "is_read": bool(state.is_read) if state is not None else False,
        "read_at": serialize_utc(state.read_at, include_ms=True) if (state and state.read_at) else None,
        "is_dismissed": bool(state.is_dismissed) if state is not None else False,
        "dismissed_at": serialize_utc(state.dismissed_at, include_ms=True) if (state and state.dismissed_at) else None,
        "created_at": serialize_utc(notif.created_at, include_ms=True),
    }


def record_alert_notification(
    db: Session,
    alert: Alert,
    *,
    event_type: str = "ALERT_CREATED",
    previous_severity: str | None = None,
    event: TrafficEvent | None = None,
    dedup_window_seconds: int = ALERT_UPDATE_DEDUP_SECONDS,
    commit: bool = False,
) -> AlertNotification | None:
    """
    Persist an AlertNotification record for an Alert lifecycle transition.
    Applies flood-control dedup ONLY on repeated non-escalating ALERT_UPDATED records.
    """
    ev = event if event is not None else getattr(alert, "event", None)
    data_source = (alert.data_source or (ev.data_source if ev else None) or "live").lower()
    sev = (alert.severity or "LOW").upper()
    prev_sev = previous_severity.upper() if previous_severity else None
    now = utc_now()

    dedup_key = f"{event_type}:{alert.id}:{sev}"

    # Flood control: collapse repeated non-escalating updates within window
    if event_type == "ALERT_UPDATED" and dedup_window_seconds > 0:
        cutoff = now - timedelta(seconds=dedup_window_seconds)
        existing = (
            db.query(AlertNotification)
            .filter(
                AlertNotification.alert_id == alert.id,
                AlertNotification.event_type == "ALERT_UPDATED",
                AlertNotification.severity == sev,
                AlertNotification.created_at >= cutoff,
            )
            .order_by(AlertNotification.created_at.desc())
            .first()
        )
        if existing is not None:
            existing.occurrence_count = int(alert.occurrence_count or existing.occurrence_count or 1)
            existing.risk_score = int(alert.risk_score or existing.risk_score or 0)
            if alert.description:
                existing.description = alert.description
            if commit:
                db.commit()
            return existing

    atk = alert.attack_type or "Security Alert"
    if event_type == "ALERT_ESCALATED" and prev_sev:
        title = f"{atk} escalated ({prev_sev} → {sev})"
    elif event_type == "ALERT_STATUS_CHANGED":
        title = f"{atk} marked {alert.status.replace('_', ' ')}"
    else:
        title = atk

    eligible = (
        event_type in ("ALERT_CREATED", "ALERT_ESCALATED")
        and is_popup_eligible(data_source, sev)
    )

    notif = AlertNotification(
        alert_id=alert.id,
        event_id=alert.event_id,
        incident_id=alert.incident_id,
        event_type=event_type,
        severity=sev,
        previous_severity=prev_sev,
        risk_score=int(alert.risk_score or 0),
        title=title[:200],
        description=alert.description,
        source_ip=alert.source_ip,
        destination_ip=alert.destination_ip,
        source_port=alert.source_port if alert.source_port is not None else (ev.source_port if ev else None),
        destination_port=alert.destination_port if alert.destination_port is not None else (ev.destination_port if ev else None),
        protocol=alert.protocol or (ev.protocol if ev else None),
        data_source=data_source,
        occurrence_count=int(alert.occurrence_count or 1),
        dedup_key=dedup_key,
        is_live_popup_eligible=eligible,
        created_at=now,
    )
    db.add(notif)
    db.flush()
    if commit:
        db.commit()
    return notif


def broadcast_alert_notification(
    alert_payload: dict[str, Any],
    notif_payload: dict[str, Any] | None = None,
    *,
    allowed_roles: tuple[str, ...] | None = None,
) -> None:
    """
    Broadcast an alert + notification envelope over `/ws/alerts` strictly post-commit.
    Preserves all top-level alert keys for full backward compatibility with existing listeners.
    """
    message = dict(alert_payload)
    if notif_payload is not None:
        message["event_type"] = notif_payload.get("event_type", "ALERT_CREATED")
        message["notification"] = notif_payload
    else:
        message.setdefault("event_type", "ALERT_UPDATED")
    ws_manager.broadcast_threadsafe("alerts", message, allowed_roles=allowed_roles)


def get_or_create_preferences(db: Session, user_id: int) -> UserNotificationPreference:
    pref = (
        db.query(UserNotificationPreference)
        .filter(UserNotificationPreference.user_id == user_id)
        .first()
    )
    if pref is None:
        pref = UserNotificationPreference(user_id=user_id, **DEFAULT_NOTIFICATION_PREFERENCES)
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


def serialize_preferences(pref: UserNotificationPreference) -> dict[str, Any]:
    return {
        "min_popup_severity": pref.min_popup_severity,
        "sound_enabled": bool(pref.sound_enabled),
        "sound_volume": round(float(pref.sound_volume), 2),
        "medium_duration_sec": int(pref.medium_duration_sec),
        "high_duration_sec": int(pref.high_duration_sec),
        "critical_persistent": bool(pref.critical_persistent),
        "max_visible_popups": int(pref.max_visible_popups),
        "display_mode": pref.display_mode,
        "browser_notifications_enabled": bool(pref.browser_notifications_enabled),
        "quiet_mode": bool(pref.quiet_mode),
        "critical_override_quiet": bool(pref.critical_override_quiet),
        "updated_at": serialize_utc(pref.updated_at, include_ms=True) if pref.updated_at else None,
    }
