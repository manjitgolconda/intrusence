"""
Phase 2 — Bounded Asynchronous Threat Intelligence Enrichment Worker.

Runs completely off the packet capture / flow / ML inference hot path.
Features:
  - Bounded PriorityQueue (never unbounded RAM growth)
  - In-flight deduplication set
  - Configurable priority ordering (lower int = higher priority)
  - Graceful start() / stop() lifecycle
  - WebSocket `enrichment` event broadcast upon completion
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from datetime import datetime, timezone
from typing import Any

from backend.config.settings import get_settings
from backend.db import session as db_session
from backend.db.models import EnrichmentJob, TrafficEvent
from backend.services.threat_intelligence.intelligence_manager import intelligence_manager
from backend.websocket.connection_manager import ws_manager

logger = logging.getLogger("ainids.ti.worker")

ELIGIBLE_ENRICHMENT_DECISIONS: tuple[str, ...] = (
    "UNCLASSIFIED_ANOMALY",
    "SUSPICIOUS_BEHAVIOUR",
    "KNOWN_ATTACK_PREDICTION",
    "STRONG_SUSPECTED_ATTACK",
    "SUSPECTED_KNOWN_ATTACK",
)


def is_enrichment_eligible(decision: str | None) -> bool:
    return bool(decision and decision in ELIGIBLE_ENRICHMENT_DECISIONS)


def enrichment_priority(decision: str | None) -> int:
    if decision in ("STRONG_SUSPECTED_ATTACK", "KNOWN_ATTACK_PREDICTION", "SUSPECTED_KNOWN_ATTACK"):
        return 1
    if decision == "UNCLASSIFIED_ANOMALY":
        return 2
    return 4


class EnrichmentWorker:
    def __init__(self, max_queue_size: int = 1024) -> None:
        self._queue: queue.PriorityQueue[tuple[int, float, int, bool]] = queue.PriorityQueue(maxsize=max_queue_size)
        self._inflight: set[int] = set()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.processed_total = 0
        self.failed_total = 0
        self.dropped_total = 0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    def start(self) -> None:
        with self._lock:
            if self.running:
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="intrusence-ti-enrichment",
                daemon=True,
            )
            self._thread.start()
            logger.info("Threat intelligence enrichment worker started.")

    def stop(self, timeout_s: float = 3.0) -> None:
        self._stop_event.set()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=timeout_s)
        self._thread = None
        logger.info("Threat intelligence enrichment worker stopped.")

    def enqueue(self, event_id: int, priority: int = 5, force_refresh: bool = False) -> bool:
        """Non-blocking enqueue with deduplication. Returns False if duplicate or queue full."""
        with self._lock:
            if event_id in self._inflight:
                return False
            try:
                self._queue.put_nowait((int(priority), time.monotonic(), int(event_id), bool(force_refresh)))
                self._inflight.add(event_id)
                return True
            except queue.Full:
                self.dropped_total += 1
                return False

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                prio, _ts, event_id, force = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue

            t0 = time.perf_counter()
            job_id: int | None = None
            try:
                if db_session.SessionLocal is None:
                    continue
                db = db_session.SessionLocal()
                try:
                    ev = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()
                    if ev is None:
                        continue
                    job = EnrichmentJob(
                        event_id=ev.id,
                        flow_id=ev.flow_id,
                        indicator_type="ip",
                        indicator_value=str(ev.destination_ip or ev.source_ip or ""),
                        priority=prio,
                        status="CHECKING",
                        attempts=1,
                    )
                    db.add(job)
                    db.commit()
                    db.refresh(job)
                    job_id = job.id

                    res = intelligence_manager.enrich_event(db, ev.id, force_refresh=force)
                    lat = round((time.perf_counter() - t0) * 1000.0, 2)
                    job.status = res["enrichment_status"]
                    job.latency_ms = lat
                    job.completed_at = datetime.now(timezone.utc)

                    # Propagate enrichment outcome & any severity escalation to linked open Alert
                    alert_broadcast: tuple[dict[str, Any], dict[str, Any] | None] | None = None
                    try:
                        from backend.db.models import Alert
                        from backend.services.notification_service import (
                            broadcast_alert_notification,
                            record_alert_notification,
                            serialize_alert,
                            serialize_notification,
                            severity_rank,
                        )
                        from backend.services.risk_engine import get_severity_band

                        db.refresh(ev)
                        linked_alert = (
                            db.query(Alert)
                            .filter(
                                Alert.event_id == ev.id,
                                Alert.status.in_(("NEW", "ACKNOWLEDGED", "INVESTIGATING")),
                            )
                            .order_by(Alert.id.desc())
                            .first()
                        )
                        if linked_alert is not None:
                            old_sev = (linked_alert.severity or "LOW").upper()
                            corr = res.get("correlation") or {}
                            new_risk = int(corr.get("enriched_risk_score") if corr.get("enriched_risk_score") is not None else (ev.risk_score or linked_alert.risk_score or 0))
                            new_sev = (corr.get("enriched_severity") or get_severity_band(new_risk) or old_sev).upper()
                            linked_alert.enrichment_status = res["enrichment_status"]
                            if corr.get("enriched_decision"):
                                linked_alert.effective_decision = corr["enriched_decision"]
                            escalated = severity_rank(new_sev) > severity_rank(old_sev)
                            if escalated or new_risk > int(linked_alert.risk_score or 0):
                                linked_alert.previous_severity = old_sev if escalated else linked_alert.previous_severity
                                linked_alert.severity = new_sev if escalated else old_sev
                                linked_alert.risk_score = max(int(linked_alert.risk_score or 0), new_risk)
                            n_type = "ALERT_ESCALATED" if escalated else "ALERT_UPDATED"
                            notif = record_alert_notification(
                                db,
                                linked_alert,
                                event_type=n_type,
                                previous_severity=old_sev,
                                event=ev,
                                commit=False,
                            )
                            alert_broadcast = (
                                serialize_alert(linked_alert, ev),
                                serialize_notification(notif) if notif is not None else None,
                            )
                    except Exception as n_exc:
                        logger.debug("Alert escalation sync skipped for event %d: %s", event_id, n_exc)

                    db.commit()
                    self.processed_total += 1

                    if alert_broadcast is not None:
                        from backend.services.notification_service import broadcast_alert_notification
                        broadcast_alert_notification(alert_broadcast[0], alert_broadcast[1])

                    ws_manager.broadcast_threadsafe("enrichment", {
                        "event_id": ev.id,
                        "flow_id": ev.flow_id,
                        "enrichment_status": res["enrichment_status"],
                        "enriched_decision": res["correlation"]["enriched_decision"],
                        "evidence_strength": res["correlation"]["evidence_strength"],
                        "evidence_count": res["evidence_count"],
                    })
                except Exception as exc:
                    db.rollback()
                    self.failed_total += 1
                    logger.warning("Enrichment failed for event %d: %s", event_id, exc)
                    if job_id is not None:
                        j = db.query(EnrichmentJob).filter(EnrichmentJob.id == job_id).first()
                        if j:
                            j.status = "UNAVAILABLE"
                            j.last_error = str(exc)[:500]
                            db.commit()
                finally:
                    db.close()
            finally:
                with self._lock:
                    self._inflight.discard(event_id)

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "queue_depth": self.queue_depth,
            "inflight": len(self._inflight),
            "processed_total": self.processed_total,
            "failed_total": self.failed_total,
            "dropped_total": self.dropped_total,
        }


enrichment_worker = EnrichmentWorker(max_queue_size=get_settings().TI_MAX_QUEUE_SIZE)
