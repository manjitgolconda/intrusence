"""
System Health, Resource Telemetry, and Retention Service.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psutil
from sqlalchemy.orm import Session

from backend.capture.capture_manager import capture_manager
from backend.config.settings import get_settings
from backend.db.models import NetworkFlow, SystemHealthSnapshot, TrafficEvent, TrafficStatistic
from backend.ml.model_manager import model_manager
from backend.utils.datetime_utils import serialize_utc, utc_now
from backend.websocket.connection_manager import ws_manager


def get_db_size_mb() -> float:
    settings = get_settings()
    if settings.DATABASE_URL.startswith("sqlite:///"):
        raw_path = settings.DATABASE_URL.replace("sqlite:///", "", 1)
        p = Path(raw_path)
        if not p.is_absolute():
            p = Path(__file__).resolve().parent.parent.parent / p
        total = 0
        for suffix in ("", "-wal", "-shm"):
            fp = Path(str(p) + suffix)
            if fp.exists():
                total += fp.stat().st_size
        return round(total / (1024 * 1024), 3)
    return 0.0


def collect_system_health(db: Session | None = None, persist: bool = False) -> dict[str, Any]:
    vm = psutil.virtual_memory()
    cpu = psutil.cpu_percent(interval=None)
    live = capture_manager.get_live_stats()
    db_mb = get_db_size_mb()

    snap = {
        "timestamp": serialize_utc(utc_now(), include_ms=True),
        "cpu_percent": round(cpu, 1),
        "ram_percent": round(vm.percent, 1),
        "ram_used_mb": round(vm.used / (1024 * 1024), 1),
        "ram_total_mb": round(vm.total / (1024 * 1024), 1),
        "db_size_mb": db_mb,
        "capture_state": live["capture"]["state"],
        "active_interface": live["capture"]["interface"],
        "packets_per_sec": live["packets_per_sec"],
        "bytes_per_sec": live["bytes_per_sec"],
        "active_flows": live["active_flows"],
        "dropped_packets": live["capture"]["dropped_packets"],
        "queue_depth": live["capture"]["queue_depth"],
        "latencies_ms": live["latencies_ms"],
        "models_loaded": model_manager.loaded,
        "websocket_connections": ws_manager.connection_counts(),
    }

    if persist and db is not None:
        db.add(SystemHealthSnapshot(
            cpu_percent=snap["cpu_percent"],
            ram_percent=snap["ram_percent"],
            ram_used_mb=snap["ram_used_mb"],
            db_size_mb=db_mb,
            capture_state=snap["capture_state"],
            active_flows=snap["active_flows"],
            dropped_packets=snap["dropped_packets"],
            queue_depth=snap["queue_depth"],
            inference_latency_ms=live["latencies_ms"]["inference"],
        ))
        db.commit()

    return snap


def apply_retention_policy(db: Session, retention_days: int = 30) -> dict[str, int]:
    """Delete aged non-alert traffic records older than retention_days."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))
    flows_deleted = db.query(NetworkFlow).filter(NetworkFlow.ended_at < cutoff).delete()
    stats_deleted = db.query(TrafficStatistic).filter(TrafficStatistic.timestamp < cutoff).delete()
    # Keep events referenced by alerts/incidents
    events_deleted = (
        db.query(TrafficEvent)
        .filter(
            TrafficEvent.timestamp < cutoff,
            TrafficEvent.incident_id.is_(None),
            TrafficEvent.prediction == "BENIGN",
        )
        .delete()
    )
    db.commit()
    return {
        "retention_days": retention_days,
        "flows_deleted": flows_deleted,
        "stats_deleted": stats_deleted,
        "benign_events_deleted": events_deleted,
    }
