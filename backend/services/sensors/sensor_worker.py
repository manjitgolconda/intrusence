"""
Bounded Incremental Sensor Log Ingestion Worker (Suricata EVE JSON + Zeek JSON logs).

Features:
  - Byte-offset incremental tailing (bounded `max_lines_per_tick` = 500).
  - Automatic log rotation handling (file size < saved offset OR inode/st_ino change).
  - Duplicate prevention delegated to `ingest_eve_alerts` / `ingest_zeek_log`.
  - Sensor errors NEVER interrupt FastAPI or Scapy packet capture.
  - Emits authenticated WebSocket `enrichment` notifications when flows correlate.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from backend.config.settings import get_settings
from backend.db import session as db_session
from backend.services.sensors.suricata_sensor import ingest_eve_alerts
from backend.services.sensors.zeek_sensor import SUPPORTED_ZEEK_LOGS, ingest_zeek_log
from backend.utils.datetime_utils import serialize_utc, utc_now
from backend.websocket.connection_manager import ws_manager

logger = logging.getLogger("ainids.sensors.worker")


@dataclass
class _FileCursor:
    offset: int = 0
    inode: int | None = None
    head_hash: str | None = None


@dataclass
class _SensorTelemetry:
    last_event_at: str | None = None
    correlated_alerts: int = 0
    unmatched_alerts: int = 0
    duplicates_skipped: int = 0
    malformed_lines: int = 0
    processing_errors: int = 0
    last_error: str | None = None
    total_latency_ms: float = 0.0
    batches_processed: int = 0
    cursors: dict[str, _FileCursor] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "last_event_at": self.last_event_at,
            "correlated_alerts": self.correlated_alerts,
            "unmatched_alerts": self.unmatched_alerts,
            "duplicates_skipped": self.duplicates_skipped,
            "malformed_lines": self.malformed_lines,
            "processing_errors": self.processing_errors,
            "last_error": self.last_error,
            "avg_ingest_latency_ms": round(self.total_latency_ms / self.batches_processed, 2) if self.batches_processed else 0.0,
            "batches_processed": self.batches_processed,
        }


class SensorIngestionWorker:
    def __init__(self, poll_interval_s: float = 1.5, max_lines_per_tick: int = 500) -> None:
        self.poll_interval_s = float(poll_interval_s)
        self.max_lines_per_tick = int(max_lines_per_tick)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.suricata = _SensorTelemetry()
        self.zeek = _SensorTelemetry()
        self._eve_path_override: Path | None = None
        self._zeek_dir_override: Path | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def configure_paths(self, eve_path: str | Path | None = None, zeek_dir: str | Path | None = None) -> None:
        with self._lock:
            self._eve_path_override = Path(eve_path) if eve_path else None
            self._zeek_dir_override = Path(zeek_dir) if zeek_dir else None

    def _get_paths(self) -> tuple[Path | None, Path | None]:
        settings = get_settings()
        eve = self._eve_path_override or (Path(settings.SURICATA_EVE_PATH) if settings.SURICATA_EVE_PATH else None)
        zdir = self._zeek_dir_override or (Path(settings.ZEEK_LOG_DIR) if settings.ZEEK_LOG_DIR else None)
        return eve, zdir

    def _read_new_lines(self, path: Path, tel: _SensorTelemetry) -> list[str]:
        if not path.exists() or not path.is_file():
            return []
        st = path.stat()
        key = str(path.resolve())
        with path.open("rb") as bfh:
            head_sig = hashlib.sha1(bfh.read(256)).hexdigest()
        cur = tel.cursors.get(key)
        if cur is None:
            cur = _FileCursor(offset=0, inode=getattr(st, "st_ino", None), head_hash=head_sig)
            tel.cursors[key] = cur
        elif (
            st.st_size < cur.offset
            or (cur.inode is not None and getattr(st, "st_ino", None) not in (None, cur.inode))
            or (cur.head_hash is not None and head_sig != cur.head_hash)
        ):
            # Log rotated, truncated, or replaced in place — reset cursor safely
            cur.offset = 0
            cur.inode = getattr(st, "st_ino", None)
            cur.head_hash = head_sig

        if st.st_size == cur.offset:
            return []

        lines: list[str] = []
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            fh.seek(cur.offset)
            for _ in range(self.max_lines_per_tick):
                ln = fh.readline()
                if not ln:
                    break
                # Skip incomplete trailing partial line until flushed with newline
                if not ln.endswith("\n"):
                    break
                lines.append(ln)
            cur.offset = fh.tell()
        return lines

    def poll_once(self, db=None) -> dict[str, int]:
        """Execute a single bounded tailing pass over configured EVE JSON and Zeek logs."""
        eve_path, zeek_dir = self._get_paths()
        own_db = db is None
        if own_db:
            if db_session.SessionLocal is None:
                return {"suricata_stored": 0, "zeek_stored": 0}
            db = db_session.SessionLocal()

        s_stored = 0
        z_stored = 0
        try:
            if eve_path is not None and eve_path.exists():
                try:
                    lines = self._read_new_lines(eve_path, self.suricata)
                    if lines:
                        res = ingest_eve_alerts(db, lines)
                        s_stored = int(res["stored"])
                        self.suricata.correlated_alerts += int(res["correlated_to_flows"])
                        self.suricata.unmatched_alerts += int(res["unmatched_alerts"])
                        self.suricata.duplicates_skipped += int(res["duplicates_skipped"])
                        self.suricata.malformed_lines += int(res["malformed_lines"])
                        self.suricata.total_latency_ms += float(res["latency_ms"])
                        self.suricata.batches_processed += 1
                        self.suricata.last_error = None
                        if res["stored"] > 0:
                            self.suricata.last_event_at = serialize_utc(utc_now(), include_ms=True)
                        for eid in res.get("touched_event_ids") or []:
                            ws_manager.broadcast_threadsafe("enrichment", {
                                "event_id": eid,
                                "source": "suricata",
                                "enrichment_status": "COMPLETED",
                            })
                except Exception as exc:
                    db.rollback()
                    self.suricata.processing_errors += 1
                    self.suricata.last_error = str(exc)[:300]
                    logger.warning("Suricata tail error: %s", exc)

            if zeek_dir is not None and zeek_dir.is_dir():
                for fname in SUPPORTED_ZEEK_LOGS:
                    lp = zeek_dir / fname
                    if not lp.exists():
                        continue
                    try:
                        lines = self._read_new_lines(lp, self.zeek)
                        if lines:
                            res = ingest_zeek_log(db, fname, lines)
                            z_stored += int(res["stored"])
                            self.zeek.correlated_alerts += int(res["correlated_to_flows"])
                            self.zeek.unmatched_alerts += int(res["unmatched_alerts"])
                            self.zeek.duplicates_skipped += int(res["duplicates_skipped"])
                            self.zeek.malformed_lines += int(res["malformed_lines"])
                            self.zeek.total_latency_ms += float(res["latency_ms"])
                            self.zeek.batches_processed += 1
                            self.zeek.last_error = None
                            if res["stored"] > 0:
                                self.zeek.last_event_at = serialize_utc(utc_now(), include_ms=True)
                            for eid in res.get("touched_event_ids") or []:
                                ws_manager.broadcast_threadsafe("enrichment", {
                                    "event_id": eid,
                                    "source": "zeek",
                                    "enrichment_status": "COMPLETED",
                                })
                    except Exception as exc:
                        db.rollback()
                        self.zeek.processing_errors += 1
                        self.zeek.last_error = str(exc)[:300]
                        logger.warning("Zeek tail error (%s): %s", fname, exc)
        finally:
            if own_db:
                db.close()
        return {"suricata_stored": s_stored, "zeek_stored": z_stored}

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return True
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="intrusence-sensor-tailer",
                daemon=True,
            )
            self._thread.start()
            logger.info("Sensor ingestion worker started.")
            return True

    def stop(self, timeout_s: float = 3.0) -> None:
        self._stop_event.set()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=timeout_s)
        self._thread = None
        logger.info("Sensor ingestion worker stopped.")

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(timeout=self.poll_interval_s)

    def status(self) -> dict[str, Any]:
        proc = psutil.Process(os.getpid())
        rss_mb = round(proc.memory_info().rss / (1024 * 1024), 1)
        eve_path, zeek_dir = self._get_paths()
        return {
            "running": self.running,
            "mode": "LIVE_TAIL" if (self.running and (eve_path or zeek_dir)) else "IDLE",
            "max_lines_per_tick": self.max_lines_per_tick,
            "poll_interval_s": self.poll_interval_s,
            "process_rss_mb": rss_mb,
            "suricata": self.suricata.to_dict(),
            "zeek": self.zeek.to_dict(),
        }


sensor_worker = SensorIngestionWorker()
