"""
Real-Time Packet Capture Worker — runs Scapy AsyncSniffer in a background thread.

- Non-blocking relative to FastAPI's asyncio event loop.
- Bounded queue prevents unbounded RAM growth; drops are counted explicitly.
- Supports safe start, pause, resume, stop, and prevents duplicate workers.
- Never stores raw packet payloads.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Any

from backend.capture.packet_parser import parse_scapy_packet_detailed
from backend.flows.flow_record import PacketMeta
from backend.utils.datetime_utils import from_unix_timestamp, serialize_utc

logger = logging.getLogger("ainids.capture.worker")


class PacketCaptureWorker:
    def __init__(self, max_queue_size: int = 8192) -> None:
        self._lock = threading.Lock()
        self._sniffer: Any = None
        self._iface: str = ""
        self._state: str = "STOPPED"  # STOPPED | STARTING | RUNNING | PAUSED | STOPPING | ERROR
        self._error: str | None = None
        self._started_at: float | None = None
        self._last_packet_at: float | None = None
        self._packet_queue: queue.Queue[PacketMeta | None] = queue.Queue(maxsize=max_queue_size)
        self.dropped_packets: int = 0
        self.raw_captured: int = 0
        self.non_ip_skipped: int = 0
        self.malformed_packets: int = 0
        self.enqueued_packets: int = 0
        self.parse_errors: int = 0  # backward-compatible alias = non_ip_skipped + malformed_packets

    @property
    def state(self) -> str:
        return self._state

    @property
    def interface(self) -> str:
        return self._iface

    @property
    def error(self) -> str | None:
        return self._error

    @property
    def queue_depth(self) -> int:
        return self._packet_queue.qsize()

    def get_queue(self) -> queue.Queue[PacketMeta | None]:
        return self._packet_queue

    def _on_packet(self, pkt: Any) -> None:
        if self._state != "RUNNING":
            return
        self.raw_captured += 1
        meta, reason = parse_scapy_packet_detailed(pkt, iface=self._iface)
        if meta is None:
            if reason in ("arp", "non_ip", "unsupported_l4"):
                self.non_ip_skipped += 1
            else:
                self.malformed_packets += 1
            self.parse_errors = self.non_ip_skipped + self.malformed_packets
            return
        self._last_packet_at = meta.ts
        try:
            self._packet_queue.put_nowait(meta)
            self.enqueued_packets += 1
        except queue.Full:
            self.dropped_packets += 1

    def start(self, iface: str, bpf_filter: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self._state in ("STARTING", "RUNNING", "PAUSED") and self._sniffer is not None:
                return {"success": False, "message": f"Capture already active on {self._iface}"}

            self._state = "STARTING"
            try:
                from scapy.all import AsyncSniffer
            except Exception as exc:
                self._state = "ERROR"
                self._error = f"Scapy unavailable: {exc}"
                return {"success": False, "message": self._error}

            # Drain stale items from any prior run
            while not self._packet_queue.empty():
                try:
                    self._packet_queue.get_nowait()
                except queue.Empty:
                    break

            self._iface = iface
            self._error = None
            self.dropped_packets = 0
            self.raw_captured = 0
            self.non_ip_skipped = 0
            self.malformed_packets = 0
            self.enqueued_packets = 0
            self.parse_errors = 0
            self._last_packet_at = None

            kwargs: dict[str, Any] = {
                "iface": iface,
                "prn": self._on_packet,
                "store": False,
            }
            if bpf_filter:
                kwargs["filter"] = bpf_filter

            try:
                self._started_at = time.time()
                self._sniffer = AsyncSniffer(**kwargs)
                self._state = "RUNNING"
                self._sniffer.start()
                # Brief check that sniffer thread didn't fail immediately (e.g. permission error)
                time.sleep(0.15)
                if not getattr(self._sniffer, "running", False):
                    self._state = "ERROR"
                    self._error = f"Capture failed to start on '{iface}' (check Npcap/permissions or interface status)."
                    self._sniffer = None
                    return {"success": False, "message": self._error}
                logger.info("Packet capture started on interface '%s'", iface)
                return {"success": True, "message": f"Capture started on {iface}"}
            except PermissionError as exc:
                self._state = "ERROR"
                self._error = f"Insufficient capture permissions on '{iface}': {exc}"
                self._sniffer = None
                return {"success": False, "message": self._error}
            except Exception as exc:
                self._state = "ERROR"
                self._error = f"Capture start error on '{iface}': {exc}"
                self._sniffer = None
                return {"success": False, "message": self._error}

    def pause(self) -> dict[str, Any]:
        with self._lock:
            if self._state != "RUNNING":
                return {"success": False, "message": f"Cannot pause from state {self._state}"}
            self._state = "PAUSED"
            logger.info("Packet capture paused on '%s'", self._iface)
            return {"success": True, "message": "Capture paused"}

    def resume(self) -> dict[str, Any]:
        with self._lock:
            if self._state != "PAUSED":
                return {"success": False, "message": f"Cannot resume from state {self._state}"}
            self._state = "RUNNING"
            logger.info("Packet capture resumed on '%s'", self._iface)
            return {"success": True, "message": "Capture resumed"}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if self._state == "STOPPED" and self._sniffer is None:
                return {"success": False, "message": "Capture is not running"}
            self._state = "STOPPING"
            sniffer = self._sniffer
            self._sniffer = None
            if sniffer is not None:
                try:
                    if getattr(sniffer, "running", False):
                        sniffer.stop(join=True)
                except Exception as exc:
                    logger.warning("Error stopping AsyncSniffer: %s", exc)
            self._state = "STOPPED"
            logger.info("Packet capture stopped on '%s'", self._iface)
            return {"success": True, "message": "Capture stopped"}

    def status(self) -> dict[str, Any]:
        started_utc = serialize_utc(from_unix_timestamp(self._started_at), include_ms=True) if self._started_at else None
        last_pkt_utc = serialize_utc(from_unix_timestamp(self._last_packet_at), include_ms=True) if self._last_packet_at else None
        return {
            "state": self._state,
            "interface": self._iface,
            "started_at": self._started_at,
            "started_at_utc": started_utc,
            "last_packet_at_utc": last_pkt_utc,
            "raw_captured": self.raw_captured,
            "non_ip_skipped": self.non_ip_skipped,
            "malformed_packets": self.malformed_packets,
            "enqueued_packets": self.enqueued_packets,
            "parse_errors": self.parse_errors,
            "dropped_packets": self.dropped_packets,
            "queue_depth": self.queue_depth,
            "error": self._error,
        }
