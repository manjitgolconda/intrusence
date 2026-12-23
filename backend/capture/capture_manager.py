"""
CaptureManager — end-to-end Live Mode orchestrator.

Pipeline (dedicated background processing thread, never blocks FastAPI event loop):
  PacketCaptureWorker (Scapy AsyncSniffer)
    -> PacketFilter (validation, dedup, direction, exclusions)
    -> FlowManager (bidirectional 5-tuple flow reconstruction + timeouts)
    -> extract_features (exact 67-feature schema)
    -> predict_batch_flows (Stage 1 IsolationForest + Stage 2 RandomForest + Risk + Explainability)
    -> write_event_to_db (TrafficEvent + NetworkFlow + Correlated Incident & Alert)
    -> ws_manager.broadcast_threadsafe (~1s batched stats/traffic/flows + immediate alerts)

Also maintains bounded in-memory packet metadata ring buffer (for Live Traffic Monitor)
and per-second telemetry without storing raw packet payloads.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

import psutil

from backend.capture.interface_manager import get_interface, get_interface_local_ips
from backend.capture.packet_capture import PacketCaptureWorker
from backend.capture.packet_filter import FilterConfig, PacketFilter
from backend.db import session as db_session
from backend.db.models import MonitoringSession, NetworkFlow, TrafficStatistic
from backend.flows.feature_extractor import extract_features
from backend.flows.flow_manager import FlowConfig, FlowManager
from backend.flows.flow_record import FlowRecord, PacketMeta
from backend.ml.drift_monitor import drift_monitor
from backend.ml.model_manager import model_manager
from backend.services.inference_engine import predict_batch_flows, write_event_to_db
from backend.websocket.connection_manager import ws_manager

logger = logging.getLogger("ainids.capture.manager")


class CaptureManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.worker = PacketCaptureWorker(max_queue_size=8192)
        self.pfilter = PacketFilter(FilterConfig())
        self.fman = FlowManager(FlowConfig(idle_timeout_s=30.0, max_duration_s=300.0, tcp_close_grace_s=1.0))

        self._proc_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._session_id: int | None = None
        self._alert_threshold: int = 25
        self._selected_interface: str = ""
        self._started_by: str = ""

        # Bounded visual packet metadata ring buffer (no payloads)
        self._recent_packets: deque[dict[str, Any]] = deque(maxlen=500)
        self._recent_packets_lock = threading.Lock()

        # Live counters & 1-second rolling telemetry
        self._window_pkts = 0
        self._window_bytes = 0
        self._window_in_bytes = 0
        self._window_out_bytes = 0
        self._packets_per_sec = 0.0
        self._bytes_per_sec = 0.0
        self._total_in_bytes = 0
        self._total_out_bytes = 0
        self._normal_flows = 0
        self._suspicious_flows = 0
        self._unavailable_flows = 0
        self._protocol_counts: Counter[str] = Counter()
        self._observed_ips: set[str] = set()
        self._extraction_latency_ms = 0.0
        self._inference_latency_ms = 0.0
        self._db_write_latency_ms = 0.0
        self._last_tick = time.time()
        self._last_stat_persist = time.time()
        self._pending_completed: list[FlowRecord] = []

    # ------------------------------------------------------------------ lifecycle
    def select_interface(self, iface_name: str) -> dict[str, Any]:
        info = get_interface(iface_name)
        if not info:
            return {"success": False, "message": f"Interface '{iface_name}' not found."}
        self._selected_interface = info["name"]
        return {"success": True, "interface": info}

    def start(self, iface_name: str | None = None, started_by: str = "admin", alert_threshold: int = 25) -> dict[str, Any]:
        with self._lock:
            if self.worker.state in ("RUNNING", "PAUSED"):
                return {"success": False, "message": f"Live monitoring already active on '{self.worker.interface}'."}

            target = iface_name or self._selected_interface
            if not target:
                return {"success": False, "message": "No network interface selected."}

            info = get_interface(target)
            if not info:
                return {"success": False, "message": f"Interface '{target}' not found."}
            if not info["capture_supported"]:
                return {"success": False, "message": f"Interface '{target}' does not support packet capture (check Npcap/permissions)."}

            self._selected_interface = info["name"]
            self._started_by = started_by
            self._alert_threshold = alert_threshold
            self.pfilter.set_local_ips(get_interface_local_ips(info["name"]))
            self.pfilter.reset_stats()
            self.fman = FlowManager(FlowConfig(idle_timeout_s=30.0, max_duration_s=300.0, tcp_close_grace_s=1.0))

            # Reset live counters
            self._window_pkts = self._window_bytes = self._window_in_bytes = self._window_out_bytes = 0
            self._packets_per_sec = self._bytes_per_sec = 0.0
            self._total_in_bytes = self._total_out_bytes = 0
            self._normal_flows = self._suspicious_flows = self._unavailable_flows = 0
            self._protocol_counts.clear()
            self._observed_ips.clear()
            self._pending_completed.clear()
            with self._recent_packets_lock:
                self._recent_packets.clear()

            res = self.worker.start(info["name"])
            if not res["success"]:
                return res

            # Create DB MonitoringSession
            if db_session.SessionLocal is not None:
                db = db_session.SessionLocal()
                try:
                    sess = MonitoringSession(
                        mode="live",
                        interface_name=info["name"],
                        started_by=started_by,
                        started_at=datetime.now(timezone.utc),
                    )
                    db.add(sess)
                    db.commit()
                    db.refresh(sess)
                    self._session_id = sess.id
                finally:
                    db.close()

            self._stop_event.clear()
            self._last_tick = time.time()
            self._last_stat_persist = time.time()
            self._proc_thread = threading.Thread(
                target=self._processing_loop,
                name="intrusence-live-processor",
                daemon=True,
            )
            self._proc_thread.start()
            return {
                "success": True,
                "session_id": self._session_id,
                "interface": info["name"],
                "monitoring_scope": info["monitoring_scope"],
                "models_loaded": model_manager.loaded,
                "message": f"Live monitoring started on {info['name']}",
            }

    def pause(self) -> dict[str, Any]:
        return self.worker.pause()

    def resume(self) -> dict[str, Any]:
        return self.worker.resume()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            res = self.worker.stop()
            self._stop_event.set()
            if self._proc_thread and self._proc_thread.is_alive():
                self._proc_thread.join(timeout=5.0)
            self._proc_thread = None

            # Flush remaining flows so nothing is silently lost
            remaining = self.fman.flush_all(reason="capture_stopped")
            if remaining:
                self._process_completed_flows(remaining)

            if self._session_id and db_session.SessionLocal is not None:
                db = db_session.SessionLocal()
                try:
                    sess = db.query(MonitoringSession).filter(MonitoringSession.id == self._session_id).first()
                    if sess:
                        sess.stopped_at = datetime.now(timezone.utc)
                        sess.packets_observed = self.pfilter.stats["processed"]
                        sess.flows_analyzed = self._normal_flows + self._suspicious_flows
                        sess.attacks_detected = self._suspicious_flows
                        sess.dropped_packets = self.worker.dropped_packets
                        db.commit()
                finally:
                    db.close()
                self._session_id = None

            return res

    # ------------------------------------------------------------------ worker loop
    def _processing_loop(self) -> None:
        q = self.worker.get_queue()
        while not self._stop_event.is_set():
            try:
                pkt = q.get(timeout=0.25)
            except queue.Empty:
                pkt = None

            if pkt is not None:
                ok, _ = self.pfilter.evaluate(pkt)
                if ok:
                    self._record_packet_metrics(pkt)
                    done = self.fman.process_packet(pkt)
                    if done:
                        self._pending_completed.extend(done)

            now = time.time()
            # Batch-infer completed flows when batch is ready or every 1s
            if len(self._pending_completed) >= 16 or (now - self._last_tick >= 1.0):
                expired, _partial = self.fman.expire(now)
                if expired:
                    self._pending_completed.extend(expired)
                if self._pending_completed:
                    batch = self._pending_completed[:64]
                    self._pending_completed = self._pending_completed[64:]
                    self._process_completed_flows(batch)

            if now - self._last_tick >= 1.0:
                elapsed = max(now - self._last_tick, 0.1)
                self._packets_per_sec = round(self._window_pkts / elapsed, 2)
                self._bytes_per_sec = round(self._window_bytes / elapsed, 2)
                self._window_pkts = 0
                self._window_bytes = 0
                self._window_in_bytes = 0
                self._window_out_bytes = 0
                self._last_tick = now

                # Push batched ~1s WebSocket updates
                self._broadcast_tick()

                # Persist aggregated traffic_statistics every 10s
                if now - self._last_stat_persist >= 10.0:
                    self._persist_stat_snapshot()
                    self._last_stat_persist = now

    def _record_packet_metrics(self, pkt: PacketMeta) -> None:
        self._window_pkts += 1
        self._window_bytes += pkt.length
        self._protocol_counts[pkt.protocol] += 1
        if len(self._observed_ips) < 5000:
            self._observed_ips.add(pkt.src_ip)
            self._observed_ips.add(pkt.dst_ip)
        if pkt.direction == "inbound":
            self._window_in_bytes += pkt.length
            self._total_in_bytes += pkt.length
        elif pkt.direction == "outbound":
            self._window_out_bytes += pkt.length
            self._total_out_bytes += pkt.length

        entry = {
            "timestamp": datetime.fromtimestamp(pkt.ts, tz=timezone.utc).strftime("%H:%M:%S.%f")[:-3],
            "src_ip": pkt.src_ip,
            "dst_ip": pkt.dst_ip,
            "src_port": pkt.src_port,
            "dst_port": pkt.dst_port,
            "protocol": pkt.protocol,
            "length": pkt.length,
            "direction": pkt.direction,
            "flags": pkt.flags,
            "iface": pkt.iface,
        }
        with self._recent_packets_lock:
            self._recent_packets.append(entry)

    def _process_completed_flows(self, flows: list[FlowRecord]) -> None:
        if not flows:
            return

        t0 = time.perf_counter()
        batch_inputs = [(f.summary(), extract_features(f)) for f in flows]
        self._extraction_latency_ms = round((time.perf_counter() - t0) * 1000.0 / len(flows), 3)

        if db_session.SessionLocal is None:
            return

        db = db_session.SessionLocal()
        try:
            t1 = time.perf_counter()
            preds = predict_batch_flows(batch_inputs, data_source="live", db=db)
            self._inference_latency_ms = round((time.perf_counter() - t1) * 1000.0 / len(flows), 3)

            t2 = time.perf_counter()
            urgent_alerts: list[dict[str, Any]] = []
            for flow, (_, feats), pred in zip(flows, batch_inputs, preds):
                start_dt = datetime.fromtimestamp(flow.start_ts, tz=timezone.utc) if flow.start_ts > 0 else datetime.now(timezone.utc)
                end_dt = datetime.fromtimestamp(flow.last_ts, tz=timezone.utc) if flow.last_ts > 0 else datetime.now(timezone.utc)

                db.add(NetworkFlow(
                    flow_id=flow.flow_id,
                    session_id=self._session_id,
                    started_at=start_dt,
                    ended_at=end_dt,
                    duration_s=round(flow.duration_s, 6),
                    source_ip=flow.src_ip,
                    destination_ip=flow.dst_ip,
                    source_port=flow.src_port,
                    destination_port=flow.dst_port,
                    protocol=flow.protocol,
                    fwd_packets=flow.fwd_pkts,
                    bwd_packets=flow.bwd_pkts,
                    fwd_bytes=flow.fwd_bytes_wire,
                    bwd_bytes=flow.bwd_bytes_wire,
                    state=flow.state,
                    termination_reason=flow.termination_reason,
                    is_partial=False,
                    data_source="live",
                    iface=flow.iface,
                    features_json={k: round(float(v), 6) for k, v in feats.items()},
                    preprocessing_status=pred.get("data_quality"),
                    inference_latency_ms=pred.get("inference_latency_ms"),
                    model_version=pred.get("model_version"),
                ))

                _, inc, al = write_event_to_db(
                    db=db,
                    result=pred,
                    packet_count=flow.total_packets,
                    byte_count=flow.total_bytes,
                    source_port=flow.src_port,
                    destination_port=flow.dst_port,
                    session_id=self._session_id,
                    alert_threshold=self._alert_threshold,
                    timestamp=end_dt,
                    commit=False,
                )

                if pred["prediction"] == "BENIGN":
                    self._normal_flows += 1
                elif pred["prediction"] == "UNAVAILABLE":
                    self._unavailable_flows += 1
                else:
                    self._suspicious_flows += 1
                    if al is not None:
                        urgent_alerts.append({
                            "id": al.id,
                            "incident_id": inc.id if inc else None,
                            "attack_type": al.attack_type,
                            "severity": al.severity,
                            "risk_score": al.risk_score,
                            "source_ip": al.source_ip,
                            "destination_ip": al.destination_ip,
                            "data_source": "live",
                            "timestamp": end_dt.strftime("%Y-%m-%d %H:%M:%S"),
                        })

            db.commit()
            self._db_write_latency_ms = round((time.perf_counter() - t2) * 1000.0, 3)

            # Observe live batch in passive drift monitor (never retrains automatically)
            if model_manager.preprocessor is not None:
                drift_monitor.observe_batch(
                    [feats for _, feats in batch_inputs],
                    preds,
                    model_manager.preprocessor.features,
                )

            for alert_payload in urgent_alerts:
                ws_manager.broadcast_threadsafe("alerts", alert_payload)
        except Exception as exc:
            db.rollback()
            logger.error("Error persisting live flow batch: %s", exc, exc_info=True)
        finally:
            db.close()

    def _persist_stat_snapshot(self) -> None:
        if db_session.SessionLocal is None:
            return
        db = db_session.SessionLocal()
        try:
            db.add(TrafficStatistic(
                data_source="live",
                packets_per_sec=self._packets_per_sec,
                bytes_per_sec=self._bytes_per_sec,
                inbound_bytes=self._total_in_bytes,
                outbound_bytes=self._total_out_bytes,
                active_flows=self.fman.active_count,
                completed_flows=self.fman.completed_total,
                normal_flows=self._normal_flows,
                suspicious_flows=self._suspicious_flows,
                protocol_counts=dict(self._protocol_counts),
            ))
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("Failed persisting traffic_statistics: %s", exc)
        finally:
            db.close()

    def _broadcast_tick(self) -> None:
        ws_manager.broadcast_threadsafe("statistics", self.get_live_stats())
        ws_manager.broadcast_threadsafe("flows", {"active": self.fman.snapshot(limit=50), "active_count": self.fman.active_count})
        with self._recent_packets_lock:
            sample = list(self._recent_packets)[-25:]
        ws_manager.broadcast_threadsafe("traffic", {"packets": list(reversed(sample))})
        ws_manager.broadcast_threadsafe("system-health", {
            "cpu_percent": psutil.cpu_percent(interval=None),
            "ram_percent": psutil.virtual_memory().percent,
            "capture_state": self.worker.state,
            "queue_depth": self.worker.queue_depth,
            "dropped_packets": self.worker.dropped_packets,
            "active_flows": self.fman.active_count,
            "inference_latency_ms": self._inference_latency_ms,
        })

    # ------------------------------------------------------------------ queries
    def get_recent_packets(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._recent_packets_lock:
            items = list(self._recent_packets)[-limit:]
        return list(reversed(items))

    def get_live_stats(self) -> dict[str, Any]:
        fstats = self.pfilter.get_stats()
        fstats["dropped"] = self.worker.dropped_packets
        return {
            "mode": "LIVE" if self.worker.state in ("RUNNING", "PAUSED") else "IDLE",
            "capture": self.worker.status(),
            "selected_interface": self._selected_interface,
            "session_id": self._session_id,
            "filter_stats": fstats,
            "filter_config": self.pfilter.cfg.to_dict(),
            "packets_per_sec": self._packets_per_sec,
            "bytes_per_sec": self._bytes_per_sec,
            "inbound_bytes": self._total_in_bytes,
            "outbound_bytes": self._total_out_bytes,
            "active_flows": self.fman.active_count,
            "completed_flows": self.fman.completed_total,
            "evicted_flows": self.fman.evicted_total,
            "normal_flows": self._normal_flows,
            "suspicious_flows": self._suspicious_flows,
            "unavailable_flows": self._unavailable_flows,
            "observed_devices": len(self._observed_ips),
            "protocol_counts": dict(self._protocol_counts),
            "latencies_ms": {
                "extraction": self._extraction_latency_ms,
                "inference": self._inference_latency_ms,
                "db_write": self._db_write_latency_ms,
            },
            "models_loaded": model_manager.loaded,
        }


# Process-wide singleton
capture_manager = CaptureManager()
