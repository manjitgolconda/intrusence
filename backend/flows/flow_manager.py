"""
FlowManager — bounded, thread-confined bidirectional flow table.

* 5-tuple key normalised so both directions map to the same flow.
* Forward direction = direction of the first packet observed.
* Termination: TCP FIN in both directions / RST, idle timeout, max active duration,
  flow-table eviction (oldest idle first) when the table is full.
* Long-running flows emit periodic partial summaries (kept separate from completed flows).
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from dataclasses import dataclass

from backend.flows.feature_schema import (
    DEFAULT_ACTIVITY_TIMEOUT_US,
    DEFAULT_FLOW_IDLE_TIMEOUT_S,
    DEFAULT_FLOW_MAX_DURATION_S,
)
from backend.flows.flow_record import FlowRecord, PacketMeta


@dataclass
class FlowConfig:
    idle_timeout_s: float = DEFAULT_FLOW_IDLE_TIMEOUT_S
    max_duration_s: float = DEFAULT_FLOW_MAX_DURATION_S
    max_flows: int = 50_000
    activity_timeout_us: float = DEFAULT_ACTIVITY_TIMEOUT_US
    partial_report_interval_s: float = 60.0
    tcp_close_grace_s: float = 1.0      # wait briefly for final ACK after FIN/FIN or RST


def _key(p: PacketMeta) -> tuple:
    a = (p.src_ip, p.src_port)
    b = (p.dst_ip, p.dst_port)
    return (p.proto_num,) + ((a + b) if a <= b else (b + a))


class FlowManager:
    def __init__(self, config: FlowConfig | None = None) -> None:
        self.cfg = config or FlowConfig()
        self._flows: "OrderedDict[tuple, FlowRecord]" = OrderedDict()
        self.completed_total = 0
        self.evicted_total = 0
        self.created_total = 0

    # ------------------------------------------------------------------ packets
    def process_packet(self, pkt: PacketMeta) -> list[FlowRecord]:
        """Add a packet; returns flows completed as a side-effect (e.g. new SYN on closed key)."""
        done: list[FlowRecord] = []
        key = _key(pkt)
        flow = self._flows.get(key)

        if flow is not None:
            # Timeouts evaluated lazily per packet too (timestamp-preserving for PCAP replay)
            if pkt.ts - flow.last_ts > self.cfg.idle_timeout_s:
                done.append(self._finish(key, "idle_timeout"))
                flow = None
            elif pkt.ts - flow.start_ts > self.cfg.max_duration_s:
                done.append(self._finish(key, "max_duration"))
                flow = None
            elif flow.state in ("CLOSED", "RESET") and "S" in (pkt.flags or "") and "A" not in (pkt.flags or ""):
                done.append(self._finish(key, "tcp_fin" if flow.state == "CLOSED" else "tcp_rst"))
                flow = None

        if flow is None:
            if len(self._flows) >= self.cfg.max_flows:
                oldest_key = next(iter(self._flows))
                done.append(self._finish(oldest_key, "evicted_table_full"))
                self.evicted_total += 1
            flow = FlowRecord(
                flow_id=self._make_id(pkt),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                proto_num=pkt.proto_num,
                start_ts=pkt.ts,
                last_ts=pkt.ts,
                iface=pkt.iface,
            )
            flow.last_reported_ts = pkt.ts
            self._flows[key] = flow
            self.created_total += 1

        is_forward = pkt.src_ip == flow.src_ip and pkt.src_port == flow.src_port
        flow.add_packet(pkt, is_forward, self.cfg.activity_timeout_us)
        self._flows.move_to_end(key)  # LRU order = least recently active first
        return done

    # ------------------------------------------------------------------ timers
    def expire(self, now: float) -> tuple[list[FlowRecord], list[FlowRecord]]:
        """Return (completed_flows, partial_snapshots) at time `now` (epoch seconds)."""
        done: list[FlowRecord] = []
        partial: list[FlowRecord] = []
        for key in list(self._flows.keys()):
            flow = self._flows[key]
            if flow.state in ("CLOSED", "RESET") and now - flow.last_ts >= self.cfg.tcp_close_grace_s:
                done.append(self._finish(key, "tcp_fin" if flow.state == "CLOSED" else "tcp_rst"))
            elif now - flow.last_ts > self.cfg.idle_timeout_s:
                done.append(self._finish(key, "idle_timeout"))
            elif now - flow.start_ts > self.cfg.max_duration_s:
                done.append(self._finish(key, "max_duration"))
            elif now - flow.last_reported_ts >= self.cfg.partial_report_interval_s:
                flow.last_reported_ts = now
                partial.append(flow)
        return done, partial

    def flush_all(self, reason: str = "capture_stopped") -> list[FlowRecord]:
        return [self._finish(k, reason) for k in list(self._flows.keys())]

    # ------------------------------------------------------------------ helpers
    def _finish(self, key: tuple, reason: str) -> FlowRecord:
        flow = self._flows.pop(key)
        flow.termination_reason = reason
        self.completed_total += 1
        return flow

    def _make_id(self, pkt: PacketMeta) -> str:
        raw = f"{pkt.proto_num}|{pkt.src_ip}|{pkt.src_port}|{pkt.dst_ip}|{pkt.dst_port}|{pkt.ts:.6f}"
        return hashlib.sha1(raw.encode()).hexdigest()[:16]

    @property
    def active_count(self) -> int:
        return len(self._flows)

    def snapshot(self, limit: int = 200) -> list[dict]:
        """Most recently active flows first."""
        items = list(self._flows.values())[-limit:]
        return [f.summary() for f in reversed(items)]
