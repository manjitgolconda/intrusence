"""
FlowRecord — incremental bidirectional flow state with CIC-IDS2017-compatible statistics.

All statistics are updated per packet in O(1) using Welford's algorithm so long-lived
flows do not keep per-packet lists in memory.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field


class RunningStats:
    """Welford running mean/variance with min/max/sum (population std, like CICFlowMeter)."""

    __slots__ = ("n", "mean", "m2", "min", "max", "total")

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min = 0.0
        self.max = 0.0
        self.total = 0.0

    def add(self, x: float) -> None:
        self.n += 1
        self.total += x
        if self.n == 1:
            self.min = self.max = x
        else:
            if x < self.min:
                self.min = x
            if x > self.max:
                self.max = x
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)

    @property
    def variance(self) -> float:
        # CICFlowMeter uses Apache Commons SummaryStatistics -> sample variance (n-1)
        return self.m2 / (self.n - 1) if self.n > 1 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)


@dataclass(slots=True)
class PacketMeta:
    """Privacy-preserving packet metadata (no payload contents are stored)."""

    ts: float                 # epoch seconds (float, microsecond precision)
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str             # TCP / UDP / ICMP / ICMPv6
    proto_num: int
    ip_version: int
    length: int               # full frame/IP length on the wire
    payload_len: int          # transport payload length
    header_len: int           # transport header length
    flags: str = ""           # TCP flags letters e.g. "SA"
    window: int = -1          # TCP window (or -1)
    iface: str = ""
    direction: str = ""       # inbound / outbound / internal / external (set by filter)
    ip_id: int = -1           # IPv4 Identification header field (for exact duplicate detection)
    tcp_seq: int = -1         # TCP sequence number (for exact duplicate detection; preserves bursts)
    src_mac: str | None = None  # L2 source MAC when genuinely visible (Ether layer)
    dst_mac: str | None = None  # L2 destination MAC when genuinely visible (Ether layer)


@dataclass
class FlowRecord:
    flow_id: str
    src_ip: str               # forward-direction source (initiator as first seen)
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    proto_num: int
    start_ts: float
    last_ts: float
    iface: str = ""

    fwd_pkts: int = 0
    bwd_pkts: int = 0
    fwd_len: RunningStats = field(default_factory=RunningStats)
    bwd_len: RunningStats = field(default_factory=RunningStats)
    all_len: RunningStats = field(default_factory=RunningStats)
    flow_iat: RunningStats = field(default_factory=RunningStats)
    fwd_iat: RunningStats = field(default_factory=RunningStats)
    bwd_iat: RunningStats = field(default_factory=RunningStats)
    active: RunningStats = field(default_factory=RunningStats)
    idle: RunningStats = field(default_factory=RunningStats)

    fwd_header_bytes: int = 0
    bwd_header_bytes: int = 0
    fwd_bytes_wire: int = 0
    bwd_bytes_wire: int = 0
    min_seg_size_fwd: int = -1
    act_data_pkt_fwd: int = 0
    init_win_fwd: int = -1
    init_win_bwd: int = -1

    fwd_psh: int = 0
    bwd_psh: int = 0
    fwd_urg: int = 0
    bwd_urg: int = 0
    flag_counts: dict = field(default_factory=lambda: {k: 0 for k in "FSRPAUEC"})

    last_fwd_ts: float = -1.0
    last_bwd_ts: float = -1.0
    active_start: float = 0.0
    active_end: float = 0.0

    fin_fwd: bool = False
    fin_bwd: bool = False
    rst_seen: bool = False
    syn_fin_same_packet: int = 0
    syn_rst_same_packet: int = 0
    null_flag_packets: int = 0
    syn_ack_seen: bool = False
    state: str = "NEW"
    termination_reason: str = ""
    last_reported_ts: float = 0.0
    src_mac: str | None = None
    dst_mac: str | None = None

    def __post_init__(self) -> None:
        self.active_start = self.start_ts
        self.active_end = self.start_ts

    # ------------------------------------------------------------------ update
    def add_packet(self, pkt: PacketMeta, is_forward: bool, activity_timeout_us: float) -> None:
        ts_us = pkt.ts * 1e6
        if self.fwd_pkts + self.bwd_pkts > 0:
            self.flow_iat.add(max(0.0, ts_us - self.last_ts * 1e6))

        # Active / idle periods (CICFlowMeter updateActiveIdleTime)
        gap = ts_us - self.active_end * 1e6
        if gap > activity_timeout_us:
            dur = max(0.0, (self.active_end - self.active_start) * 1e6)
            if dur > 0:
                self.active.add(dur)
            self.idle.add(gap)
            self.active_start = pkt.ts
        if pkt.ts >= self.active_end:
            self.active_end = pkt.ts

        self.all_len.add(pkt.payload_len)
        flags = pkt.flags or ""
        for ch in flags:
            if ch in self.flag_counts:
                self.flag_counts[ch] += 1

        if is_forward:
            if self.src_mac is None and pkt.src_mac:
                self.src_mac = pkt.src_mac
            if self.dst_mac is None and pkt.dst_mac:
                self.dst_mac = pkt.dst_mac
            if self.last_fwd_ts >= 0:
                self.fwd_iat.add(max(0.0, ts_us - self.last_fwd_ts * 1e6))
            self.last_fwd_ts = pkt.ts
            self.fwd_pkts += 1
            self.fwd_len.add(pkt.payload_len)
            self.fwd_header_bytes += pkt.header_len
            self.fwd_bytes_wire += pkt.length
            if pkt.payload_len >= 1:
                self.act_data_pkt_fwd += 1
            if self.min_seg_size_fwd < 0 or pkt.header_len < self.min_seg_size_fwd:
                self.min_seg_size_fwd = pkt.header_len
            if self.init_win_fwd < 0 and pkt.window >= 0:
                self.init_win_fwd = pkt.window
            if "P" in flags:
                self.fwd_psh += 1
            if "U" in flags:
                self.fwd_urg += 1
            if "F" in flags:
                self.fin_fwd = True
        else:
            if self.last_bwd_ts >= 0:
                self.bwd_iat.add(max(0.0, ts_us - self.last_bwd_ts * 1e6))
            self.last_bwd_ts = pkt.ts
            self.bwd_pkts += 1
            self.bwd_len.add(pkt.payload_len)
            self.bwd_header_bytes += pkt.header_len
            self.bwd_bytes_wire += pkt.length
            if self.init_win_bwd < 0 and pkt.window >= 0:
                self.init_win_bwd = pkt.window
            if "P" in flags:
                self.bwd_psh += 1
            if "U" in flags:
                self.bwd_urg += 1
            if "F" in flags:
                self.fin_bwd = True

        if "R" in flags:
            self.rst_seen = True
        if self.protocol == "TCP":
            if "S" in flags and "F" in flags:
                self.syn_fin_same_packet += 1
            if "S" in flags and "R" in flags:
                self.syn_rst_same_packet += 1
            if not flags:
                self.null_flag_packets += 1
            if "S" in flags and "A" in flags:
                self.syn_ack_seen = True
        self._update_state(flags)
        if pkt.ts >= self.last_ts:
            self.last_ts = pkt.ts

    def _update_state(self, flags: str) -> None:
        if self.protocol != "TCP":
            self.state = "ACTIVE"
            return
        if self.rst_seen:
            self.state = "RESET"
        elif self.fin_fwd and self.fin_bwd:
            self.state = "CLOSED"
        elif self.fin_fwd or self.fin_bwd:
            self.state = "CLOSING"
        elif "S" in flags and "A" in flags:
            self.state = "SYN_ACK"
        elif "S" in flags and self.state == "NEW":
            self.state = "SYN_SENT"
        elif self.state in ("SYN_ACK", "SYN_SENT") and "A" in flags:
            self.state = "ESTABLISHED"
        elif self.state == "NEW":
            self.state = "ESTABLISHED"  # mid-stream pickup

    # ------------------------------------------------------------------ summary
    @property
    def total_packets(self) -> int:
        return self.fwd_pkts + self.bwd_pkts

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes_wire + self.bwd_bytes_wire

    @property
    def duration_s(self) -> float:
        return max(0.0, self.last_ts - self.start_ts)

    def summary(self) -> dict:
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_ts": self.start_ts,
            "last_ts": self.last_ts,
            "duration_s": round(self.duration_s, 6),
            "fwd_packets": self.fwd_pkts,
            "bwd_packets": self.bwd_pkts,
            "fwd_bytes": self.fwd_bytes_wire,
            "bwd_bytes": self.bwd_bytes_wire,
            "state": self.state,
            "termination_reason": self.termination_reason,
            "syn_fin_same_packet": self.syn_fin_same_packet,
            "syn_rst_same_packet": self.syn_rst_same_packet,
            "null_flag_packets": self.null_flag_packets,
            "syn_ack_seen": self.syn_ack_seen,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "iface": self.iface,
        }
