"""
Configurable Packet Filtering Engine.

Responsibilities:
- Validate PacketMeta structure and detect malformed packets.
- Identify confirmed duplicate capture records (same 5-tuple + length + flags within
  sub-millisecond window) while preserving legitimate TCP retransmissions (>5 ms).
- Classify inbound / outbound / internal / external direction using interface IPs + RFC1918/private checks.
- Apply configurable protocol, direction, scope, and self-service exclusions.
- Never silently discard packets solely for using standard ports (HTTP/HTTPS) or trusted IPs.
- Track separate counters: captured, processed, excluded, invalid, duplicate, dropped.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from backend.flows.flow_record import PacketMeta


@dataclass
class FilterConfig:
    protocols: set[str] = field(default_factory=lambda: {"TCP", "UDP", "ICMP", "ICMPV6"})
    directions: set[str] = field(default_factory=lambda: {"inbound", "outbound", "internal", "external"})
    exclude_loopback_service_ports: set[int] = field(default_factory=lambda: {8000, 5173})
    exclude_ips: set[str] = field(default_factory=set)
    dedup_window_s: float = 0.0005  # 500 us — catches Npcap/mirror capture dupes, preserves TCP retransmits

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocols": sorted(self.protocols),
            "directions": sorted(self.directions),
            "exclude_loopback_service_ports": sorted(self.exclude_loopback_service_ports),
            "exclude_ips": sorted(self.exclude_ips),
            "dedup_window_s": self.dedup_window_s,
        }


def _is_private(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


class PacketFilter:
    def __init__(self, config: FilterConfig | None = None, local_ips: set[str] | None = None) -> None:
        self.cfg = config or FilterConfig()
        # Normalize case so ICMPv6 / ICMPV6 always match
        self.cfg.protocols = {p.upper() for p in self.cfg.protocols}
        self.local_ips = set(local_ips or ())
        self._recent_sigs: "OrderedDict[tuple, float]" = OrderedDict()
        self._max_recent_sigs: int = 4096
        self.stats = {
            "captured": 0,
            "processed": 0,
            "excluded": 0,
            "invalid": 0,
            "duplicate": 0,
            "dropped": 0,
        }

    def set_local_ips(self, ips: set[str]) -> None:
        self.local_ips = set(ips)

    def update_config(self, **kwargs: Any) -> dict[str, Any]:
        if "protocols" in kwargs and kwargs["protocols"] is not None:
            self.cfg.protocols = {p.upper() for p in kwargs["protocols"]}
        if "directions" in kwargs and kwargs["directions"] is not None:
            self.cfg.directions = {d.lower() for d in kwargs["directions"]}
        if "exclude_loopback_service_ports" in kwargs and kwargs["exclude_loopback_service_ports"] is not None:
            self.cfg.exclude_loopback_service_ports = {int(p) for p in kwargs["exclude_loopback_service_ports"]}
        if "exclude_ips" in kwargs and kwargs["exclude_ips"] is not None:
            self.cfg.exclude_ips = {str(ip).strip() for ip in kwargs["exclude_ips"] if str(ip).strip()}
        return self.cfg.to_dict()

    def _classify_direction(self, pkt: PacketMeta) -> str:
        src = pkt.src_ip.split("%")[0]
        dst = pkt.dst_ip.split("%")[0]
        if self.local_ips:
            src_local = src in self.local_ips
            dst_local = dst in self.local_ips
            if src_local and dst_local:
                return "internal"
            if src_local:
                return "outbound"
            if dst_local:
                return "inbound"
        src_priv = _is_private(src)
        dst_priv = _is_private(dst)
        if src_priv and dst_priv:
            return "internal"
        if src_priv and not dst_priv:
            return "outbound"
        if not src_priv and dst_priv:
            return "inbound"
        return "external"

    def _is_duplicate(self, pkt: PacketMeta) -> bool:
        if self.cfg.dedup_window_s <= 0:
            return False
        # Include ip_id and tcp_seq so legitimate high-speed TCP burst packets
        # (same 5-tuple + length + ACK flag within 500 us on 1 Gbps Ethernet)
        # are NOT falsely dropped as capture duplicates.
        sig = (
            pkt.src_ip,
            pkt.dst_ip,
            pkt.src_port,
            pkt.dst_port,
            pkt.proto_num,
            pkt.length,
            pkt.flags,
            pkt.ip_id,
            pkt.tcp_seq,
        )
        prev_ts = self._recent_sigs.get(sig)
        if prev_ts is not None and abs(pkt.ts - prev_ts) <= self.cfg.dedup_window_s:
            return True
        self._recent_sigs[sig] = pkt.ts
        self._recent_sigs.move_to_end(sig)
        while len(self._recent_sigs) > self._max_recent_sigs:
            self._recent_sigs.popitem(last=False)
        return False

    def evaluate(self, pkt: PacketMeta | None) -> tuple[bool, str]:
        """
        Evaluate a packet. Mutates pkt.direction when valid.
        Returns (accepted, reason).
        """
        self.stats["captured"] += 1
        if pkt is None or not pkt.src_ip or not pkt.dst_ip or pkt.length <= 0 or pkt.ts <= 0:
            self.stats["invalid"] += 1
            return False, "invalid"

        if pkt.protocol.upper() not in self.cfg.protocols:
            self.stats["excluded"] += 1
            return False, "protocol_excluded"

        # Exclude monitoring dashboard / API loopback self-traffic when configured
        if (
            self.cfg.exclude_loopback_service_ports
            and pkt.src_ip in ("127.0.0.1", "::1")
            and pkt.dst_ip in ("127.0.0.1", "::1")
            and (pkt.src_port in self.cfg.exclude_loopback_service_ports or pkt.dst_port in self.cfg.exclude_loopback_service_ports)
        ):
            self.stats["excluded"] += 1
            return False, "monitoring_service_excluded"

        if self.cfg.exclude_ips and (pkt.src_ip in self.cfg.exclude_ips or pkt.dst_ip in self.cfg.exclude_ips):
            self.stats["excluded"] += 1
            return False, "ip_excluded"

        if self._is_duplicate(pkt):
            self.stats["duplicate"] += 1
            return False, "duplicate"

        pkt.direction = self._classify_direction(pkt)
        if pkt.direction not in self.cfg.directions:
            self.stats["excluded"] += 1
            return False, "direction_excluded"

        self.stats["processed"] += 1
        return True, "ok"

    def record_drop(self) -> None:
        self.stats["dropped"] += 1

    def get_stats(self) -> dict[str, int]:
        return dict(self.stats)

    def reset_stats(self) -> None:
        for k in self.stats:
            self.stats[k] = 0
        self._recent_sigs.clear()
