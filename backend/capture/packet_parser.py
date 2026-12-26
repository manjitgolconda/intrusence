"""
Packet Parser — converts Scapy packets into privacy-preserving PacketMeta objects.

Supports IPv4 and IPv6 over TCP, UDP, ICMP, and ICMPv6.
Never stores application payloads, credentials, or raw packet bytes.
"""

from __future__ import annotations

import math
from typing import Any

from backend.flows.flow_record import PacketMeta


def parse_scapy_packet_detailed(pkt: Any, iface: str = "") -> tuple[PacketMeta | None, str]:
    """
    Extract PacketMeta from a Scapy packet with explicit exclusion/error classification.

    Returns (PacketMeta, "ok") or (None, reason) where reason is one of:
      "arp" | "non_ip" | "unsupported_l4" | "truncated_or_malformed" | "invalid_timestamp"
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6, ICMPv6Unknown
        from scapy.layers.l2 import ARP, Ether
    except Exception:
        return None, "truncated_or_malformed"

    try:
        raw_ts = getattr(pkt, "time", 0.0)
        ts = float(raw_ts)
        if not math.isfinite(ts) or ts <= 0:
            return None, "invalid_timestamp"

        wire_len = int(len(pkt))
        if wire_len <= 0:
            return None, "truncated_or_malformed"

        src_mac: str | None = None
        dst_mac: str | None = None
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            sm = getattr(eth, "src", None)
            dm = getattr(eth, "dst", None)
            if sm and str(sm).strip():
                src_mac = str(sm).strip().lower()
            if dm and str(dm).strip():
                dst_mac = str(dm).strip().lower()

        ip_id = -1
        tcp_seq = -1
        if pkt.haslayer(IP):
            ip = pkt[IP]
            ip_ver = 4
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            proto_num = int(ip.proto)
            ip_id = int(getattr(ip, "id", -1) if getattr(ip, "id", None) is not None else -1)
            ihl = int(getattr(ip, "ihl", 5) or 5)
            if ihl < 5:
                return None, "truncated_or_malformed"
            ip_hdr_len = ihl * 4
            ip_total_len = int(getattr(ip, "len", wire_len) or wire_len)
            if ip_total_len < ip_hdr_len:
                return None, "truncated_or_malformed"
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
            ip_ver = 6
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            proto_num = int(ip.nh)
            ip_hdr_len = 40
            plen = int(getattr(ip, "plen", 0) or 0)
            if plen < 0:
                return None, "truncated_or_malformed"
            ip_total_len = 40 + plen
        elif pkt.haslayer(ARP):
            return None, "arp"
        else:
            return None, "non_ip"

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            protocol = "TCP"
            proto_num = 6
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            dataofs = int(getattr(tcp, "dataofs", 5) or 5)
            if dataofs < 5:
                return None, "truncated_or_malformed"
            header_len = max(20, dataofs * 4)
            if getattr(ip, "len", None) is not None or (ip_ver == 6 and getattr(ip, "plen", None) is not None):
                payload_len = max(0, ip_total_len - ip_hdr_len - header_len)
            else:
                payload_len = max(0, len(tcp.payload))
            flags = str(tcp.flags)
            window = int(getattr(tcp, "window", -1))
            tcp_seq = int(getattr(tcp, "seq", -1) if getattr(tcp, "seq", None) is not None else -1)
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            protocol = "UDP"
            proto_num = 17
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            header_len = 8
            if getattr(udp, "len", None) is not None:
                udp_len = int(udp.len)
                if udp_len < 8:
                    return None, "truncated_or_malformed"
                payload_len = max(0, udp_len - 8)
            else:
                payload_len = max(0, len(udp.payload))
            flags = ""
            window = -1
        elif pkt.haslayer(ICMP):
            protocol = "ICMP"
            proto_num = 1
            src_port = 0
            dst_port = 0
            header_len = 8
            payload_len = max(0, ip_total_len - ip_hdr_len - 8)
            flags = ""
            window = -1
        elif ip_ver == 6 and (proto_num == 58 or pkt.haslayer(ICMPv6Unknown)):
            protocol = "ICMPv6"
            proto_num = 58
            src_port = 0
            dst_port = 0
            header_len = 8
            payload_len = max(0, ip_total_len - ip_hdr_len - 8)
            flags = ""
            window = -1
        else:
            return None, "unsupported_l4"

        if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535):
            return None, "truncated_or_malformed"
        if payload_len < 0 or header_len < 0:
            return None, "truncated_or_malformed"

        return (
            PacketMeta(
                ts=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                proto_num=proto_num,
                ip_version=ip_ver,
                length=wire_len,
                payload_len=payload_len,
                header_len=header_len,
                flags=flags,
                window=window,
                iface=iface,
                ip_id=ip_id,
                tcp_seq=tcp_seq,
                src_mac=src_mac,
                dst_mac=dst_mac,
            ),
            "ok",
        )
    except Exception:
        return None, "truncated_or_malformed"


def parse_scapy_packet(pkt: Any, iface: str = "") -> PacketMeta | None:
    """
    Extract PacketMeta from a Scapy packet.
    Returns None for non-IP, unsupported L4, or malformed packets.
    """
    meta, _ = parse_scapy_packet_detailed(pkt, iface=iface)
    return meta
