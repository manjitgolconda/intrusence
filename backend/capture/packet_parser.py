"""
Packet Parser — converts Scapy packets into privacy-preserving PacketMeta objects.

Supports IPv4 and IPv6 over TCP, UDP, ICMP, and ICMPv6.
Never stores application payloads, credentials, or raw packet bytes.
"""

from __future__ import annotations

from typing import Any

from backend.flows.flow_record import PacketMeta


def parse_scapy_packet(pkt: Any, iface: str = "") -> PacketMeta | None:
    """
    Extract PacketMeta from a Scapy packet.
    Returns None for non-IP or malformed packets.
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6, ICMPv6Unknown
    except Exception:
        return None

    try:
        ts = float(getattr(pkt, "time", 0.0))
        if ts <= 0:
            return None
        wire_len = int(len(pkt))

        if pkt.haslayer(IP):
            ip = pkt[IP]
            ip_ver = 4
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            proto_num = int(ip.proto)
            ip_hdr_len = int(getattr(ip, "ihl", 5) or 5) * 4
            ip_total_len = int(getattr(ip, "len", wire_len) or wire_len)
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
            ip_ver = 6
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            proto_num = int(ip.nh)
            ip_hdr_len = 40
            ip_total_len = 40 + int(getattr(ip, "plen", 0) or 0)
        else:
            return None

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            protocol = "TCP"
            proto_num = 6
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            header_len = max(20, int(getattr(tcp, "dataofs", 5) or 5) * 4)
            if getattr(ip, "len", None) is not None or (ip_ver == 6 and getattr(ip, "plen", None) is not None):
                payload_len = max(0, ip_total_len - ip_hdr_len - header_len)
            else:
                payload_len = len(tcp.payload)
            flags = str(tcp.flags)
            window = int(getattr(tcp, "window", -1))
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            protocol = "UDP"
            proto_num = 17
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            header_len = 8
            if getattr(udp, "len", None) is not None:
                payload_len = max(0, int(udp.len) - 8)
            else:
                payload_len = len(udp.payload)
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
            return None

        return PacketMeta(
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
        )
    except Exception:
        return None
