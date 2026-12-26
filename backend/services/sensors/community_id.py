"""
Standard Community ID v1 Flow Hashing (Corelight / Suricata / Zeek compatible).

Produces deterministic, canonical bidirectional flow hashes ("1:<base64(sha1)>")
for IPv4/IPv6 TCP, UDP, ICMP, and ICMPv6 so Intrusence, Suricata, and Zeek agree
on exact flow identity regardless of packet direction.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct

PROTO_MAP: dict[str, int] = {
    "ICMP": 1,
    "TCP": 6,
    "UDP": 17,
    "ICMPV6": 58,
    "ICMP6": 58,
}


def compute_community_id(
    src_ip: str | None,
    dst_ip: str | None,
    protocol: str | int | None,
    src_port: int | None = None,
    dst_port: int | None = None,
    seed: int = 0,
) -> str | None:
    """Return Community ID v1 string ('1:...') or None if inputs are invalid."""
    if not src_ip or not dst_ip or protocol is None:
        return None
    try:
        ip_a = ipaddress.ip_address(str(src_ip).strip())
        ip_b = ipaddress.ip_address(str(dst_ip).strip())
    except ValueError:
        return None
    if ip_a.version != ip_b.version:
        return None

    if isinstance(protocol, int):
        proto_num = protocol
    else:
        proto_num = PROTO_MAP.get(str(protocol).strip().upper(), -1)
    if proto_num < 0 or proto_num > 255:
        return None

    has_ports = proto_num in (1, 6, 17, 58) and src_port is not None and dst_port is not None
    pa = int(src_port) if has_ports else 0
    pb = int(dst_port) if has_ports else 0
    if not (0 <= pa <= 65535 and 0 <= pb <= 65535):
        return None

    a_bytes = ip_a.packed
    b_bytes = ip_b.packed

    # Canonical bidirectional ordering per Community ID v1 spec
    if (a_bytes, pa) > (b_bytes, pb):
        a_bytes, b_bytes = b_bytes, a_bytes
        pa, pb = pb, pa

    h = hashlib.sha1()
    h.update(struct.pack("!H", int(seed) & 0xFFFF))
    h.update(a_bytes)
    h.update(b_bytes)
    h.update(struct.pack("!BB", proto_num, 0))
    if has_ports:
        h.update(struct.pack("!HH", pa, pb))
    return "1:" + base64.b64encode(h.digest()).decode("ascii")
