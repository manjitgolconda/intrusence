"""
Network Interface Manager — discovers authorised local network adapters using psutil + Scapy.

Classifies Wi-Fi, Ethernet, Virtual, and Loopback adapters, reports link status,
IPv4/IPv6 addresses, link speed, TX/RX byte counters, capture capability, and honest
monitoring-scope descriptions (never claims automatic visibility across other devices).
"""

from __future__ import annotations

import logging
import platform
import socket
from pathlib import Path
from typing import Any

import psutil

logger = logging.getLogger("ainids.capture.interfaces")


def _classify_adapter(name: str, description: str) -> tuple[str, str]:
    """Return (adapter_type, monitoring_scope_description)."""
    text = f"{name} {description}".lower()
    if "loopback" in text or name.lower() in ("lo", "lo0"):
        return (
            "loopback",
            "Local loopback only (traffic originating and terminating on this host).",
        )
    if any(k in text for k in ("virtual", "vmware", "virtualbox", "hyper-v", "vethernet", "docker", "wsl", "tap", "tun", "wan miniport", "wi-fi direct", "bluetooth")):
        return (
            "virtual",
            "Virtual/auxiliary adapter — captures traffic traversing this virtual interface only.",
        )
    if any(k in text for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11")):
        return (
            "wifi",
            "Host Wi-Fi adapter — captures traffic visible to this host interface only (not other devices on the WLAN).",
        )
    return (
        "ethernet",
        "Wired Ethernet adapter — captures traffic visible to this host interface, or network-wide traffic if attached to an authorised SPAN/mirror port or gateway.",
    )


def check_capture_environment() -> dict[str, Any]:
    """Check whether Scapy and Npcap/Libpcap are available on this host."""
    os_name = platform.system()
    scapy_ok = False
    scapy_version = None
    driver_ok = False
    driver_detail = ""

    try:
        import scapy
        scapy_ok = True
        scapy_version = getattr(scapy, "__version__", "unknown")
    except Exception as exc:
        driver_detail = f"Scapy import failed: {exc}"

    if os_name == "Windows":
        npcap_dir = Path(r"C:\Windows\System32\Npcap")
        driver_ok = (npcap_dir / "wpcap.dll").exists()
        driver_detail = "Npcap detected" if driver_ok else "Npcap not installed (install from https://npcap.com/)"
    else:
        driver_ok = scapy_ok
        driver_detail = "Libpcap/AF_PACKET via OS kernel" if driver_ok else "Libpcap unavailable"

    return {
        "os": os_name,
        "scapy_available": scapy_ok,
        "scapy_version": scapy_version,
        "capture_driver_available": driver_ok,
        "driver_detail": driver_detail,
    }


def list_interfaces() -> list[dict[str, Any]]:
    """Return enriched list of network interfaces with psutil + Scapy metadata."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io_counters = psutil.net_io_counters(pernic=True)

    # Map interface names -> Scapy interface info where available
    scapy_map: dict[str, dict[str, Any]] = {}
    try:
        from scapy.all import get_working_ifaces
        for iface in get_working_ifaces():
            scapy_map[iface.name] = {
                "description": getattr(iface, "description", "") or iface.name,
                "network_name": getattr(iface, "network_name", "") or "",
                "capture_supported": True,
            }
    except Exception as exc:
        logger.warning("Scapy interface enumeration failed: %s", exc)

    results: list[dict[str, Any]] = []
    for name, addr_list in addrs.items():
        ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET]
        ipv6 = [a.address for a in addr_list if a.family == socket.AF_INET6]
        mac = next((a.address for a in addr_list if getattr(psutil, "AF_LINK", -1) == a.family), "")

        st = stats.get(name)
        io = io_counters.get(name)
        sc = scapy_map.get(name, {})

        description = sc.get("description") or name
        adapter_type, scope = _classify_adapter(name, description)
        is_up = bool(st.isup) if st else False
        speed_mbps = int(st.speed) if st and st.speed else 0

        results.append({
            "name": name,
            "description": description,
            "network_name": sc.get("network_name", ""),
            "adapter_type": adapter_type,
            "status": "UP" if is_up else "DOWN",
            "is_up": is_up,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "mac": mac,
            "speed_mbps": speed_mbps,
            "bytes_sent": int(io.bytes_sent) if io else 0,
            "bytes_recv": int(io.bytes_recv) if io else 0,
            "packets_sent": int(io.packets_sent) if io else 0,
            "packets_recv": int(io.packets_recv) if io else 0,
            "capture_supported": bool(sc.get("capture_supported", False)),
            "monitoring_scope": scope,
        })

    # Sort: UP physical adapters first, then virtual/loopback, then DOWN
    order = {"ethernet": 0, "wifi": 1, "virtual": 2, "loopback": 3}
    results.sort(key=lambda x: (not x["is_up"], not x["capture_supported"], order.get(x["adapter_type"], 9), x["name"]))
    return results


def get_interface(name: str) -> dict[str, Any] | None:
    for iface in list_interfaces():
        if iface["name"] == name or iface["network_name"] == name:
            return iface
    return None


def get_interface_local_ips(name: str) -> set[str]:
    """Return IPv4/IPv6 addresses assigned to the given interface (for direction tagging)."""
    iface = get_interface(name)
    if not iface:
        return set()
    ips: set[str] = set()
    for ip in iface.get("ipv4", []) + iface.get("ipv6", []):
        ips.add(ip.split("%")[0])  # strip IPv6 zone index
    return ips
