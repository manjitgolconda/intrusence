"""
Stage 3 — Contextual Anomaly Analyzer (Phase 5, calibrated v2.0.0).

Analyses uncertain detections (Stage 1 anomaly with benign Stage 2 RF, or low-confidence
RF attack predictions below threshold) using measured flow statistics, per-packet TCP flag
integrity, directional scan-probe discrimination (vertical vs horizontal), recent host-level
sliding-window behaviour, and established benign host baselines.

Design rules:
  - NEVER invents fake confidence percentages.
  - Keeps contextual behavioural assessments strictly separate from verified attack labels.
  - NEVER treats server-to-client ephemeral destination ports or established bidirectional
    HTTPS/QUIC/CDN browsing as scanning or flooding.
  - Uses per-packet SYN+FIN tracking (`syn_fin_same_packet`) so normal completed TCP
    connections (opening SYN + closing FIN) are NEVER misclassified as PROTOCOL_ANOMALY.
  - Preserves genuine strong behavioural overrides (vertical/horizontal SYN scans,
    per-packet malformed TCP flags, asymmetric floods, repeated auth, C2 beaconing,
    suspicious outbound exfiltration, DNS spikes) even when RF predicts benign.
"""

from __future__ import annotations

import ipaddress
import math
import threading
import time
from collections import deque
from typing import Any

ANALYZER_VERSION = "ctx-2.1.0"

AUTH_PORTS = {21, 22, 23, 88, 389, 445, 636, 3389, 5900}
BENIGN_DISCOVERY_PORTS = {5353, 1900, 137, 138}
SERVER_PORTS = {80, 443, 53, 8080, 8443, 5228, 993, 995, 587, 465}
COMMON_UDP_SERVICES = {53, 443, 5353, 1900, 123}
WINDOW_SECONDS = 300.0
MAX_TRACKED_HOSTS = 500
MAX_RECORDS_PER_HOST = 200

BEHAVIOUR_LABELS: dict[str, str] = {
    "POSSIBLE_SCANNING_ACTIVITY": "Possible Scanning Activity",
    "POSSIBLE_FLOODING_ACTIVITY": "Possible Flooding Activity",
    "REPEATED_AUTHENTICATION_CONNECTIONS": "Repeated Authentication Connections",
    "POSSIBLE_BEACONING_ACTIVITY": "Possible Beaconing Activity",
    "POSSIBLE_C2_COMMUNICATION": "Possible C2 Communication",
    "NORMAL_OUTBOUND_TRANSFER": "Normal Outbound Transfer",
    "UNUSUAL_OUTBOUND_TRANSFER": "Unusual Outbound Transfer",
    "SUSPICIOUS_OUTBOUND_DATA_TRANSFER": "Suspicious Outbound Data Transfer",
    "POSSIBLE_DATA_EXFILTRATION": "Possible Data Exfiltration",
    "SUSPICIOUS_DNS_ACTIVITY": "Suspicious DNS Activity",
    "PROTOCOL_ANOMALY": "Protocol Anomaly",
    "UNUSUAL_CONNECTION_BEHAVIOUR": "Unusual Connection Behaviour",
    "BENIGN_ANOMALY": "Benign Anomaly (Corroborated)",
    "UNKNOWN_ANOMALY": "Unknown Anomaly",
}


def _is_private_or_local(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _is_multicast_or_broadcast(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    s = ip_str.split("%")[0]
    if s == "255.255.255.255":
        return True
    try:
        addr = ipaddress.ip_address(s)
        return addr.is_multicast
    except ValueError:
        return False


def _is_reverse_server_flow(src_port: int, dst_port: int) -> bool:
    """Detect reverse-direction flows initiated mid-stream from well-known server ports."""
    return src_port in SERVER_PORTS and dst_port >= 1024


def _is_scan_probe_flow(
    protocol: str,
    src_port: int,
    dst_port: int,
    fwd_pkts: int,
    bwd_pkts: int,
    total_bytes: float,
    syn: bool,
    rst: bool,
    ack: bool,
) -> bool:
    """Return True ONLY for short, unsuccessful, or probe-like outbound flows."""
    if _is_reverse_server_flow(src_port, dst_port):
        return False
    total_pkts = fwd_pkts + bwd_pkts
    # Established bidirectional sessions are NOT scan probes
    if bwd_pkts >= 2 and total_pkts >= 6 and total_bytes >= 1024:
        return False
    # Normal answered web/DNS connections are NOT scan probes
    if dst_port in {80, 443, 53} and bwd_pkts >= 1:
        return False
    if total_pkts <= 4 and total_bytes <= 600:
        if bwd_pkts == 0:
            if protocol == "UDP" and dst_port in COMMON_UDP_SERVICES:
                return False
            return True
        if rst or (syn and not ack):
            return True
    return False


class _HostActivityTracker:
    """Bounded thread-safe sliding window (5 min) of per-source-IP flow metadata."""

    def __init__(self, window_s: float = WINDOW_SECONDS) -> None:
        self._lock = threading.Lock()
        self.window_s = window_s
        self._hosts: dict[str, deque[dict[str, Any]]] = {}

    def record_and_snapshot(self, src_ip: str, entry: dict[str, Any]) -> list[dict[str, Any]]:
        if not src_ip:
            return [entry]
        now_ts = float(entry.get("ts") or time.time())
        cutoff = now_ts - self.window_s
        with self._lock:
            if src_ip not in self._hosts and len(self._hosts) >= MAX_TRACKED_HOSTS:
                oldest = next(iter(self._hosts))
                del self._hosts[oldest]
            dq = self._hosts.setdefault(src_ip, deque(maxlen=MAX_RECORDS_PER_HOST))
            while dq and dq[0]["ts"] < cutoff:
                dq.popleft()
            dq.append(entry)
            return list(dq)

    def reset(self) -> None:
        with self._lock:
            self._hosts.clear()


_tracker = _HostActivityTracker()


def reset_activity_tracker() -> None:
    """Reset in-memory sliding window (used by isolated unit tests and validation runs)."""
    _tracker.reset()


def _inter_arrival_cv(timestamps: list[float]) -> tuple[float, float] | tuple[None, None]:
    if len(timestamps) < 4:
        return None, None
    ts_sorted = sorted(timestamps)
    gaps = [b - a for a, b in zip(ts_sorted[:-1], ts_sorted[1:]) if b > a]
    if len(gaps) < 3:
        return None, None
    mean_g = sum(gaps) / len(gaps)
    if mean_g <= 0:
        return None, None
    var_g = sum((g - mean_g) ** 2 for g in gaps) / (len(gaps) - 1)
    cv = math.sqrt(var_g) / mean_g
    return mean_g, cv


def analyze_contextual_anomaly(
    flow_meta: dict[str, Any],
    features: dict[str, Any],
    ml_result: dict[str, Any],
    baseline_eval: dict[str, Any] | None = None,
    asset_criticality: float = 3.0,
    record_window: bool = True,
) -> dict[str, Any]:
    """
    Execute Stage 3 contextual behavioural analysis on an uncertain flow.
    Returns structured assessment WITHOUT inventing confidence percentages.
    """
    src_ip = str(flow_meta.get("src_ip") or "")
    dst_ip = str(flow_meta.get("dst_ip") or "")
    src_port = int(flow_meta.get("src_port") or 0)
    dst_port = int(flow_meta.get("dst_port") if flow_meta.get("dst_port") is not None else features.get("Destination Port", 0) or 0)
    protocol = str(flow_meta.get("protocol") or "TCP").upper()
    flow_id = str(flow_meta.get("flow_id") or "")
    duration_s = float(flow_meta.get("duration_s") if flow_meta.get("duration_s") is not None else (float(features.get("Flow Duration", 0) or 0) / 1e6))
    fwd_pkts = int(flow_meta.get("fwd_packets") if flow_meta.get("fwd_packets") is not None else features.get("Total Fwd Packets", 0) or 0)
    bwd_pkts = int(flow_meta.get("bwd_packets") if flow_meta.get("bwd_packets") is not None else features.get("Total Backward Packets", 0) or 0)
    total_pkts = fwd_pkts + bwd_pkts
    fwd_bytes = float(flow_meta.get("fwd_bytes") if flow_meta.get("fwd_bytes") is not None else features.get("Total Length of Fwd Packets", 0) or 0)
    bwd_bytes = float(flow_meta.get("bwd_bytes") if flow_meta.get("bwd_bytes") is not None else features.get("Total Length of Bwd Packets", 0) or 0)
    total_bytes = fwd_bytes + bwd_bytes
    term_reason = str(flow_meta.get("termination_reason") or "")
    flow_ts = float(flow_meta.get("last_ts") or flow_meta.get("start_ts") or time.time())

    pkt_rate = float(features.get("Flow Packets/s", 0.0) or 0.0)
    byte_rate = float(features.get("Flow Bytes/s", 0.0) or 0.0)
    syn = float(features.get("SYN Flag Count", 0.0) or 0.0) > 0
    fin = float(features.get("FIN Flag Count", 0.0) or 0.0) > 0
    rst = float(features.get("RST Flag Count", 0.0) or 0.0) > 0
    psh = float(features.get("PSH Flag Count", 0.0) or 0.0) > 0
    ack = float(features.get("ACK Flag Count", 0.0) or 0.0) > 0
    urg = float(features.get("URG Flag Count", 0.0) or 0.0) > 0

    benign_prob = float(ml_result.get("benign_probability", 0.0) or 0.0)
    highest_atk_prob = float(ml_result.get("highest_attack_probability", 0.0) or 0.0)
    summed_atk_prob = float(
        ml_result.get("summed_attack_probability")
        if ml_result.get("summed_attack_probability") is not None
        else max(0.0, 1.0 - benign_prob)
    )
    highest_atk_class = ml_result.get("highest_attack_class") if highest_atk_prob > 0.0 else None

    base = baseline_eval or {
        "baseline_status": "NONE",
        "baseline_evidence": "UNCERTAIN_NO_BASELINE",
        "corroborated_benign": False,
        "drift_indicators": [],
        "drift_score": 0.0,
    }
    baseline_evidence = str(
        base.get("baseline_evidence")
        or (
            "CONFIRMS_NORMAL"
            if (base.get("baseline_status") == "ESTABLISHED" and base.get("corroborated_benign"))
            else ("CONFIRMS_UNUSUAL" if base.get("baseline_status") == "ESTABLISHED" else "UNCERTAIN_NO_BASELINE")
        )
    )

    is_rev_server = _is_reverse_server_flow(src_port, dst_port)
    is_probe = _is_scan_probe_flow(protocol, src_port, dst_port, fwd_pkts, bwd_pkts, total_bytes, syn, rst, ack)

    entry = {
        "ts": flow_ts,
        "flow_id": flow_id,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "fwd_pkts": fwd_pkts,
        "bwd_pkts": bwd_pkts,
        "fwd_bytes": fwd_bytes,
        "total_bytes": total_bytes,
        "syn": syn,
        "rst": rst,
        "is_probe": is_probe,
        "is_reverse_server": is_rev_server,
    }
    history = _tracker.record_and_snapshot(src_ip, entry) if record_window else [entry]
    related_ids = [h["flow_id"] for h in history if h.get("flow_id") and h["flow_id"] != flow_id][-10:]

    same_target_flows = [h for h in history if h.get("dst_ip") == dst_ip]
    same_endpoint_flows = [h for h in history if h.get("dst_ip") == dst_ip and h.get("dst_port") == dst_port]
    auth_flows = [h for h in history if h.get("dst_port") in AUTH_PORTS]
    dns_flows = [h for h in history if h.get("dst_port") == 53]

    is_outbound_ext = _is_private_or_local(src_ip) and not _is_private_or_local(dst_ip) and not _is_multicast_or_broadcast(dst_ip)

    def _result(
        category: str,
        strength: str,
        reason: str,
        observations: list[str],
        benign_corr: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "behaviour_category": category,
            "behaviour_label": BEHAVIOUR_LABELS.get(category, category),
            "evidence_strength": strength,
            "rule_id": reason,
            "decision_reason": reason,
            "supporting_observations": observations,
            "related_flow_ids": related_ids,
            "baseline_corroborated": benign_corr,
            "baseline_status": base.get("baseline_status", "NONE"),
            "baseline_evidence": baseline_evidence,
            "drift_indicators": list(base.get("drift_indicators") or []),
            "rf_highest_attack_class": highest_atk_class,
            "rf_highest_attack_probability": round(highest_atk_prob, 5),
            "rf_summed_attack_probability": round(summed_atk_prob, 5),
            "asset_criticality": round(float(asset_criticality), 2),
            "analyzer_version": ANALYZER_VERSION,
        }
        if extra:
            payload.update(extra)
        return payload

    # 1. Protocol Anomaly (per-packet TCP flag integrity — NEVER flow-level SYN+FIN)
    if protocol == "TCP":
        has_per_pkt_syn_fin = (
            int(flow_meta["syn_fin_same_packet"]) > 0
            if "syn_fin_same_packet" in flow_meta
            else (syn and fin and bwd_pkts == 0 and total_pkts <= 4)
        )
        if has_per_pkt_syn_fin:
            return _result(
                "PROTOCOL_ANOMALY", "STRONG",
                "invalid_tcp_syn_fin_combination",
                [
                    "A single TCP packet set both SYN and FIN flags simultaneously (malformed probe).",
                    f"Flow {src_ip}:{src_port}->{dst_ip}:{dst_port} ({total_pkts} pkts, bwd={bwd_pkts}).",
                ],
            )
        has_syn_rst = (
            int(flow_meta.get("syn_rst_same_packet") or 0) > 0
            or (syn and rst and bwd_pkts == 0 and total_pkts >= 2)
        )
        if has_syn_rst:
            return _result(
                "PROTOCOL_ANOMALY", "MODERATE",
                "tcp_syn_rst_anomaly",
                ["TCP flow contains SYN+RST anomaly with zero backward packets.", f"Destination port {dst_port}."],
            )
        has_null_flags = (
            int(flow_meta.get("null_flag_packets") or 0) > 0
            if "null_flag_packets" in flow_meta
            else (total_pkts >= 2 and not (syn or fin or rst or psh or ack or urg))
        )
        if has_null_flags:
            return _result(
                "PROTOCOL_ANOMALY", "STRONG",
                "tcp_null_flags_anomaly",
                ["TCP packet observed with zero control flags (possible NULL probe or corrupted header)."],
            )

    # 2. Possible Flooding Activity (exclude balanced bidirectional web/QUIC downloads)
    fwd_bwd_ratio = fwd_pkts / max(bwd_pkts, 1)
    is_balanced_web_download = (
        (dst_port in {80, 443} or src_port in {80, 443})
        and bwd_pkts >= 10
        and (0.2 <= fwd_bwd_ratio <= 5.0)
        and benign_prob >= 0.90
        and summed_atk_prob < 0.05
    )
    flood_rate_trigger = pkt_rate >= 500.0 and (bwd_pkts == 0 or fwd_pkts > 4 * max(bwd_pkts, 1) or pkt_rate >= 2500.0)
    if not is_balanced_web_download and (flood_rate_trigger or byte_rate >= 10_000_000.0 or len(same_target_flows) >= 25):
        obs = []
        if flood_rate_trigger:
            obs.append(f"Elevated asymmetric/extreme flow packet rate: {pkt_rate:.1f} pkt/s (fwd={fwd_pkts}, bwd={bwd_pkts}).")
        if byte_rate >= 10_000_000.0:
            obs.append(f"High flow byte rate: {byte_rate/1e6:.2f} MB/s.")
        if len(same_target_flows) >= 25:
            obs.append(f"{len(same_target_flows)} flows from {src_ip} to {dst_ip} within 5 minutes.")
        strength = "STRONG" if (pkt_rate >= 1500.0 or byte_rate >= 15_000_000.0 or len(same_target_flows) >= 40) else "MODERATE"
        return _result("POSSIBLE_FLOODING_ACTIVITY", strength, "elevated_rate_or_burst_volume", obs)

    # 3. Possible Scanning Activity (probe-only, split vertical vs horizontal, ignore reverse server flows)
    probe_flows = [h for h in history if h.get("is_probe") and not h.get("is_reverse_server")]
    same_target_probes = [h for h in probe_flows if h.get("dst_ip") == dst_ip]
    unique_probe_ports_on_target = {h["dst_port"] for h in same_target_probes if h.get("dst_port") is not None}
    unique_probe_targets = {h["dst_ip"] for h in probe_flows if h.get("dst_ip")}

    if is_probe and len(unique_probe_ports_on_target) >= 8:
        probe_ratio = len(same_target_probes) / max(len(same_target_flows), 1)
        if probe_ratio >= 0.60:
            strength = "STRONG" if len(unique_probe_ports_on_target) >= 15 else "MODERATE"
            obs = [
                f"Vertical port scan pattern: {len(unique_probe_ports_on_target)} distinct probed port(s) on {dst_ip} in 5 min ({probe_ratio*100:.0f}% probe ratio).",
                f"Current probe: {protocol} {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({total_pkts} pkts, bwd={bwd_pkts}).",
            ]
            if syn and bwd_pkts == 0:
                obs.append("One-way SYN probing pattern observed (no response packets).")
            return _result(
                "POSSIBLE_SCANNING_ACTIVITY", strength, "vertical_port_scan", obs,
                extra={
                    "scan_type": "vertical",
                    "unique_probe_ports_on_target": len(unique_probe_ports_on_target),
                    "unique_probe_targets": len(unique_probe_targets),
                    "probe_flow_count": len(same_target_probes),
                    "probe_ratio": round(probe_ratio, 3),
                },
            )

    if is_probe and len(unique_probe_targets) >= 8:
        probe_ratio = len(probe_flows) / max(len(history), 1)
        if probe_ratio >= 0.60:
            strength = "STRONG" if len(unique_probe_targets) >= 15 else "MODERATE"
            obs = [
                f"Horizontal host scan pattern: {len(unique_probe_targets)} distinct probed target IP(s) from {src_ip} in 5 min ({probe_ratio*100:.0f}% probe ratio).",
                f"Current probe: {protocol} {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({total_pkts} pkts, bwd={bwd_pkts}).",
            ]
            if syn and bwd_pkts == 0:
                obs.append("One-way SYN probing pattern observed (no response packets).")
            return _result(
                "POSSIBLE_SCANNING_ACTIVITY", strength, "horizontal_host_scan", obs,
                extra={
                    "scan_type": "horizontal",
                    "unique_probe_ports_on_target": len(unique_probe_ports_on_target),
                    "unique_probe_targets": len(unique_probe_targets),
                    "probe_flow_count": len(probe_flows),
                    "probe_ratio": round(probe_ratio, 3),
                },
            )

    # 4. Repeated Authentication Connections
    if dst_port in AUTH_PORTS and len(auth_flows) >= 5:
        return _result(
            "REPEATED_AUTHENTICATION_CONNECTIONS",
            "STRONG" if len(auth_flows) >= 10 else "MODERATE",
            "repeated_auth_port_attempts",
            [
                f"{len(auth_flows)} connections to authentication service port(s) from {src_ip} in 5 min.",
                f"Target: {dst_ip}:{dst_port} ({protocol}).",
            ],
        )

    # 5. Possible Beaconing Activity (periodic outbound connections)
    if is_outbound_ext and len(same_endpoint_flows) >= 5:
        mean_gap, cv = _inter_arrival_cv([h["ts"] for h in same_endpoint_flows])
        if mean_gap is not None and cv is not None and mean_gap >= 5.0 and cv < 0.20:
            return _result(
                "POSSIBLE_BEACONING_ACTIVITY",
                "MODERATE" if len(same_endpoint_flows) < 8 else "STRONG",
                "periodic_outbound_connection_regularity",
                [
                    f"{len(same_endpoint_flows)} outbound flows to {dst_ip}:{dst_port} with mean interval {mean_gap:.1f}s (CV={cv:.3f}).",
                    "Regular periodicity can indicate C2 beaconing or scheduled polling; verify endpoint process.",
                ],
            )

    # 6. Evidence-Based 4-Tier Outbound Data Transfer Classification
    if is_outbound_ext and fwd_bytes >= 500_000 and fwd_bytes > 3.0 * max(bwd_bytes, 1.0):
        ratio = fwd_bytes / max(bwd_bytes, 1.0)
        large_dst_uploads = [h for h in same_target_flows if float(h.get("fwd_bytes") or 0.0) >= 500_000]
        cum_dst_fwd_bytes = sum(float(h.get("fwd_bytes") or 0.0) for h in same_target_flows)
        sustained_multi_flow = len(large_dst_uploads) >= 3 or cum_dst_fwd_bytes >= 5_000_000
        std_web_port = dst_port in {80, 443}
        base_obs = (
            f"Baseline evidence: {baseline_evidence} "
            f"(status={base.get('baseline_status', 'NONE')}, missing baseline treated as uncertainty, not threat proof)."
        )

        # Tier 1: Normal corroborated outbound transfer
        if baseline_evidence == "CONFIRMS_NORMAL" and summed_atk_prob < 0.10 and fwd_bytes < 5_000_000:
            return _result(
                "NORMAL_OUTBOUND_TRANSFER", "LOW",
                "baseline_corroborated_outbound_transfer",
                [
                    f"Outbound flow uploaded {fwd_bytes/1024:.1f} KB vs {bwd_bytes/1024:.1f} KB received ({ratio:.1f}× ratio) to {dst_ip}:{dst_port}.",
                    "Matches established benign host baseline with low RF attack probability.",
                ],
                benign_corr=True,
                extra={"outbound_ratio": round(ratio, 2), "sustained_multi_flow": sustained_multi_flow},
            )

        # Tier 4: Possible Data Exfiltration (requires strong multi-signal corroboration)
        if (
            (fwd_bytes >= 5_000_000 and ratio >= 5.0 and (not std_web_port or sustained_multi_flow or summed_atk_prob >= 0.15))
            or (sustained_multi_flow and not std_web_port and baseline_evidence == "CONFIRMS_UNUSUAL")
        ):
            return _result(
                "POSSIBLE_DATA_EXFILTRATION", "STRONG",
                "corroborated_high_volume_exfiltration",
                [
                    f"High-volume asymmetric outbound transfer: {fwd_bytes/1024:.1f} KB sent vs {bwd_bytes/1024:.1f} KB received ({ratio:.1f}× ratio) to {dst_ip}:{dst_port} ({protocol}).",
                    f"Sustained pattern: {len(large_dst_uploads)} large flow(s), cumulative {cum_dst_fwd_bytes/1e6:.2f} MB in 5 min.",
                    base_obs,
                ],
                extra={"outbound_ratio": round(ratio, 2), "sustained_multi_flow": sustained_multi_flow},
            )

        # Tier 3: Suspicious Outbound Data Transfer (non-web port, large upload, sustained burst, or elevated RF attack prob)
        if (
            fwd_bytes >= 2_000_000
            or not std_web_port
            or sustained_multi_flow
            or summed_atk_prob >= 0.10
            or (fwd_bytes >= 750_000 and ratio >= 50.0)
        ):
            return _result(
                "SUSPICIOUS_OUTBOUND_DATA_TRANSFER",
                "STRONG" if fwd_bytes >= 2_000_000 else "MODERATE",
                "asymmetric_large_outbound_upload",
                [
                    f"Outbound flow uploaded {fwd_bytes/1024:.1f} KB vs {bwd_bytes/1024:.1f} KB received ({ratio:.1f}× ratio).",
                    f"External destination: {dst_ip}:{dst_port} ({protocol}); sustained={sustained_multi_flow}, RF summed attack={summed_atk_prob*100:.1f}%.",
                    base_obs,
                ],
                extra={"outbound_ratio": round(ratio, 2), "sustained_multi_flow": sustained_multi_flow},
            )

        # Tier 2: Unusual Outbound Transfer (single standard web upload 500 KB–2 MB, low RF attack prob, no burst/TI/sig)
        return _result(
            "UNUSUAL_OUTBOUND_TRANSFER", "LOW",
            "unusual_standard_port_outbound_upload",
            [
                f"Single outbound upload on {protocol}/{dst_port} ({fwd_bytes/1024:.1f} KB sent vs {bwd_bytes/1024:.1f} KB received, {ratio:.1f}× ratio).",
                f"RF benign={benign_prob*100:.1f}%, summed attack={summed_atk_prob*100:.1f}%; no sustained multi-flow or TI/signature corroboration.",
                base_obs,
            ],
            extra={"outbound_ratio": round(ratio, 2), "sustained_multi_flow": False},
        )

    # 7. Suspicious DNS Activity
    if dst_port == 53 and ((fwd_bytes + bwd_bytes) >= 512 * max(total_pkts, 1) or len(dns_flows) >= 25):
        obs = []
        if (fwd_bytes + bwd_bytes) >= 512 * max(total_pkts, 1):
            obs.append(f"Large average DNS frame volume ({(fwd_bytes+bwd_bytes)/max(total_pkts,1):.0f} bytes/pkt).")
        if len(dns_flows) >= 25:
            obs.append(f"{len(dns_flows)} DNS flows observed from {src_ip} within 5 min.")
        return _result("SUSPICIOUS_DNS_ACTIVITY", "MODERATE", "dns_volume_or_query_frequency_spike", obs)

    # 8. Corroborated Benign Anomaly (requires explicit benign corroboration!)
    is_discovery_multicast = _is_multicast_or_broadcast(dst_ip) or dst_port in BENIGN_DISCOVERY_PORTS
    is_clean_https_rst = (
        protocol == "TCP"
        and dst_port == 443
        and total_pkts >= 4
        and bwd_pkts >= 1
        and (rst or term_reason == "tcp_rst")
        and int(flow_meta.get("syn_fin_same_packet") or 0) == 0
        and benign_prob >= 0.90
        and highest_atk_prob < 0.10
    )
    is_modern_web_cdn = (
        (dst_port in {80, 443} or src_port in {80, 443})
        and bwd_pkts >= 2
        and total_pkts >= 6
        and not (syn and bwd_pkts == 0)
        and benign_prob >= 0.90
        and summed_atk_prob < 0.10
    )
    is_clean_dns = (
        protocol == "UDP"
        and dst_port == 53
        and bwd_pkts >= 1
        and total_pkts <= 8
        and total_bytes < 512 * max(total_pkts, 1)
        and benign_prob >= 0.95
        and summed_atk_prob < 0.05
    )
    if benign_prob >= 0.85 and highest_atk_prob < 0.15:
        if base.get("corroborated_benign"):
            return _result(
                "BENIGN_ANOMALY", "MODERATE",
                "corroborated_by_established_host_baseline",
                [
                    f"RF benign probability {benign_prob*100:.1f}% (summed attack {summed_atk_prob*100:.1f}%).",
                    f"Matches established benign baseline for {src_ip} ({base.get('observation_count', 0)} observations).",
                    "Stage 1 anomaly likely caused by domain shift relative to CIC-IDS2017.",
                ],
                benign_corr=True,
            )
        if is_discovery_multicast:
            return _result(
                "BENIGN_ANOMALY", "MODERATE",
                "known_local_discovery_or_multicast_traffic",
                [
                    f"Local discovery/multicast traffic ({protocol} -> {dst_ip}:{dst_port}).",
                    f"RF benign probability {benign_prob*100:.1f}% with no attack indicators.",
                    "CIC-IDS2017 under-represents mDNS/SSDP/NetBIOS discovery frames.",
                ],
                benign_corr=True,
            )
        if is_clean_https_rst:
            return _result(
                "BENIGN_ANOMALY", "LOW",
                "modern_https_rst_shift_low_risk",
                [
                    f"Bidirectional HTTPS/443 flow ({total_pkts} pkts) closed with TCP RST.",
                    f"RF benign probability {benign_prob*100:.1f}% (highest attack {highest_atk_prob*100:.1f}%).",
                    "TCP RST occurs in 0.03% of CIC-IDS2017 rows (z-score inflation on modern browsers).",
                ],
                benign_corr=True,
            )
        if is_modern_web_cdn:
            return _result(
                "BENIGN_ANOMALY", "MODERATE",
                "modern_https_quic_cdn_domain_shift",
                [
                    f"Established bidirectional {protocol} web/CDN session ({src_ip}:{src_port} -> {dst_ip}:{dst_port}, {total_pkts} pkts, bwd={bwd_pkts}).",
                    f"RF benign probability {benign_prob*100:.1f}% (summed attack {summed_atk_prob*100:.1f}%).",
                    "CIC-IDS2017 under-represents modern HTTP/2, QUIC/UDP-443, long-lived keepalives, and CDN flows.",
                ],
                benign_corr=True,
            )
        if is_clean_dns:
            return _result(
                "BENIGN_ANOMALY", "MODERATE",
                "clean_bidirectional_dns_query",
                [
                    f"Standard bidirectional UDP/53 DNS exchange ({total_pkts} pkts, {total_bytes:.0f} bytes).",
                    f"RF benign probability {benign_prob*100:.1f}% (summed attack {summed_atk_prob*100:.1f}%).",
                    "No DNS amplification, tunnelling, or query-rate spike indicators observed.",
                ],
                benign_corr=True,
            )

    # 9. Unusual Connection Behaviour (identifiable quirk without threat corroboration)
    if duration_s > 90.0 or (protocol == "UDP" and dst_port == 443) or (ml_result.get("decision_reason") == "rf_attack_below_confidence_threshold"):
        obs = []
        if duration_s > 90.0:
            obs.append(f"Long-lived flow duration ({duration_s:.1f}s).")
        if protocol == "UDP" and dst_port == 443:
            obs.append("QUIC / HTTP/3 traffic over UDP/443 (unseen in CIC-IDS2017).")
        if ml_result.get("decision_reason") == "rf_attack_below_confidence_threshold":
            obs.append(
                f"Uncertain RF attack candidate '{highest_atk_class}' rejected below threshold "
                f"({highest_atk_prob*100:.1f}% < {float(ml_result.get('attack_confidence_threshold', 0.60))*100:.0f}%)."
            )
        return _result("UNUSUAL_CONNECTION_BEHAVIOUR", "LOW", "modern_protocol_or_uncertain_candidate", obs)

    # 10. Truly Unknown Anomaly — retained for analyst investigation
    return _result(
        "UNKNOWN_ANOMALY", "LOW",
        "insufficient_contextual_evidence",
        [
            f"Stage 1 anomaly score {ml_result.get('anomaly_score', 0):.1f}/100 (raw={ml_result.get('if_raw_score', 0):.5f}).",
            f"RF benign probability {benign_prob*100:.1f}%; summed attack {summed_atk_prob*100:.1f}% (top candidate: {highest_atk_class or 'None'} at {highest_atk_prob*100:.1f}%).",
            "No behavioural rule matched with sufficient evidence; retained for analyst review.",
        ],
    )
