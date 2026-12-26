"""
Real-Time Network Monitoring Validation & Benchmark Suite.

Executes three evidence-based validations against genuine Intrusence components:
  - Test A: Simultaneous 20s live capture on the active interface (`Ethernet`)
            comparing Intrusence CaptureManager against independent TShark reference capture,
            generating only benign DNS + HTTPS GET to https://example.com.
  - Test B: Controlled n_jobs=2 vs n_jobs=1 equivalence + latency benchmark on real flows
            from ainids.db, plus a controlled 60-second live monitoring run measuring CPU %,
            RAM MB, threads, queue depth, throughput, and DB growth.
  - Test C: Deterministic temporary PCAP fixture (TCP, UDP DNS, ICMP, IPv6, ARP, malformed)
            verifying ARP exclusion, zero NaN/Inf, exact flow feature checks, and preserved
            original PCAP timestamps.

Saves full empirical JSON evidence to:
  reports/benchmarks/network_monitoring_validation.json
"""

from __future__ import annotations

import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import psutil

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.capture.capture_manager import CaptureManager
from backend.capture.interface_manager import list_interfaces
from backend.capture.packet_parser import parse_scapy_packet_detailed
from backend.db import session as db_session
from backend.db.migrations import run_migrations
from backend.db.models import NetworkFlow, TrafficEvent
from backend.flows.feature_extractor import extract_features
from backend.flows.feature_schema import FEATURES
from backend.ml.model_manager import model_manager
from backend.services.inference_engine import predict_batch_flows
from backend.services.pcap_service import analyze_pcap_file
from backend.utils.datetime_utils import serialize_utc, utc_now

TSHARK_PATH = Path(r"C:\Program Files\Wireshark\tshark.exe")
OUT_PATH = ROOT / "reports" / "benchmarks" / "network_monitoring_validation.json"


def _pick_active_interface() -> dict[str, Any]:
    ifaces = list_interfaces()
    # Prefer active physical Ethernet/Wi-Fi with IPv4 and traffic
    up_real = [
        i for i in ifaces
        if i.get("is_up") and i.get("capture_supported") and i.get("adapter_type") in ("ethernet", "wifi") and i.get("ipv4")
    ]
    if up_real:
        up_real.sort(key=lambda x: (x.get("bytes_recv", 0) + x.get("bytes_sent", 0)), reverse=True)
        return up_real[0]
    for i in ifaces:
        if i.get("is_up") and i.get("capture_supported"):
            return i
    raise RuntimeError("No capture-capable UP interface found.")


def _generate_benign_traffic(stop_evt: threading.Event, repeats: int = 3) -> dict[str, Any]:
    results = {"dns_lookups": 0, "https_requests": 0, "resolved_ips": [], "errors": []}
    for idx in range(repeats):
        if stop_evt.is_set():
            break
        try:
            infos = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
            ips = sorted({info[4][0] for info in infos})
            results["dns_lookups"] += 1
            for ip in ips:
                if ip not in results["resolved_ips"]:
                    results["resolved_ips"].append(ip)
        except Exception as exc:
            results["errors"].append(f"dns_{idx}: {exc}")
        try:
            req = urllib.request.Request(
                "https://example.com",
                headers={"User-Agent": "Intrusence-Validation/1.0"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                _ = resp.read(2048)
                results["https_requests"] += 1
        except Exception as exc:
            results["errors"].append(f"https_{idx}: {exc}")
        if idx < repeats - 1:
            time.sleep(2.5)
    return results


def _parse_tshark_output(raw_text: str) -> dict[str, Any]:
    proto_counts: dict[str, int] = {}
    tuples_5: set[tuple[str, str, str, str, str]] = set()
    ip_count = 0
    arp_count = 0
    total = 0
    sample_pkts: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        parts = line.split("\t")
        if len(parts) < 9:
            continue
        total += 1
        epoch_s, ip_src, ip_dst, ipv6_src, ipv6_dst, proto, sport, dport, flen = parts[:9]
        src = ip_src or ipv6_src
        dst = ip_dst or ipv6_dst
        p_norm = proto.split(",")[-1].upper() if proto else "OTHER"
        if "ARP" in proto.upper():
            arp_count += 1
            proto_counts["ARP"] = proto_counts.get("ARP", 0) + 1
            continue
        if src and dst:
            ip_count += 1
            p_label = (
                "TCP" if "TCP" in proto.upper()
                else "UDP" if "UDP" in proto.upper()
                else "ICMPv6" if "ICMPV6" in proto.upper()
                else "ICMP" if "ICMP" in proto.upper()
                else p_norm
            )
            proto_counts[p_label] = proto_counts.get(p_label, 0) + 1
            tuples_5.add((p_label, src, sport or "0", dst, dport or "0"))
            if len(sample_pkts) < 5:
                sample_pkts.append({
                    "epoch_s": epoch_s,
                    "src": src,
                    "dst": dst,
                    "sport": sport or "0",
                    "dport": dport or "0",
                    "proto": p_label,
                    "len": int(flen) if flen.isdigit() else 0,
                })
    return {
        "total_frames": total,
        "ip_packets": ip_count,
        "arp_frames": arp_count,
        "protocol_counts": proto_counts,
        "unique_5tuples": len(tuples_5),
        "tuples_5": tuples_5,
        "samples": sample_pkts,
    }


def _baseline_live_stats_from_db() -> dict[str, Any]:
    db = db_session.SessionLocal()
    try:
        rows = db.query(TrafficEvent.decision, TrafficEvent.anomaly_score, TrafficEvent.risk_score).filter(
            TrafficEvent.data_source == "live"
        ).all()
        total = len(rows)
        anom = sum(1 for r in rows if r[0] == "UNCLASSIFIED_ANOMALY")
        norm = sum(1 for r in rows if r[0] == "NORMAL_TRAFFIC")
        atk = sum(1 for r in rows if r[0] in ("STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK"))
        avg_anom = round(sum((r[1] or 0.0) for r in rows) / total, 2) if total else 0.0
        avg_risk = round(sum((r[2] or 0.0) for r in rows) / total, 2) if total else 0.0
        return {
            "total_live_events": total,
            "normal_traffic": norm,
            "unclassified_anomaly": anom,
            "suspected_attacks": atk,
            "anomaly_rate_pct": round(anom * 100.0 / total, 2) if total else 0.0,
            "avg_anomaly_score": avg_anom,
            "avg_risk_score": avg_risk,
        }
    finally:
        db.close()


def run_test_a_live_vs_tshark(iface_name: str, duration_s: int = 20) -> dict[str, Any]:
    print(f"[Test A] Running {duration_s}s simultaneous CaptureManager + TShark on '{iface_name}'...")
    cm = CaptureManager()
    baseline_db = _baseline_live_stats_from_db()

    db = db_session.SessionLocal()
    max_event_id_before = db.query(TrafficEvent.id).order_by(TrafficEvent.id.desc()).first()
    max_event_id_before = max_event_id_before[0] if max_event_id_before else 0
    db.close()

    tshark_available = TSHARK_PATH.exists()
    tshark_proc = None
    tshark_stdout = ""
    tshark_stderr = ""
    if tshark_available:
        tshark_cmd = [
            str(TSHARK_PATH),
            "-i", iface_name,
            "-a", f"duration:{duration_s}",
            "-T", "fields",
            "-e", "frame.time_epoch",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-e", "frame.protocols",
            "-e", "tcp.srcport",
            "-e", "udp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.dstport",
            "-e", "frame.len",
        ]
        # Combine tcp/udp ports cleanly below
        tshark_cmd = [
            str(TSHARK_PATH),
            "-i", iface_name,
            "-a", f"duration:{duration_s}",
            "-T", "fields",
            "-E", "separator=\t",
            "-e", "frame.time_epoch",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-e", "frame.protocols",
            "-e", "tcp.port",
            "-e", "udp.port",
            "-e", "frame.len",
        ]
        tshark_proc = subprocess.Popen(
            tshark_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        time.sleep(0.6)

    start_res = cm.start(iface_name=iface_name, started_by="validation_script")
    if not start_res.get("success"):
        if tshark_proc:
            tshark_proc.terminate()
        raise RuntimeError(f"CaptureManager failed to start: {start_res}")

    stop_evt = threading.Event()
    traffic_out: dict[str, Any] = {}
    t_gen = threading.Thread(target=lambda: traffic_out.update(_generate_benign_traffic(stop_evt, repeats=3)))
    t_gen.start()

    time.sleep(duration_s)
    stop_evt.set()
    t_gen.join(timeout=10)

    mid_stats = cm.get_live_stats()
    recent_pkts = cm.get_recent_packets(limit=500)
    stop_res = cm.stop()
    after_stop_stats = cm.get_live_stats()

    if tshark_proc:
        tshark_stdout, tshark_stderr = tshark_proc.communicate(timeout=20)

    # Parse TShark output with 9 columns: epoch, ip.src, ip.dst, ipv6.src, ipv6.dst, protos, tcp.port, udp.port, frame.len
    t_proto_counts: dict[str, int] = {}
    t_tuples: set[tuple[str, str, str, str, str]] = set()
    t_ip_count = 0
    t_arp_count = 0
    t_total = 0
    for line in tshark_stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 9:
            continue
        t_total += 1
        _epoch, ip_src, ip_dst, ipv6_src, ipv6_dst, proto, tcp_ports, udp_ports, flen = parts[:9]
        p_up = proto.upper()
        if ":ARP" in p_up or p_up == "ARP":
            t_arp_count += 1
            t_proto_counts["ARP"] = t_proto_counts.get("ARP", 0) + 1
            continue
        src = ip_src or ipv6_src
        dst = ip_dst or ipv6_dst
        if not src or not dst:
            continue
        t_ip_count += 1
        if "TCP" in p_up:
            p_label = "TCP"
            pr = tcp_ports.split(",") if tcp_ports else ["0", "0"]
        elif "UDP" in p_up:
            p_label = "UDP"
            pr = udp_ports.split(",") if udp_ports else ["0", "0"]
        elif "ICMPV6" in p_up:
            p_label = "ICMPv6"
            pr = ["0", "0"]
        elif "ICMP" in p_up:
            p_label = "ICMP"
            pr = ["0", "0"]
        else:
            p_label = p_up.split(":")[-1]
            pr = ["0", "0"]
        sport = pr[0] if len(pr) >= 1 and pr[0] else "0"
        dport = pr[1] if len(pr) >= 2 and pr[1] else "0"
        t_proto_counts[p_label] = t_proto_counts.get(p_label, 0) + 1
        t_tuples.add((p_label, src, sport, dst, dport))

    # Build Intrusence 5-tuples from captured ring buffer
    i_tuples = {
        (p["protocol"], p["src_ip"], str(p["src_port"]), p["dst_ip"], str(p["dst_port"]))
        for p in recent_pkts
    }
    overlap_5tuples = len(i_tuples & t_tuples)

    # Fetch newly persisted DB events & trace 1 genuine flow end-to-end
    db = db_session.SessionLocal()
    try:
        new_events = db.query(TrafficEvent).filter(
            TrafficEvent.id > max_event_id_before,
            TrafficEvent.data_source == "live",
        ).order_by(TrafficEvent.id.asc()).all()
        session_anomaly_count = sum(1 for e in new_events if e.decision == "UNCLASSIFIED_ANOMALY")
        session_normal_count = sum(1 for e in new_events if e.decision == "NORMAL_TRAFFIC")
        session_attack_count = sum(
            1 for e in new_events if e.decision in ("STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK")
        )
        session_unavail = sum(1 for e in new_events if e.decision == "INFERENCE_UNAVAILABLE")
        avg_anom = round(sum((e.anomaly_score or 0.0) for e in new_events) / len(new_events), 2) if new_events else 0.0
        avg_risk = round(sum((e.risk_score or 0.0) for e in new_events) / len(new_events), 2) if new_events else 0.0

        # Pick 1 flow matching example.com IP or largest TCP flow
        chosen_evt = None
        resolved_ips = set(traffic_out.get("resolved_ips", []))
        for e in new_events:
            if e.destination_ip in resolved_ips or e.source_ip in resolved_ips:
                chosen_evt = e
                break
        if chosen_evt is None and new_events:
            chosen_evt = max(new_events, key=lambda x: x.packet_count or 0)

        trace_flow = None
        if chosen_evt and chosen_evt.flow_id:
            nf = db.query(NetworkFlow).filter(NetworkFlow.flow_id == chosen_evt.flow_id).first()
            trace_flow = {
                "flow_id": chosen_evt.flow_id,
                "event_id": chosen_evt.id,
                "session_id": chosen_evt.session_id,
                "src_ip": chosen_evt.source_ip,
                "dst_ip": chosen_evt.destination_ip,
                "src_port": chosen_evt.source_port,
                "dst_port": chosen_evt.destination_port,
                "protocol": chosen_evt.protocol,
                "packet_count": chosen_evt.packet_count,
                "byte_count": chosen_evt.byte_count,
                "started_at_utc": serialize_utc(nf.started_at, include_ms=True) if nf else None,
                "ended_at_utc": serialize_utc(nf.ended_at, include_ms=True) if nf else None,
                "duration_s": nf.duration_s if nf else None,
                "termination_reason": nf.termination_reason if nf else None,
                "feature_count": len(nf.features_json or {}) if nf else 0,
                "model_version": chosen_evt.model_version,
                "if_raw_score": chosen_evt.if_raw_score,
                "anomaly_score": chosen_evt.anomaly_score,
                "rf_probabilities": chosen_evt.rf_probabilities,
                "decision": chosen_evt.decision,
                "prediction": chosen_evt.prediction,
                "attack_type": chosen_evt.attack_type,
                "risk_score": chosen_evt.risk_score,
                "risk_components": chosen_evt.risk_components,
                "severity": chosen_evt.severity,
                "inference_latency_ms": chosen_evt.inference_latency_ms,
                "db_flow_exists": nf is not None,
                "db_event_exists": True,
                "matched_example_com": (chosen_evt.destination_ip in resolved_ips or chosen_evt.source_ip in resolved_ips),
            }
    finally:
        db.close()

    return {
        "interface": iface_name,
        "duration_s": duration_s,
        "start_result": start_res,
        "stop_result": stop_res,
        "post_stop_state": after_stop_stats["capture"]["state"],
        "post_stop_pps": after_stop_stats["packets_per_sec"],
        "post_stop_bps": after_stop_stats["bytes_per_sec"],
        "last_packet_at": after_stop_stats["last_packet_at"],
        "generated_traffic": traffic_out,
        "intrusence_mid_counters": mid_stats["packet_counters"],
        "intrusence_final_counters": after_stop_stats["packet_counters"],
        "intrusence_protocols": after_stop_stats["protocol_counts"],
        "intrusence_ring_buffer_count": len(recent_pkts),
        "intrusence_unique_5tuples_in_ring": len(i_tuples),
        "tshark_available": tshark_available,
        "tshark_total_frames": t_total,
        "tshark_ip_packets": t_ip_count,
        "tshark_arp_frames": t_arp_count,
        "tshark_protocols": t_proto_counts,
        "tshark_unique_5tuples": len(t_tuples),
        "tshark_stderr_snippet": tshark_stderr.strip()[:400],
        "overlapping_5tuples_with_ring": overlap_5tuples,
        "db_new_events": {
            "total": len(new_events),
            "normal_traffic": session_normal_count,
            "unclassified_anomaly": session_anomaly_count,
            "suspected_attacks": session_attack_count,
            "inference_unavailable": session_unavail,
            "anomaly_rate_pct": round(session_anomaly_count * 100.0 / len(new_events), 2) if new_events else 0.0,
            "avg_anomaly_score": avg_anom,
            "avg_risk_score": avg_risk,
        },
        "db_baseline_before_120s_cap": baseline_db,
        "end_to_end_trace": trace_flow,
    }


def run_test_b_benchmark(iface_name: str, soak_duration_s: int = 60) -> dict[str, Any]:
    print(f"[Test B] Benchmarking n_jobs=2 vs n_jobs=1 and running {soak_duration_s}s live soak on '{iface_name}'...")
    db = db_session.SessionLocal()
    try:
        sample_flows = (
            db.query(NetworkFlow)
            .filter(NetworkFlow.data_source == "live", NetworkFlow.features_json.isnot(None))
            .order_by(NetworkFlow.id.desc())
            .limit(128)
            .all()
        )
        feat_dicts = [dict(f.features_json) for f in sample_flows if len(f.features_json or {}) == len(FEATURES)]
    finally:
        db.close()

    njobs_cmp: dict[str, Any] = {"samples": len(feat_dicts)}
    if feat_dicts and model_manager.loaded:
        iso = model_manager.isolation_forest
        rf = model_manager.random_forest
        X_scaled, _ = model_manager.preprocessor.transform_dicts(feat_dicts)

        # Warm-up
        _ = iso.decision_function(X_scaled[:4])
        _ = rf.predict_proba(X_scaled[:4])

        # n_jobs=2
        iso.n_jobs = 2
        rf.n_jobs = 2
        lat2_single = []
        t0 = time.perf_counter()
        for i in range(min(32, len(X_scaled))):
            ts = time.perf_counter()
            r_if = iso.decision_function(X_scaled[i : i + 1])
            r_rf = rf.predict_proba(X_scaled[i : i + 1])
            lat2_single.append((time.perf_counter() - ts) * 1000.0)
        batch2_if = iso.decision_function(X_scaled)
        batch2_rf = rf.predict_proba(X_scaled)
        t_batch2 = (time.perf_counter() - t0) * 1000.0

        # n_jobs=1 (production setting)
        iso.n_jobs = 1
        rf.n_jobs = 1
        lat1_single = []
        t0 = time.perf_counter()
        for i in range(min(32, len(X_scaled))):
            ts = time.perf_counter()
            _ = iso.decision_function(X_scaled[i : i + 1])
            _ = rf.predict_proba(X_scaled[i : i + 1])
            lat1_single.append((time.perf_counter() - ts) * 1000.0)
        batch1_if = iso.decision_function(X_scaled)
        batch1_rf = rf.predict_proba(X_scaled)
        t_batch1 = (time.perf_counter() - t0) * 1000.0

        max_if_diff = float(np.max(np.abs(batch2_if - batch1_if)))
        max_rf_diff = float(np.max(np.abs(batch2_rf - batch1_rf)))

        def _pct(arr: list[float]) -> dict[str, float]:
            a = np.asarray(arr, dtype=float)
            return {
                "mean_ms": round(float(np.mean(a)), 3),
                "p50_ms": round(float(np.percentile(a, 50)), 3),
                "p95_ms": round(float(np.percentile(a, 95)), 3),
                "p99_ms": round(float(np.percentile(a, 99)), 3),
            }

        njobs_cmp.update({
            "n_jobs_2_single_flow": _pct(lat2_single),
            "n_jobs_1_single_flow": _pct(lat1_single),
            "n_jobs_2_total_ms": round(t_batch2, 2),
            "n_jobs_1_total_ms": round(t_batch1, 2),
            "speedup_single_p50_x": round(float(np.percentile(lat2_single, 50)) / max(float(np.percentile(lat1_single, 50)), 1e-6), 2),
            "max_if_score_diff": max_if_diff,
            "max_rf_proba_diff": max_rf_diff,
            "predictions_identical": bool(max_if_diff < 1e-12 and max_rf_diff < 1e-12),
        })

    # Controlled 60-second live soak run
    db_file = ROOT / "ainids.db"
    db_size_before = db_file.stat().st_size if db_file.exists() else 0
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)
    rss_samples: list[float] = []
    cpu_samples: list[float] = []
    thread_samples: list[int] = []
    queue_samples: list[int] = []

    cm = CaptureManager()
    start_res = cm.start(iface_name=iface_name, started_by="benchmark_soak")
    if not start_res.get("success"):
        raise RuntimeError(f"Soak capture failed to start: {start_res}")

    stop_evt = threading.Event()
    t_gen = threading.Thread(target=lambda: _generate_benign_traffic(stop_evt, repeats=5))
    t_gen.start()

    t_start = time.monotonic()
    while time.monotonic() - t_start < soak_duration_s:
        time.sleep(2.0)
        rss_samples.append(round(proc.memory_info().rss / (1024 * 1024), 2))
        cpu_samples.append(round(proc.cpu_percent(interval=None), 2))
        thread_samples.append(proc.num_threads())
        queue_samples.append(cm.worker.queue_depth)

    stop_evt.set()
    t_gen.join(timeout=10)
    final_stats = cm.get_live_stats()
    cm.stop()
    elapsed_actual = round(time.monotonic() - t_start, 2)
    db_size_after = db_file.stat().st_size if db_file.exists() else 0

    return {
        "n_jobs_comparison": njobs_cmp,
        "soak_run": {
            "interface": iface_name,
            "requested_duration_s": soak_duration_s,
            "actual_duration_s": elapsed_actual,
            "cpu_pct_avg": round(sum(cpu_samples) / len(cpu_samples), 2) if cpu_samples else 0.0,
            "cpu_pct_max": max(cpu_samples) if cpu_samples else 0.0,
            "ram_mb_start": rss_samples[0] if rss_samples else 0.0,
            "ram_mb_end": rss_samples[-1] if rss_samples else 0.0,
            "ram_mb_max": max(rss_samples) if rss_samples else 0.0,
            "ram_delta_mb": round(rss_samples[-1] - rss_samples[0], 2) if len(rss_samples) >= 2 else 0.0,
            "threads_min": min(thread_samples) if thread_samples else 0,
            "threads_max": max(thread_samples) if thread_samples else 0,
            "queue_depth_max": max(queue_samples) if queue_samples else 0,
            "packet_counters": final_stats["packet_counters"],
            "completed_flows": final_stats["completed_flows"],
            "normal_flows": final_stats["normal_flows"],
            "suspicious_flows": final_stats["suspicious_flows"],
            "unavailable_flows": final_stats["unavailable_flows"],
            "latencies_ms": final_stats["latencies_ms"],
            "model_latency_percentiles": model_manager.latency_percentiles(),
            "db_size_before_bytes": db_size_before,
            "db_size_after_bytes": db_size_after,
            "db_growth_kb": round((db_size_after - db_size_before) / 1024.0, 2),
        },
    }


def run_test_c_deterministic_pcap() -> dict[str, Any]:
    print("[Test C] Running deterministic PCAP fixture test (TCP, UDP DNS, ICMP, IPv6, ARP, malformed)...")
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    # Fixed historical timestamp: 2024-05-15T10:30:00Z
    base_ts = 1715769000.0
    pkts = []

    def _stamp(p, offset_s: float):
        p.time = base_ts + offset_s
        return p

    # 1. TCP handshake + payload + FIN/ACK (4 packets forward/back)
    pkts.append(_stamp(Ether() / IP(src="10.0.0.10", dst="93.184.216.34") / TCP(sport=54321, dport=443, flags="S", window=64240), 0.000))
    pkts.append(_stamp(Ether() / IP(src="93.184.216.34", dst="10.0.0.10") / TCP(sport=443, dport=54321, flags="SA", window=65535), 0.025))
    pkts.append(_stamp(Ether() / IP(src="10.0.0.10", dst="93.184.216.34") / TCP(sport=54321, dport=443, flags="PA", window=64240) / Raw(load=b"A" * 120), 0.040))
    pkts.append(_stamp(Ether() / IP(src="93.184.216.34", dst="10.0.0.10") / TCP(sport=443, dport=54321, flags="PA", window=65535) / Raw(load=b"B" * 340), 0.075))
    pkts.append(_stamp(Ether() / IP(src="10.0.0.10", dst="93.184.216.34") / TCP(sport=54321, dport=443, flags="FA", window=64240), 0.120))
    pkts.append(_stamp(Ether() / IP(src="93.184.216.34", dst="10.0.0.10") / TCP(sport=443, dport=54321, flags="FA", window=65535), 0.130))

    # 2. UDP DNS query/response
    pkts.append(_stamp(Ether() / IP(src="10.0.0.10", dst="8.8.8.8") / UDP(sport=51000, dport=53) / Raw(load=b"\x00" * 32), 0.200))
    pkts.append(_stamp(Ether() / IP(src="8.8.8.8", dst="10.0.0.10") / UDP(sport=53, dport=51000) / Raw(load=b"\x00" * 64), 0.220))

    # 3. ICMP echo request/reply
    pkts.append(_stamp(Ether() / IP(src="10.0.0.10", dst="1.1.1.1") / ICMP(type=8) / Raw(load=b"ping"), 0.300))
    pkts.append(_stamp(Ether() / IP(src="1.1.1.1", dst="10.0.0.10") / ICMP(type=0) / Raw(load=b"ping"), 0.315))

    # 4. IPv6 ICMPv6
    pkts.append(_stamp(Ether() / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest(), 0.400))

    # 5. ARP frames (must be skipped cleanly, NOT counted as malformed!)
    pkts.append(_stamp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="10.0.0.10", pdst="10.0.0.1"), 0.500))
    pkts.append(_stamp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="10.0.0.1", pdst="10.0.0.10"), 0.510))

    # 6. Malformed/bad-IHL packet (must be classified as truncated_or_malformed)
    bad_ip = Ether() / IP(src="10.0.0.10", dst="10.0.0.99", ihl=2) / TCP(sport=1234, dport=80)
    bad_ip.time = base_ts + 0.600
    pkts.append(bad_ip)

    # Check direct parser classifications
    reasons: dict[str, int] = {}
    for p in pkts:
        meta, rsn = parse_scapy_packet_detailed(p, iface="fixture.pcap")
        reasons[rsn] = reasons.get(rsn, 0) + 1

    tmp_dir = Path(tempfile.mkdtemp(prefix="intrusence_pcap_val_"))
    pcap_path = tmp_dir / "deterministic_fixture.pcap"
    try:
        wrpcap(str(pcap_path), pkts)
        # Use isolated temp SQLite DB so prod ainids.db is not polluted by synthetic fixture
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from backend.db.models import Base

        temp_db_path = tmp_dir / "fixture.db"
        engine = create_engine(f"sqlite:///{temp_db_path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=engine)
        TempSession = sessionmaker(bind=engine)
        tdb = TempSession()
        try:
            res = analyze_pcap_file(pcap_path, db=tdb, started_by="validation_script")
            flows = tdb.query(NetworkFlow).order_by(NetworkFlow.started_at.asc()).all()
            evts = tdb.query(TrafficEvent).order_by(TrafficEvent.timestamp.asc()).all()

            nan_or_inf = 0
            tcp_flow_check = None
            preserved_timestamps = True
            for f in flows:
                # Expect year 2024, not 2026!
                if f.started_at.year != 2024:
                    preserved_timestamps = False
                for k, v in (f.features_json or {}).items():
                    if not math.isfinite(float(v)):
                        nan_or_inf += 1
                if f.protocol == "TCP":
                    tcp_flow_check = {
                        "fwd_packets": f.fwd_packets,
                        "bwd_packets": f.bwd_packets,
                        "duration_s": f.duration_s,
                        "flow_duration_us": (f.features_json or {}).get("Flow Duration"),
                        "total_fwd_len": (f.features_json or {}).get("Total Length of Fwd Packets"),
                        "total_bwd_len": (f.features_json or {}).get("Total Length of Bwd Packets"),
                        "syn_flag_count": (f.features_json or {}).get("SYN Flag Count"),
                        "fin_flag_count": (f.features_json or {}).get("FIN Flag Count"),
                        "feature_count": len(f.features_json or {}),
                        "started_at_utc": serialize_utc(f.started_at, include_ms=True),
                    }
            all_pcap_tagged = all(e.data_source == "pcap" for e in evts)
        finally:
            tdb.close()
            engine.dispose()

        return {
            "total_fixture_packets": len(pkts),
            "parser_classifications": reasons,
            "pcap_service_result": res,
            "flows_in_temp_db": len(flows),
            "events_in_temp_db": len(evts),
            "nan_or_inf_features": nan_or_inf,
            "original_pcap_timestamps_preserved_2024": preserved_timestamps,
            "all_events_tagged_pcap": all_pcap_tagged,
            "tcp_flow_check": tcp_flow_check,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    from backend.config.settings import get_settings
    db_session.init_db(get_settings().DATABASE_URL)
    if db_session.engine is not None:
        run_migrations(db_session.engine)
    model_manager.load()

    iface = _pick_active_interface()
    iface_name = iface["name"]
    print(f"Selected active interface: {iface_name} (IPv4={iface.get('ipv4')})")

    test_a = run_test_a_live_vs_tshark(iface_name, duration_s=20)
    test_b = run_test_b_benchmark(iface_name, soak_duration_s=60)
    test_c = run_test_c_deterministic_pcap()

    report = {
        "generated_at_utc": serialize_utc(utc_now(), include_ms=True),
        "selected_interface": iface,
        "model_version": model_manager.metadata.get("model_version"),
        "schema_version": model_manager.schema_doc.get("schema_version"),
        "n_features": model_manager.schema_doc.get("n_features"),
        "test_a_live_vs_tshark": test_a,
        "test_b_benchmark_and_soak": test_b,
        "test_c_deterministic_pcap": test_c,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved validation report to {OUT_PATH}")


if __name__ == "__main__":
    main()
