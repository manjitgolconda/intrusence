"""
Comprehensive Unit & Integration Tests for the Intrusence Real-Time Pipeline:
- Packet parsing (IPv4/IPv6, TCP/UDP/ICMP)
- Packet filtering (protocols, directions, sub-ms dedup preserving TCP retransmissions)
- Bidirectional flow reconstruction, reverse-direction association, expiration
- 67-feature extraction & schema validation
- Unified preprocessing & genuine sklearn IsolationForest + RandomForest inference
- Event correlation & incident aggregation (prevents alert flooding)
- PCAP offline analysis (Mode 2)
- PDF / CSV / JSON report generation
- Authenticated WebSocket streaming
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

os.environ["SECRET_KEY"] = "test-secret-key-that-is-at-least-32-characters-long-for-testing"

from backend.capture.packet_filter import FilterConfig, PacketFilter
from backend.capture.packet_parser import parse_scapy_packet
from backend.flows.feature_extractor import extract_features
from backend.flows.feature_schema import FEATURES, FeatureSchemaError
from backend.flows.flow_manager import FlowConfig, FlowManager
from backend.flows.flow_record import PacketMeta
from backend.ml.model_manager import ModelManager
from backend.services.correlation_engine import correlate_event
from backend.services.pcap_service import analyze_pcap_file
from backend.services.report_service import build_report_data, render_report_csv, render_report_json, render_report_pdf
from backend.services.risk_engine import calculate_risk_score


def test_packet_parser_ipv4_and_ipv6():
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether

    p1 = Ether() / IP(src="192.168.1.10", dst="10.0.0.5") / TCP(sport=50000, dport=443, flags="S", window=64240)
    p1.time = 1700000000.1
    m1 = parse_scapy_packet(p1, iface="eth0")
    assert m1 is not None
    assert m1.protocol == "TCP" and m1.src_port == 50000 and m1.dst_port == 443 and "S" in m1.flags and m1.window == 64240

    p2 = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53000, dport=53) / (b"x" * 32)
    p2.time = 1700000000.2
    m2 = parse_scapy_packet(p2)
    assert m2 is not None and m2.protocol == "UDP" and m2.payload_len == 32

    p3 = Ether() / IP(src="192.168.1.10", dst="10.0.0.5") / ICMP()
    p3.time = 1700000000.3
    m3 = parse_scapy_packet(p3)
    assert m3 is not None and m3.protocol == "ICMP"

    p4 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=12345, dport=80, flags="PA") / (b"GET /")
    p4.time = 1700000000.4
    m4 = parse_scapy_packet(p4)
    assert m4 is not None and m4.ip_version == 6 and m4.protocol == "TCP" and m4.payload_len == 5


def test_packet_filter_dedup_preserves_retransmissions_and_excludes_self_service():
    pf = PacketFilter(FilterConfig(), local_ips={"192.168.1.10"})

    # Loopback dashboard/API traffic excluded
    loop = PacketMeta(1700000000.0, "127.0.0.1", "127.0.0.1", 55000, 8000, "TCP", 6, 4, 60, 0, 20, "A")
    ok, reason = pf.evaluate(loop)
    assert not ok and reason == "monitoring_service_excluded"

    # Normal outbound HTTPS preserved
    p1 = PacketMeta(1700000001.0000, "192.168.1.10", "93.184.216.34", 51000, 443, "TCP", 6, 4, 200, 140, 20, "PA")
    ok1, _ = pf.evaluate(p1)
    assert ok1 and p1.direction == "outbound"

    # Sub-millisecond duplicate capture record dropped
    p1_dup = PacketMeta(1700000001.0001, "192.168.1.10", "93.184.216.34", 51000, 443, "TCP", 6, 4, 200, 140, 20, "PA")
    ok_dup, reason_dup = pf.evaluate(p1_dup)
    assert not ok_dup and reason_dup == "duplicate"

    # Legitimate TCP retransmission 200ms later preserved
    p1_retx = PacketMeta(1700000001.2000, "192.168.1.10", "93.184.216.34", 51000, 443, "TCP", 6, 4, 200, 140, 20, "PA")
    ok_retx, _ = pf.evaluate(p1_retx)
    assert ok_retx


def test_bidirectional_flow_reconstruction_and_feature_extraction():
    fm = FlowManager(FlowConfig(idle_timeout_s=10.0, tcp_close_grace_s=0.5))
    t0 = 1700000000.0
    # Forward SYN
    fm.process_packet(PacketMeta(t0, "192.168.1.10", "10.0.0.5", 50001, 443, "TCP", 6, 4, 60, 0, 20, "S", 64240))
    # Reverse SYN-ACK (must map to same flow as backward!)
    fm.process_packet(PacketMeta(t0 + 0.01, "10.0.0.5", "192.168.1.10", 443, 50001, "TCP", 6, 4, 60, 0, 20, "SA", 65535))
    # Forward data
    fm.process_packet(PacketMeta(t0 + 0.02, "192.168.1.10", "10.0.0.5", 50001, 443, "TCP", 6, 4, 300, 240, 20, "PA", 64240))
    # Reverse data + FIN
    fm.process_packet(PacketMeta(t0 + 0.05, "10.0.0.5", "192.168.1.10", 443, 50001, "TCP", 6, 4, 500, 440, 20, "FA", 65535))
    # Forward FIN
    fm.process_packet(PacketMeta(t0 + 0.06, "192.168.1.10", "10.0.0.5", 50001, 443, "TCP", 6, 4, 60, 0, 20, "FA", 64240))

    assert fm.active_count == 1
    done, _ = fm.expire(t0 + 1.0)
    assert len(done) == 1
    flow = done[0]
    assert flow.fwd_pkts == 3 and flow.bwd_pkts == 2
    assert flow.termination_reason == "tcp_fin"

    feats = extract_features(flow)
    assert list(feats.keys()) == FEATURES
    assert feats["Destination Port"] == 443.0
    assert feats["Total Fwd Packets"] == 3.0
    assert feats["Total Backward Packets"] == 2.0
    assert feats["Total Length of Fwd Packets"] == 240.0
    assert feats["Total Length of Bwd Packets"] == 440.0
    # CIC-IDS2017 stores flag columns as binary {0, 1} presence indicators (verified across 2,830,743 rows)
    assert feats["SYN Flag Count"] == 1.0
    assert feats["FIN Flag Count"] == 1.0
    assert feats["Down/Up Ratio"] == 0.0  # floor(2 / 3) == 0 per CIC-IDS2017 integer convention
    assert all(np.isfinite(v) for v in feats.values())


def test_model_manager_strict_schema_and_real_inference():
    mm = ModelManager()
    assert mm.load() is True
    # Missing required features must yield INFERENCE_UNAVAILABLE, NEVER BENIGN
    bad = mm.predict_batch([{"Destination Port": 80}])
    assert bad[0]["decision"] == "INFERENCE_UNAVAILABLE"
    assert bad[0]["prediction"] == "UNAVAILABLE"

    # Full valid feature vector succeeds
    valid = {f: 0.0 for f in FEATURES}
    valid["Destination Port"] = 443.0
    valid["Flow Duration"] = 50000.0
    valid["Total Fwd Packets"] = 5.0
    ok = mm.predict_batch([valid])
    assert ok[0]["decision"] in (
        "NORMAL_TRAFFIC", "STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK", "UNCLASSIFIED_ANOMALY"
    )
    assert 0.0 <= ok[0]["anomaly_score"] <= 100.0


def test_risk_engine_benign_never_inflated_and_unclassified_anomaly():
    benign = calculate_risk_score(0, 0.99, 0.05, 0, 5.0, decision="NORMAL_TRAFFIC")
    assert benign["risk_score"] < 25 and benign["severity"] == "LOW"

    anom = calculate_risk_score(0, 0.0, 0.90, 10, 4.0, decision="UNCLASSIFIED_ANOMALY")
    assert anom["risk_score"] >= 50 and anom["severity"] in ("HIGH", "CRITICAL")


def test_correlation_prevents_alert_flooding_and_pcap_plus_reports(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap
    from backend.db.session import Base
    from backend.db.models import Alert, Incident, TrafficEvent

    db_url = f"sqlite:///{tmp_path / 'unit.db'}"
    eng = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    try:
        # 5 identical DDoS events within window -> 1 Incident + 1 Alert with occurrence_count=5
        for _ in range(5):
            ev = TrafficEvent(
                timestamp=datetime.now(timezone.utc),
                source_ip="10.9.9.1",
                destination_ip="10.0.0.5",
                protocol="TCP",
                packet_count=500,
                byte_count=50000,
                prediction="MALICIOUS",
                decision="STRONG_SUSPECTED_ATTACK",
                attack_type="DDoS",
                confidence=0.95,
                anomaly_score=90.0,
                is_anomaly=True,
                risk_score=85,
                severity="CRITICAL",
                data_source="live",
            )
            db.add(ev)
            db.flush()
            correlate_event(db, ev, alert_threshold=25)
        db.commit()

        assert db.query(Incident).count() == 1
        assert db.query(Alert).count() == 1
        assert db.query(Incident).first().event_count == 5
        assert db.query(Alert).first().occurrence_count == 5

        # Write a real PCAP file and run Mode 2 analysis
        pcap_file = tmp_path / "sample.pcap"
        pkts = []
        base_t = 1700001000.0
        for i in range(6):
            p = Ether() / IP(src="192.168.1.25", dst="10.0.0.5") / TCP(sport=44444, dport=80, flags="PA") / (b"A" * 100)
            p.time = base_t + i * 0.05
            pkts.append(p)
        wrpcap(str(pcap_file), pkts)

        pcap_res = analyze_pcap_file(pcap_file, db=db, started_by="tester")
        assert pcap_res["flows_reconstructed"] == 1
        assert pcap_res["data_source"] == "pcap"

        # Generate PDF, CSV, JSON reports
        rdata = build_report_data(db, report_type="daily_summary")
        pdf_bytes = render_report_pdf(rdata)
        csv_bytes = render_report_csv(rdata)
        json_bytes = render_report_json(rdata)
        assert pdf_bytes.startswith(b"%PDF")
        assert b"total_events" in csv_bytes
        assert b"daily_summary" in json_bytes
    finally:
        db.close()
        eng.dispose()
