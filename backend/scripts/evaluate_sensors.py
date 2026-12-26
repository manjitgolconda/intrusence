"""
Reproducible Hybrid Sensor Validation & Performance Benchmark Script.

Runs strictly against authorized locally-synthesized offline lab PCAPs (zero
external network traffic):
  1. benign_lab.pcap  — clean DNS, HTTPS/TLS handshake, normal HTTP GET
  2. attack_lab.pcap  — HTTP exploit-test probe, TCP SYN port scan, repeated SSH
                        probes, suspicious DNS query, invalid SYN+FIN packet

Executes:
  - Intrusence PCAP pipeline (reconstructs flows, extracts 65 features, IF+RF+Contextual)
  - Genuine Suricata 8.x (`-r`) with `intrusence-lab-test.rules` AND ET Open check
  - Genuine Zeek (`-r`, if installed in WSL2/native) with JSON logs
  - Bounded SensorIngestionWorker resource & latency benchmark (CPU, RAM, DB growth)
  - Duplicate prevention & correlation verification

Writes structured JSON to `reports/benchmarks/sensor_hybrid_evaluation.json`.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

import psutil
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.db.models import Base, SignatureAlert, TrafficEvent
from backend.ml.model_manager import model_manager
from backend.services.pcap_service import analyze_pcap_file
from backend.services.sensors.sensor_worker import SensorIngestionWorker
from backend.services.sensors.suricata_sensor import (
    analyze_pcap_with_suricata,
    check_suricata_environment,
    ingest_eve_alerts,
)
from backend.services.sensors.zeek_sensor import (
    analyze_pcap_with_zeek,
    check_zeek_environment,
    ingest_zeek_log,
)

ROOT = Path(__file__).resolve().parent.parent.parent
LAB_RULES = ROOT / "configs" / "suricata" / "intrusence-lab-test.rules"
SURICATA_CFG = ROOT / "configs" / "suricata" / "suricata-intrusence.yaml"
OUT_JSON = ROOT / "reports" / "benchmarks" / "sensor_hybrid_evaluation.json"


def _tcp_handshake(pkts: list, src: str, dst: str, sport: int, dport: int, base_ts: float, payload: bytes | None = None) -> float:
    t = base_ts
    for flags, s, d, sp, dp, seq, ack, data in [
        ("S", src, dst, sport, dport, 1000, 0, None),
        ("SA", dst, src, dport, sport, 2000, 1001, None),
        ("A", src, dst, sport, dport, 1001, 2001, None),
    ]:
        p = Ether() / IP(src=s, dst=d) / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack)
        if data:
            p = p / Raw(load=data)
        p.time = t
        pkts.append(p)
        t += 0.02

    seq_c, ack_c = 1001, 2001
    if payload:
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq_c, ack=ack_c) / Raw(load=payload)
        p.time = t
        pkts.append(p)
        t += 0.03
        seq_c += len(payload)
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        pr = Ether() / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="PA", seq=ack_c, ack=seq_c) / Raw(load=resp)
        pr.time = t
        pkts.append(pr)
        t += 0.02
        ack_c += len(resp)

    for flags, s, d, sp, dp, sq, ak in [
        ("FA", src, dst, sport, dport, seq_c, ack_c),
        ("FA", dst, src, dport, sport, ack_c, seq_c + 1),
        ("A", src, dst, sport, dport, seq_c + 1, ack_c + 1),
    ]:
        p = Ether() / IP(src=s, dst=d) / TCP(sport=sp, dport=dp, flags=flags, seq=sq, ack=ak)
        p.time = t
        pkts.append(p)
        t += 0.02
    return t + 0.1


def build_lab_pcaps(tmp_dir: Path) -> tuple[Path, Path]:
    base_ts = time.time() - 60.0

    # Benign PCAP: clean DNS + normal HTTP GET + normal HTTPS-like exchange
    benign_pkts: list = []
    t = base_ts
    dns_q = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    dns_q.time = t
    benign_pkts.append(dns_q)
    t = _tcp_handshake(
        benign_pkts, "192.168.1.10", "93.184.216.34", 51001, 80, t + 0.2,
        payload=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    t = _tcp_handshake(
        benign_pkts, "192.168.1.10", "93.184.216.34", 51002, 443, t + 0.2,
        payload=b"\x16\x03\x01\x00\x05hello",
    )
    benign_pcap = tmp_dir / "benign_lab.pcap"
    wrpcap(str(benign_pcap), benign_pkts)

    # Attack-labelled Lab PCAP (strictly local synthetic packets)
    attack_pkts: list = []
    ta = base_ts + 10.0
    # 1. HTTP test exploit probe (SID 9900001)
    ta = _tcp_handshake(
        attack_pkts, "192.168.1.50", "10.0.0.20", 52001, 80, ta,
        payload=b"GET /intrusence-lab-test-exploit?id=1 HTTP/1.1\r\nHost: 10.0.0.20\r\n\r\n",
    )
    # 2. Suspicious DNS test query (SID 9900004)
    dq = Ether() / IP(src="192.168.1.50", dst="8.8.8.8") / UDP(sport=53010, dport=53) / DNS(rd=1, qd=DNSQR(qname="c2-test.intrusence.invalid"))
    dq.time = ta
    attack_pkts.append(dq)
    ta += 0.2
    # 3. Repeated SSH connection attempts (SID 9900002)
    for idx in range(4):
        p = Ether() / IP(src="192.168.1.50", dst="10.0.0.21") / TCP(sport=54000 + idx, dport=22, flags="S", seq=100 + idx)
        p.time = ta + idx * 0.2
        attack_pkts.append(p)
    ta += 1.2
    # 4. TCP SYN port scan across 6 ports (SID 9900003)
    for idx, dport in enumerate((21, 23, 25, 80, 443, 8080)):
        p = Ether() / IP(src="192.168.1.60", dst="10.0.0.22") / TCP(sport=55000 + idx, dport=dport, flags="S", seq=200 + idx)
        p.time = ta + idx * 0.1
        attack_pkts.append(p)
    ta += 1.0
    # 5. Invalid SYN+FIN packet (SID 9900005)
    sf = Ether() / IP(src="192.168.1.70", dst="10.0.0.23") / TCP(sport=56000, dport=80, flags="SF", seq=300)
    sf.time = ta
    attack_pkts.append(sf)

    attack_pcap = tmp_dir / "attack_lab.pcap"
    wrpcap(str(attack_pcap), attack_pkts)
    return benign_pcap, attack_pcap


def main() -> int:
    model_manager.load()
    proc = psutil.Process(os.getpid())
    ram_before_mb = proc.memory_info().rss / (1024 * 1024)
    cpu_before = proc.cpu_percent(interval=0.1)

    suri_env = check_suricata_environment(use_cache=False)
    zeek_env = check_zeek_environment(use_cache=False)

    report: dict = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "validation_mode": "OFFLINE_LAB_PCAP",
        "live_physical_nic_sensor_verified": False,
        "environment": {"suricata": suri_env, "zeek": zeek_env},
        "benign_pcap": {},
        "attack_pcap": {},
        "performance": {},
    }

    with tempfile.TemporaryDirectory(prefix="intrusence_sensor_eval_") as tmp:
        tmp_dir = Path(tmp)
        benign_pcap, attack_pcap = build_lab_pcaps(tmp_dir)

        db_path = tmp_dir / "eval.db"
        engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        SessionLocal = sessionmaker(bind=engine)
        db = SessionLocal()

        try:
            for label, pcap in (("benign_pcap", benign_pcap), ("attack_pcap", attack_pcap)):
                t_pcap = time.perf_counter()
                pcap_res = analyze_pcap_file(pcap, db, started_by="sensor_eval")
                pcap_ms = round((time.perf_counter() - t_pcap) * 1000.0, 2)
                entry: dict = {
                    "pcap_file": pcap.name,
                    "pcap_size_bytes": pcap.stat().st_size,
                    "intrusence_pcap_ms": pcap_ms,
                    "intrusence_result": pcap_res,
                }

                # Suricata analysis with lab ruleset
                if suri_env["installed"]:
                    s_out = tmp_dir / f"suri_{label}"
                    s_res = analyze_pcap_with_suricata(pcap, rules_path=LAB_RULES, output_dir=s_out, config_path=SURICATA_CFG)
                    entry["suricata_run"] = {k: v for k, v in s_res.items() if k != "eve_lines"}
                    if s_res.get("ok") and s_res.get("eve_lines"):
                        ing1 = ingest_eve_alerts(db, s_res["eve_lines"], tolerance_s=30.0)
                        ing2 = ingest_eve_alerts(db, s_res["eve_lines"], tolerance_s=30.0)
                        entry["suricata_ingest_1"] = ing1
                        entry["suricata_ingest_2_dedup"] = ing2

                        # Worker tailing benchmark on generated eve.json
                        w = SensorIngestionWorker(poll_interval_s=0.5, max_lines_per_tick=500)
                        w.configure_paths(eve_path=s_out / "eve.json")
                        t_w = time.perf_counter()
                        w_poll = w.poll_once(db=db)
                        entry["suricata_worker_dedup_poll"] = {
                            "result": w_poll,
                            "latency_ms": round((time.perf_counter() - t_w) * 1000.0, 2),
                            "duplicates_skipped": w.suricata.duplicates_skipped,
                        }

                # Zeek analysis (if installed)
                if zeek_env["installed"]:
                    z_out = tmp_dir / f"zeek_{label}"
                    z_res = analyze_pcap_with_zeek(pcap, output_dir=z_out)
                    entry["zeek_run"] = {k: v for k, v in z_res.items() if k != "logs"}
                    if z_res.get("ok"):
                        z_ing: dict = {}
                        z_ing_dedup: dict = {}
                        for lname, llines in z_res["logs"].items():
                            z_ing[lname] = ingest_zeek_log(db, lname, llines, tolerance_s=30.0)
                            z_ing_dedup[lname] = ingest_zeek_log(db, lname, llines, tolerance_s=30.0)
                        entry["zeek_ingest"] = z_ing
                        entry["zeek_ingest_2_dedup"] = z_ing_dedup

                        wz = SensorIngestionWorker(poll_interval_s=0.5, max_lines_per_tick=500)
                        wz.configure_paths(zeek_dir=z_out)
                        t_wz = time.perf_counter()
                        wz_poll = wz.poll_once(db=db)
                        entry["zeek_worker_dedup_poll"] = {
                            "result": wz_poll,
                            "latency_ms": round((time.perf_counter() - t_wz) * 1000.0, 2),
                            "duplicates_skipped": wz.zeek.duplicates_skipped,
                            "malformed_lines": wz.zeek.malformed_lines,
                        }

                report[label] = entry

            # Multi-source summary across eval DB
            report["db_summary"] = {
                "traffic_events": db.query(TrafficEvent).count(),
                "suricata_alerts_total": db.query(SignatureAlert).filter(SignatureAlert.sensor == "suricata").count(),
                "suricata_correlated": db.query(SignatureAlert).filter(SignatureAlert.sensor == "suricata", SignatureAlert.event_id.isnot(None)).count(),
                "suricata_unmatched": db.query(SignatureAlert).filter(SignatureAlert.sensor == "suricata", SignatureAlert.event_id.is_(None)).count(),
                "zeek_observations_total": db.query(SignatureAlert).filter(SignatureAlert.sensor == "zeek").count(),
                "zeek_correlated": db.query(SignatureAlert).filter(SignatureAlert.sensor == "zeek", SignatureAlert.event_id.isnot(None)).count(),
                "zeek_unmatched": db.query(SignatureAlert).filter(SignatureAlert.sensor == "zeek", SignatureAlert.event_id.is_(None)).count(),
                "db_size_kb": round(db_path.stat().st_size / 1024.0, 1) if db_path.exists() else 0.0,
            }
            ram_after_mb = proc.memory_info().rss / (1024 * 1024)
            cpu_after = proc.cpu_percent(interval=0.1)
            report["performance"] = {
                "ram_before_mb": round(ram_before_mb, 1),
                "ram_after_mb": round(ram_after_mb, 1),
                "ram_delta_mb": round(ram_after_mb - ram_before_mb, 1),
                "cpu_before_pct": cpu_before,
                "cpu_after_pct": cpu_after,
            }
        finally:
            db.close()
            engine.dispose()

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
