"""
End-to-End Threat Intelligence Validation & Production Readiness Runner.

Executes genuine measurements without ever contacting malicious infrastructure:
  1. SQLite historical & session provenance audit (`ainids.db`).
  2. Controlled 60s benign live capture soak on Windows `Ethernet` (Scapy/Npcap),
     including real benign HTTP/HTTPS/DNS requests, zero-drop check, non-blocking
     enrichment queue drain, private-IP leakage check, and false-positive audit.
  3. All 10 Phase 3 evidence-accuracy invariants on isolated deterministic fixtures.
  4. Report narrative E2E generation check (`latest` session, `detailed` style).
  5. Writes structured JSON output to `reports/benchmarks/ti_e2e_validation.json`.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import sys
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psutil

from backend.capture.capture_manager import CaptureManager
from backend.db import session as db_session
from backend.db.models import EnrichmentJob, MonitoringSession, ThreatIndicator, TrafficEvent
from backend.ml.model_manager import model_manager
from backend.services.report_service import build_report_data
from backend.services.threat_intelligence.enrichment_worker import enrichment_worker
from backend.services.threat_intelligence.evidence_correlator import correlate_evidence
from backend.services.threat_intelligence.intelligence_manager import intelligence_manager
from backend.services.threat_intelligence.privacy import validate_external_indicator

ROOT = Path(__file__).resolve().parent.parent.parent
OUT_JSON = ROOT / "reports" / "benchmarks" / "ti_e2e_validation.json"
DB_PATH = ROOT / "ainids.db"


def audit_db() -> dict:
    conn = sqlite3.connect(str(DB_PATH))
    c = conn.cursor()
    res = {
        "traffic_events_total": c.execute("SELECT COUNT(*) FROM traffic_events").fetchone()[0],
        "network_flows_total": c.execute("SELECT COUNT(*) FROM network_flows").fetchone()[0],
        "enrichment_jobs_by_status": dict(c.execute("SELECT status, COUNT(*) FROM enrichment_jobs GROUP BY status").fetchall()),
        "enriched_classifications_total": c.execute("SELECT COUNT(*) FROM enriched_classifications").fetchone()[0],
        "event_evidence_total": c.execute("SELECT COUNT(*) FROM event_evidence").fetchone()[0],
        "signature_alerts_by_sensor": [
            {"sensor": r[0], "total": r[1], "correlated": r[2]}
            for r in c.execute("SELECT sensor, COUNT(*), SUM(CASE WHEN event_id IS NOT NULL THEN 1 ELSE 0 END) FROM signature_alerts GROUP BY sensor").fetchall()
        ],
        "threat_indicators_by_status": dict(c.execute("SELECT status, COUNT(*) FROM threat_indicators GROUP BY status").fetchall()),
        "cache_by_provider": dict(c.execute("SELECT provider, COUNT(*) FROM intelligence_lookup_cache GROUP BY provider").fetchall()),
        "sessions_36_37": {},
    }
    for sid in (36, 37):
        rows = c.execute(
            "SELECT decision, behaviour_category, severity, enrichment_status, COUNT(*) "
            "FROM traffic_events WHERE session_id=? "
            "GROUP BY decision, behaviour_category, severity, enrichment_status ORDER BY COUNT(*) DESC",
            (sid,),
        ).fetchall()
        res["sessions_36_37"][f"session_{sid}"] = [
            {"decision": r[0], "behaviour_category": r[1], "severity": r[2], "enrichment_status": r[3], "count": r[4]}
            for r in rows
        ]
    conn.close()
    return res


def verify_evidence_invariants() -> dict:
    now = datetime.now(timezone.utc)
    past = (now - timedelta(days=5)).isoformat()
    future = (now + timedelta(days=5)).isoformat()

    checks: dict[str, bool] = {}

    # 1. Reputation alone != attack proof
    r1 = correlate_evidence(
        {"decision": "UNCLASSIFIED_ANOMALY", "risk_score": 28, "behaviour_category": ""},
        [{"provider": "abuseipdb", "evidence_type": "reputation", "hit": True, "proposed_category": "previously_reported_abusive_ip", "feed_lineage": "abuseipdb"}],
        now_utc=now,
    )
    checks["reputation_not_attack_proof"] = r1["enriched_decision"] == "UNCLASSIFIED_ANOMALY" and r1["evidence_strength"] == "WEAK"

    # 2. Clean lookup != benign proof
    r2 = correlate_evidence({"decision": "NORMAL_TRAFFIC", "risk_score": 5}, [], now_utc=now)
    checks["clean_not_benign_proof"] = "does not prove benign" in r2["explanation"].lower()

    # 3. Unknown stays unknown
    r3 = correlate_evidence({"decision": "UNCLASSIFIED_ANOMALY", "risk_score": 20}, [], now_utc=now)
    checks["unknown_stays_unknown"] = r3["enriched_decision"] == "UNCLASSIFIED_ANOMALY" and r3["evidence_strength"] == "INSUFFICIENT"

    # 4. Expired IOC ignored
    r4 = correlate_evidence(
        {"decision": "UNCLASSIFIED_ANOMALY", "risk_score": 30},
        [{"provider": "threatfox", "evidence_type": "ioc_match", "hit": True, "proposed_category": "botnet_cc", "feed_lineage": "abuse_ch", "expires_at": past}],
        now_utc=now,
    )
    checks["expired_ioc_ignored"] = r4["enriched_decision"] == "UNCLASSIFIED_ANOMALY" and r4["independent_malicious_lineages"] == 0

    # 5. ThreatFox + URLhaus shared lineage dedup = 1
    r5 = correlate_evidence(
        {"decision": "UNCLASSIFIED_ANOMALY", "risk_score": 40},
        [
            {"provider": "threatfox", "evidence_type": "ioc_match", "hit": True, "proposed_category": "malware_infrastructure", "feed_lineage": "abuse_ch", "expires_at": future},
            {"provider": "urlhaus", "evidence_type": "ioc_match", "hit": True, "proposed_category": "malware_distribution", "feed_lineage": "abuse_ch", "expires_at": future},
        ],
        now_utc=now,
    )
    checks["shared_lineage_dedup_eq_1"] = r5["independent_malicious_lineages"] == 1

    # 6. Conflicting GreyNoise RIOT vs AbuseIPDB remains visible
    r6 = correlate_evidence(
        {"decision": "UNCLASSIFIED_ANOMALY", "risk_score": 30},
        [
            {"provider": "greynoise", "evidence_type": "infrastructure", "hit": True, "proposed_category": "known_benign_infrastructure", "feed_lineage": "greynoise"},
            {"provider": "abuseipdb", "evidence_type": "reputation", "hit": True, "proposed_category": "previously_reported_abusive_ip", "feed_lineage": "abuseipdb"},
        ],
        now_utc=now,
    )
    checks["conflict_remains_visible"] = r6["conflicting_evidence"] is True and r6["evidence_strength"] == "CONFLICTING"

    # 7. Original ML immutable & effective classification traceable
    checks["original_ml_immutable"] = (
        r5["original_ml_decision"] == "UNCLASSIFIED_ANOMALY"
        and r5["original_risk_score"] == 40
        and r5["enriched_decision"] == "INTELLIGENCE_CORROBORATED_THREAT"
    )

    # 8. Unavailable ML state never fabricated
    r8 = correlate_evidence({"decision": "MODEL_UNAVAILABLE", "risk_score": 0}, [], now_utc=now)
    checks["unavailable_never_fabricated"] = r8["enriched_decision"] == "MODEL_UNAVAILABLE" and r8["evidence_strength"] == "INSUFFICIENT"

    # 9. Privacy blocks private/internal IPs
    priv_blocked = all(not validate_external_indicator("ip", ip)[0] for ip in ("10.0.0.1", "192.168.0.198", "172.20.247.146", "127.0.0.1", "fe80::1"))
    checks["private_ips_blocked"] = priv_blocked

    # 10. Public IP allowed
    checks["public_ip_allowed"] = validate_external_indicator("ip", "1.1.1.1")[0] is True

    return {"all_passed": all(checks.values()), "checks": checks}


def _generate_benign_traffic(stop_evt: threading.Event) -> dict:
    counts = {"dns_ok": 0, "http_ok": 0, "errors": 0}
    hosts = ["example.com", "iana.org", "cloudflare.com"]
    idx = 0
    while not stop_evt.is_set() and idx < 6:
        host = hosts[idx % len(hosts)]
        try:
            socket.getaddrinfo(host, 443)
            counts["dns_ok"] += 1
        except Exception:
            counts["errors"] += 1
        try:
            req = urllib.request.Request(f"https://{host}/", headers={"User-Agent": "Intrusence-BenignValidation/1.0"})
            with urllib.request.urlopen(req, timeout=5) as r:
                r.read(256)
            counts["http_ok"] += 1
        except Exception:
            counts["errors"] += 1
        idx += 1
        stop_evt.wait(timeout=8.0)
    return counts


def run_live_soak(duration_s: int = 60, interface: str = "Ethernet") -> dict:
    proc = psutil.Process(os.getpid())
    ram_before = round(proc.memory_info().rss / (1024 * 1024), 1)
    cpu_samples: list[float] = []

    enrichment_worker.start()
    before_processed = enrichment_worker.processed_total
    before_priv_skips = intelligence_manager.skipped_reasons.get("private_or_non_public_ip", 0)

    cm = CaptureManager()
    res_start = cm.start(iface_name=interface, started_by="ti_e2e_validation")
    session_id = cm._session_id

    benign_stats: dict = {}
    stop_gen = threading.Event()

    def _gen():
        nonlocal benign_stats
        benign_stats = _generate_benign_traffic(stop_gen)

    gen_t = threading.Thread(target=_gen, daemon=True)
    gen_t.start()

    t0 = time.monotonic()
    while (time.monotonic() - t0) < duration_s:
        cpu_samples.append(proc.cpu_percent(interval=1.0))

    stop_gen.set()
    gen_t.join(timeout=5.0)
    live_stats_pre_stop = cm.get_live_stats()
    stop_res = cm.stop()

    # Wait briefly for any queued enrichment jobs to drain
    drain_t0 = time.monotonic()
    while (enrichment_worker.queue_depth > 0 or len(enrichment_worker._inflight) > 0) and (time.monotonic() - drain_t0) < 20.0:
        time.sleep(0.5)

    after_processed = enrichment_worker.processed_total
    after_priv_skips = intelligence_manager.skipped_reasons.get("private_or_non_public_ip", 0)
    ram_after = round(proc.memory_info().rss / (1024 * 1024), 1)

    enrichment_worker.stop(timeout_s=3.0)

    # Inspect recorded flows & decisions for this live session
    db = db_session.SessionLocal()
    try:
        rows = db.query(TrafficEvent).filter(TrafficEvent.session_id == session_id).all() if session_id else []
        by_decision: dict[str, int] = {}
        by_cat: dict[str, int] = {}
        by_sev: dict[str, int] = {}
        by_enr: dict[str, int] = {}
        non_normal_samples: list[dict] = []
        for r in rows:
            by_decision[r.decision or "NULL"] = by_decision.get(r.decision or "NULL", 0) + 1
            if r.behaviour_category:
                by_cat[r.behaviour_category] = by_cat.get(r.behaviour_category, 0) + 1
            by_sev[r.severity or "NULL"] = by_sev.get(r.severity or "NULL", 0) + 1
            by_enr[r.enrichment_status or "NULL"] = by_enr.get(r.enrichment_status or "NULL", 0) + 1
            if r.decision not in ("NORMAL_TRAFFIC", "INSUFFICIENT_DATA", "BENIGN_ANOMALY") and len(non_normal_samples) < 15:
                non_normal_samples.append({
                    "event_id": r.id,
                    "src": r.source_ip,
                    "dst": r.destination_ip,
                    "dport": r.destination_port,
                    "proto": r.protocol,
                    "decision": r.decision,
                    "behaviour_category": r.behaviour_category,
                    "severity": r.severity,
                    "risk_score": r.risk_score,
                    "enrichment_status": r.enrichment_status,
                    "enriched_decision": r.enriched_decision,
                    "evidence_strength": r.evidence_strength,
                    "rf_benign_prob": r.benign_probability,
                    "anomaly_score": r.anomaly_score,
                })
        ti_stats = intelligence_manager.get_statistics(db)
        report_meta = build_report_data(
            db,
            report_type="daily_summary",
            report_style="detailed",
            session_id="latest",
        )
        rep_validation = report_meta.get("consistency_validation") or report_meta.get("validation") or {}
        rep_ti = report_meta.get("threat_intelligence") or report_meta.get("threat_intelligence_summary") or {}
        rep_sensor_status = {
            p["name"]: {"status": p["status"], "enabled": p["enabled"], "configured": p["configured"]}
            for p in (rep_ti.get("providers_status") or [])
        }
    finally:
        db.close()

    return {
        "session_id": session_id,
        "interface": interface,
        "duration_s": duration_s,
        "start_result": res_start,
        "stop_result": stop_res,
        "benign_traffic_generated": benign_stats,
        "capture_metrics": {
            "packet_counters": live_stats_pre_stop.get("packet_counters"),
            "filter_stats": live_stats_pre_stop.get("filter_stats"),
            "active_flows": live_stats_pre_stop.get("active_flows"),
            "completed_flows": live_stats_pre_stop.get("completed_flows"),
            "normal_flows": live_stats_pre_stop.get("normal_flows"),
            "suspicious_flows": live_stats_pre_stop.get("suspicious_flows"),
            "latencies_ms": live_stats_pre_stop.get("latencies_ms"),
        },
        "resources": {
            "ram_before_mb": ram_before,
            "ram_after_mb": ram_after,
            "ram_delta_mb": round(ram_after - ram_before, 1),
            "avg_cpu_pct": round(sum(cpu_samples) / len(cpu_samples), 2) if cpu_samples else 0.0,
            "peak_cpu_pct": round(max(cpu_samples), 2) if cpu_samples else 0.0,
        },
        "enrichment_pipeline": {
            "worker_processed_delta": after_processed - before_processed,
            "private_ip_skips_delta": after_priv_skips - before_priv_skips,
            "observability": ti_stats.get("observability"),
            "cache": ti_stats.get("cache"),
        },
        "session_breakdown": {
            "total_events": len(rows),
            "by_decision": by_decision,
            "by_behaviour_category": by_cat,
            "by_severity": by_sev,
            "by_enrichment_status": by_enr,
            "non_normal_samples": non_normal_samples,
        },
        "report_e2e_check": {
            "validation_passed": rep_validation,
            "providers_status": rep_sensor_status,
        },
    }


def main() -> int:
    from backend.capture.interface_manager import list_interfaces

    db_session.init_db(f"sqlite:///{DB_PATH.as_posix()}")
    model_manager.load()
    active_iface = "Wi-Fi"
    for i in list_interfaces():
        n = str(i.get("name") or "")
        if i.get("is_up") and i.get("capture_supported") and "loopback" not in n.lower() and "wsl" not in n.lower() and "vethernet" not in n.lower():
            active_iface = n
            break
    result = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "selected_interface": active_iface,
        "db_audit_before": audit_db(),
        "evidence_invariants": verify_evidence_invariants(),
        "live_60s_soak": run_live_soak(duration_s=60, interface=active_iface),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
