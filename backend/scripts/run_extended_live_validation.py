"""
Extended Live Validation & Labelled Attack Evaluation Harness.

Supports configurable duration (--duration-seconds 300|900|1800) for:
  - Live benign validation on authorized Ethernet adapter (HTTPS browsing, DNS queries,
    downloads, cloud-style HTTPS POST upload, periodic sync)
  - Read-only replay of existing 15-min (Session #29) and 36-min (Session #17) real captures
    under current ctx-2.1.0 + v2.2-evidence-calibrated (explicitly labeled as replays)
  - Labelled attack recall on 50,000-row held-out CIC-IDS2017 slice + controlled lab fixtures

Outputs: reports/benchmarks/extended_live_validation.json
"""

from __future__ import annotations

import argparse
import json
import socket
import sqlite3
import sys
import threading
import time
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.config.settings import get_settings
from backend.db import session as db_session
from backend.db.models import TrafficEvent
from backend.flows.feature_schema import FEATURES
from backend.ml.model_manager import RF_ATTACK_CONFIDENCE_THRESHOLD, model_manager
from backend.services.contextual_analyzer import ANALYZER_VERSION, reset_activity_tracker
from backend.services.inference_engine import _apply_stage3_and_risk
from backend.services.risk_engine import RISK_FORMULA_VERSION
from backend.utils.datetime_utils import serialize_utc, utc_now

OUT_PATH = ROOT / "reports" / "benchmarks" / "extended_live_validation.json"


def _load_list_json(path: Path, key: str) -> list[str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [str(x) for x in raw]
    return [str(x) for x in raw.get(key, next(iter(raw.values())))]


def run_live_benign_session(duration_s: int, iface: str = "Ethernet") -> dict[str, Any]:
    from backend.capture.capture_manager import CaptureManager

    cm = CaptureManager()
    res = cm.start(iface)
    if not res.get("success"):
        return {"ran": False, "error": res.get("message", "start_failed")}
    sid = res.get("session_id")
    print(f"[Live] Started Session #{sid} on {iface} for {duration_s}s...")

    stop_ev = threading.Event()
    activities = {"dns": 0, "https_get": 0, "https_post_sync": 0}

    def _benign_gen():
        hosts = ["example.com", "www.cloudflare.com", "www.iana.org", "www.wikipedia.org", "httpbin.org"]
        urls = ["https://example.com/", "https://www.cloudflare.com/", "https://www.iana.org/"]
        idx = 0
        while not stop_ev.is_set():
            try:
                socket.getaddrinfo(hosts[idx % len(hosts)], 443)
                activities["dns"] += 1
            except Exception:
                pass
            try:
                req = urllib.request.Request(urls[idx % len(urls)], headers={"User-Agent": "Intrusence-Validator/2.1"})
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    resp.read(16384)
                activities["https_get"] += 1
            except Exception:
                pass
            # Periodic small cloud-sync-style HTTPS POST every 4th cycle (~24s)
            if idx % 4 == 2:
                try:
                    payload = b"x" * 16384
                    req_p = urllib.request.Request(
                        "https://httpbin.org/post",
                        data=payload,
                        method="POST",
                        headers={"User-Agent": "Intrusence-Validator/2.1", "Content-Type": "application/octet-stream"},
                    )
                    with urllib.request.urlopen(req_p, timeout=5.0) as rp:
                        rp.read(1024)
                    activities["https_post_sync"] += 1
                except Exception:
                    pass
            idx += 1
            stop_ev.wait(6.0)

    t = threading.Thread(target=_benign_gen, daemon=True)
    t.start()
    time.sleep(float(duration_s))
    stop_ev.set()
    t.join(timeout=8.0)
    cm.stop()

    db = db_session.SessionLocal()
    try:
        events = db.query(TrafficEvent).filter(TrafficEvent.session_id == sid).all()
        total = len(events)
        if_anom = sum(1 for e in events if e.is_anomaly)
        rf_mal = sum(1 for e in events if e.prediction == "MALICIOUS")
        rf_ben = total - rf_mal
        unclass = sum(1 for e in events if e.decision == "UNCLASSIFIED_ANOMALY")
        susp = sum(1 for e in events if e.decision == "SUSPICIOUS_BEHAVIOUR")
        ben_anom = sum(1 for e in events if e.decision == "BENIGN_ANOMALY")
        return {
            "ran": True,
            "mode": "live_capture",
            "session_id": sid,
            "interface": iface,
            "duration_s": duration_s,
            "activities_executed": activities,
            "total_eligible_flows": total,
            "if_anomaly_count": if_anom,
            "if_anomaly_rate_pct": round(if_anom * 100.0 / total, 2) if total else 0.0,
            "rf_benign_count": rf_ben,
            "rf_benign_rate_pct": round(rf_ben * 100.0 / total, 2) if total else 0.0,
            "rf_attack_count": rf_mal,
            "rf_attack_rate_pct": round(rf_mal * 100.0 / total, 2) if total else 0.0,
            "unclassified_count": unclass,
            "unclassified_rate_pct": round(unclass * 100.0 / total, 2) if total else 0.0,
            "suspicious_count": susp,
            "suspicious_rate_pct": round(susp * 100.0 / total, 2) if total else 0.0,
            "benign_anomaly_count": ben_anom,
            "decisions": dict(Counter(e.decision or "NONE" for e in events)),
            "behaviour_categories": dict(Counter(e.behaviour_category or "NONE" for e in events)),
            "severities": dict(Counter(e.severity or "LOW" for e in events)),
        }
    finally:
        db.close()


def replay_historical_session(session_id: int, label: str) -> dict[str, Any]:
    conn = sqlite3.connect(str(ROOT / "ainids.db"))
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        """
        SELECT te.id, te.flow_id, te.source_ip, te.destination_ip, te.source_port, te.destination_port,
               te.protocol, te.benign_probability, te.highest_attack_probability, te.anomaly_score,
               nf.features_json, nf.fwd_packets, nf.bwd_packets, nf.fwd_bytes, nf.bwd_bytes, nf.duration_s
        FROM traffic_events te
        JOIN network_flows nf ON te.flow_id = nf.flow_id
        WHERE te.session_id = ? AND nf.features_json IS NOT NULL
        ORDER BY te.id ASC
        """,
        (session_id,),
    ).fetchall()
    conn.close()
    if not rows:
        return {"label": label, "session_id": session_id, "available": False}

    fdicts = [json.loads(r["features_json"]) for r in rows]
    ml_out = model_manager.predict_batch(fdicts, include_explanations=False, data_source="pcap")
    reset_activity_tracker()
    decs: Counter[str] = Counter()
    behavs: Counter[str] = Counter()
    sevs: Counter[str] = Counter()
    if_anom = 0
    rf_mal = 0
    for idx, (r, fd, m) in enumerate(zip(rows, fdicts, ml_out)):
        if m["is_anomaly"]:
            if_anom += 1
        if m["prediction"] == "MALICIOUS":
            rf_mal += 1
        meta = {
            "flow_id": r["flow_id"], "src_ip": r["source_ip"], "dst_ip": r["destination_ip"],
            "src_port": r["source_port"] or 0, "dst_port": r["destination_port"] or 0,
            "protocol": r["protocol"] or "TCP", "fwd_packets": r["fwd_packets"] or 0,
            "bwd_packets": r["bwd_packets"] or 0, "fwd_bytes": r["fwd_bytes"] or 0,
            "bwd_bytes": r["bwd_bytes"] or 0, "duration_s": r["duration_s"] or 0.0,
            "last_ts": 1700000000.0 + idx,
        }
        out = _apply_stage3_and_risk(meta, fd, m, "pcap", 3.0, 0, None)
        decs[out["decision"]] += 1
        behavs[str(out.get("behaviour_category") or "NONE")] += 1
        sevs[out["severity"]] += 1

    total = len(rows)
    return {
        "label": label,
        "mode": "read_only_historical_replay",
        "session_id": session_id,
        "available": True,
        "total_eligible_flows": total,
        "if_anomaly_rate_pct": round(if_anom * 100.0 / total, 2),
        "rf_benign_rate_pct": round((total - rf_mal) * 100.0 / total, 2),
        "rf_attack_rate_pct": round(rf_mal * 100.0 / total, 2),
        "unclassified_rate_pct": round(decs["UNCLASSIFIED_ANOMALY"] * 100.0 / total, 2),
        "suspicious_rate_pct": round(decs["SUSPICIOUS_BEHAVIOUR"] * 100.0 / total, 2),
        "decisions": dict(decs),
        "behaviour_categories": dict(behavs),
        "severities": dict(sevs),
    }


def eval_labelled_attacks() -> dict[str, Any]:
    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(ROOT / "datasets/processed/cicids2017_y.npy", mmap_mode="r")
    test_idx = np.load(ROOT / "datasets/splits/test_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    labels = _load_list_json(ROOT / "datasets/processed/label_names.json", "labels")
    col_idx = [feat_cols.index(f) for f in model_manager.preprocessor.features]
    ben_id = labels.index("BENIGN")

    rng = np.random.default_rng(42)
    chosen = np.sort(rng.choice(test_idx, size=min(50000, len(test_idx)), replace=False))
    Xs = model_manager.preprocessor.transform(np.asarray(X_all[chosen][:, col_idx], dtype=np.float64))
    ys = np.asarray(y_all[chosen], dtype=np.int64)
    y_mal = (ys != ben_id).astype(np.int64)

    _, _, _, _, if_anom = model_manager.score_anomaly_full(Xs)
    probas = model_manager.random_forest.predict_proba(Xs)
    rf_classes = list(model_manager.random_forest.classes_)
    ben_col = rf_classes.index(ben_id)
    best_col = np.argmax(probas, axis=1)
    pred_cls = np.array([rf_classes[c] for c in best_col], dtype=np.int64)
    atk_p = probas.copy()
    atk_p[:, ben_col] = -1.0
    max_atk_p = np.max(atk_p, axis=1)
    rf_gated = ((pred_cls != ben_id) & (max_atk_p >= RF_ATTACK_CONFIDENCE_THRESHOLD)).astype(np.int64)
    hybrid = (if_anom | (rf_gated == 1)).astype(np.int64)

    # Lab fixtures including outbound exfil on non-standard port
    base = {f: 0.0 for f in FEATURES}
    base["ACK Flag Count"] = 1.0
    ml_b = {"benign_probability": 0.94, "summed_attack_probability": 0.06, "highest_attack_probability": 0.047, "highest_attack_class": "Infiltration", "anomaly_score": 91.6, "if_raw_score": -0.06, "decision": "UNCLASSIFIED_ANOMALY", "prediction": "ANOMALY", "attack_type": "Unclassified Anomaly"}

    reset_activity_tracker()
    ev7479 = _apply_stage3_and_risk(
        {"flow_id": "7479-sim", "src_ip": "192.168.0.198", "dst_ip": "172.217.114.4", "src_port": 52756, "dst_port": 443, "protocol": "TCP", "fwd_packets": 424, "bwd_packets": 234, "fwd_bytes": 591167, "bwd_bytes": 15228, "last_ts": 1700000000.0},
        base, ml_b, "pcap", 3.0, 0, None,
    )
    reset_activity_tracker()
    exfil = _apply_stage3_and_risk(
        {"flow_id": "exfil-1", "src_ip": "192.168.0.198", "dst_ip": "93.184.216.34", "src_port": 52757, "dst_port": 8443, "protocol": "TCP", "fwd_packets": 4000, "bwd_packets": 50, "fwd_bytes": 6_000_000, "bwd_bytes": 10000, "last_ts": 1700000000.0},
        base, dict(ml_b, benign_probability=0.80, summed_attack_probability=0.20), "pcap", 3.0, 5, None,
    )

    return {
        "cicids2017_50k": {
            "precision": round(float(precision_score(y_mal, hybrid, zero_division=0)), 5),
            "recall": round(float(recall_score(y_mal, hybrid, zero_division=0)), 5),
            "f1": round(float(f1_score(y_mal, hybrid, zero_division=0)), 5),
            "rf_gated_macro_f1": round(float(f1_score(ys, np.where(rf_gated == 1, pred_cls, ben_id), average="macro", zero_division=0)), 5),
        },
        "outbound_fixtures": {
            "event_7479_single_443_upload": {"decision": ev7479["decision"], "behaviour": ev7479["behaviour_category"], "severity": ev7479["severity"], "risk": ev7479["risk_score"]},
            "non_std_port_6mb_exfil": {"decision": exfil["decision"], "behaviour": exfil["behaviour_category"], "severity": exfil["severity"], "risk": exfil["risk_score"]},
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration-seconds", type=int, default=300)
    parser.add_argument("--interface", type=str, default="Ethernet")
    args = parser.parse_args()

    t0 = time.perf_counter()
    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)
    model_manager.load()

    live = run_live_benign_session(args.duration_seconds, args.interface)
    r15 = replay_historical_session(29, "15min_session_29_replay")
    r36 = replay_historical_session(17, "36min_session_17_replay")
    atk = eval_labelled_attacks()

    report = {
        "generated_at": serialize_utc(utc_now(), include_ms=True),
        "analyzer_version": ANALYZER_VERSION,
        "risk_formula_version": RISK_FORMULA_VERSION,
        "live_benign_smoke_test": live,
        "historical_session_replays": [r15, r36],
        "labelled_attack_evaluation": atk,
        "manual_extended_live_commands": {
            "15_min_functional": "python -m backend.scripts.run_extended_live_validation --duration-seconds 900 --interface Ethernet",
            "30_min_sustained": "python -m backend.scripts.run_extended_live_validation --duration-seconds 1800 --interface Ethernet",
        },
        "runtime_s": round(time.perf_counter() - t0, 2),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {OUT_PATH} ({report['runtime_s']}s)")


if __name__ == "__main__":
    main()
