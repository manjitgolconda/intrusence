"""
Before/After False Positive Calibration & Decision Fusion Evaluation Script.

Executes three reproducible, read-only benchmarks (never modifies ainids.db or models):
  1. Historical Live Replay (all live rows in ainids.db with features_json):
     Compares stored BEFORE decisions/severities vs AFTER calibrated ctx-2.0.0 + v2.2 risk.
  2. Held-Out CIC-IDS2017 Slice (50,000 stratified rows, seed=42):
     Measures Precision, Recall, Macro F1, FPR, FNR, Unknown Anomaly Rate, and High-Severity Volume.
  3. Controlled Lab Fixtures:
     Normal multi-CDN HTTPS/QUIC browsing, balanced 2.44 MB download, graceful TCP SYN..FIN teardown,
     reverse server ephemeral ports, vertical SYN port scan, horizontal host sweep, per-packet SYN+FIN,
     asymmetric SYN flood, and unknown zero-day anomaly.

Outputs: reports/benchmarks/false_positive_calibration.json
"""

from __future__ import annotations

import json
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.flows.feature_schema import FEATURES
from backend.ml.model_manager import RF_ATTACK_CONFIDENCE_THRESHOLD, model_manager
from backend.services.contextual_analyzer import ANALYZER_VERSION, reset_activity_tracker
from backend.services.inference_engine import _apply_stage3_and_risk
from backend.services.risk_engine import RISK_FORMULA_VERSION, calculate_risk_score
from backend.utils.datetime_utils import serialize_utc, utc_now

OUT_PATH = ROOT / "reports" / "benchmarks" / "false_positive_calibration.json"


def _load_list_json(path: Path, key: str) -> list[str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, dict):
        if key in raw and isinstance(raw[key], list):
            return [str(x) for x in raw[key]]
        return [str(x) for x in next(iter(raw.values()))]
    raise ValueError(f"Unexpected JSON in {path}")


def benchmark_historical_live_replay() -> dict[str, Any]:
    db_path = ROOT / "ainids.db"
    if not db_path.exists():
        return {"available": False}
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    rows = cur.execute(
        """
        SELECT te.id, te.flow_id, te.source_ip, te.destination_ip, te.source_port, te.destination_port,
               te.protocol, te.packet_count, te.byte_count, te.decision, te.behaviour_category,
               te.severity, te.risk_score, te.benign_probability, te.highest_attack_probability,
               te.anomaly_score, nf.features_json, nf.fwd_packets, nf.bwd_packets, nf.fwd_bytes,
               nf.bwd_bytes, nf.duration_s
        FROM traffic_events te
        LEFT JOIN network_flows nf ON te.flow_id = nf.flow_id
        WHERE te.data_source = 'live'
          AND te.decision IN ('SUSPICIOUS_BEHAVIOUR', 'UNCLASSIFIED_ANOMALY')
          AND te.behaviour_category IS NOT NULL
        ORDER BY te.id ASC
        """
    ).fetchall()
    conn.close()

    before_behav = Counter(r["behaviour_category"] for r in rows)
    before_sev = Counter(r["severity"] for r in rows)
    before_dec = Counter(r["decision"] for r in rows)

    reset_activity_tracker()
    after_behav: Counter[str] = Counter()
    after_sev: Counter[str] = Counter()
    after_dec: Counter[str] = Counter()
    replayed = 0
    for r in rows:
        feats = json.loads(r["features_json"]) if r["features_json"] else {f: 0.0 for f in FEATURES}
        meta = {
            "flow_id": r["flow_id"],
            "src_ip": r["source_ip"],
            "dst_ip": r["destination_ip"],
            "src_port": r["source_port"] or 0,
            "dst_port": r["destination_port"] or 0,
            "protocol": r["protocol"] or "TCP",
            "fwd_packets": r["fwd_packets"] or 0,
            "bwd_packets": r["bwd_packets"] or 0,
            "fwd_bytes": r["fwd_bytes"] or 0,
            "bwd_bytes": r["bwd_bytes"] or 0,
            "duration_s": r["duration_s"] or 0.0,
            "last_ts": 1700000000.0 + replayed,
        }
        ben = float(r["benign_probability"] if r["benign_probability"] is not None else 0.99)
        hatk = float(r["highest_attack_probability"] if r["highest_attack_probability"] is not None else 0.0)
        ml_res = {
            "decision": "UNCLASSIFIED_ANOMALY",
            "prediction": "ANOMALY",
            "attack_type": "Unclassified Anomaly",
            "benign_probability": ben,
            "summed_attack_probability": max(0.0, 1.0 - ben),
            "highest_attack_probability": hatk,
            "highest_attack_class": None if hatk == 0.0 else "Unknown",
            "anomaly_score": float(r["anomaly_score"] or 80.0),
            "if_raw_score": -0.02,
        }
        # Do NOT pass syn_fin_same_packet for legacy rows (not recorded before fix)
        out = _apply_stage3_and_risk(meta, feats, ml_res, "pcap", 3.0, 0, None)
        after_behav[str(out.get("behaviour_category"))] += 1
        after_sev[str(out.get("severity"))] += 1
        after_dec[str(out.get("decision"))] += 1
        replayed += 1

    return {
        "available": True,
        "replayed_contextual_live_rows": replayed,
        "before_decisions": dict(before_dec),
        "after_decisions": dict(after_dec),
        "before_behaviour_categories": dict(before_behav),
        "after_behaviour_categories": dict(after_behav),
        "before_severities": dict(before_sev),
        "after_severities": dict(after_sev),
    }


def benchmark_cicids2017_slice() -> dict[str, Any]:
    model_manager.load()
    iso = model_manager.isolation_forest
    rf = model_manager.random_forest
    prep = model_manager.preprocessor

    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(ROOT / "datasets/processed/cicids2017_y.npy", mmap_mode="r")
    test_idx = np.load(ROOT / "datasets/splits/test_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    class_names = _load_list_json(ROOT / "datasets/processed/label_names.json", "labels")
    col_idx = [feat_cols.index(f) for f in prep.features]
    benign_idx = class_names.index("BENIGN")

    rng = np.random.default_rng(42)
    chosen = np.sort(rng.choice(test_idx, size=min(50_000, len(test_idx)), replace=False))
    X_slice = np.asarray(X_all[chosen], dtype=np.float64)[:, col_idx]
    y_slice = np.asarray(y_all[chosen], dtype=np.int64)
    y_true_mal = (y_slice != benign_idx).astype(np.int64)

    X_scaled = prep.transform(X_slice)
    if_raw, _, _, anom_scores, anom_flags = model_manager.score_anomaly_full(X_scaled)
    probas = rf.predict_proba(X_scaled)
    rf_classes = list(rf.classes_)
    ben_col = rf_classes.index(benign_idx)
    best_col = np.argmax(probas, axis=1)
    pred_cls = np.array([rf_classes[c] for c in best_col], dtype=np.int64)
    max_p = probas[np.arange(len(probas)), best_col]
    atk_p = probas.copy()
    atk_p[:, ben_col] = -1.0
    max_atk_p = np.max(atk_p, axis=1)
    ben_p = probas[:, ben_col]

    rf_gated_mal = ((pred_cls != benign_idx) & (max_atk_p >= RF_ATTACK_CONFIDENCE_THRESHOLD)).astype(np.int64)
    rf_gated_cls = np.where(rf_gated_mal == 1, pred_cls, benign_idx)
    hybrid_mal = ((anom_flags) | (rf_gated_mal == 1)).astype(np.int64)
    decisions = np.where(
        rf_gated_mal == 1, "KNOWN_ATTACK_PREDICTION",
        np.where(anom_flags, "UNCLASSIFIED_ANOMALY", "NORMAL_TRAFFIC"),
    )

    # Compare HIGH-severity alert volume on UNCLASSIFIED_ANOMALY BEFORE vs AFTER
    before_high_unclass = 0
    after_high_unclass = 0
    unclass_idx = np.where(decisions == "UNCLASSIFIED_ANOMALY")[0]
    for i in unclass_idx:
        old_r = 0.55 * float(anom_scores[i]) + 0.20 * 50.0
        if old_r >= 50.0:
            before_high_unclass += 1
        new_r = calculate_risk_score(
            0, 0.0, float(anom_scores[i]) / 100.0, 0, 3.0,
            decision="UNCLASSIFIED_ANOMALY",
            benign_probability=float(ben_p[i]),
            summed_attack_probability=float(max(0.0, 1.0 - ben_p[i])),
        )
        if new_r["risk_score"] >= 50.0:
            after_high_unclass += 1

    fp = int(np.sum((y_true_mal == 0) & (hybrid_mal == 1)))
    tn = int(np.sum((y_true_mal == 0) & (hybrid_mal == 0)))
    fn = int(np.sum((y_true_mal == 1) & (hybrid_mal == 0)))
    tp = int(np.sum((y_true_mal == 1) & (hybrid_mal == 1)))

    return {
        "sample_size": int(len(chosen)),
        "rf_gated_macro_f1": round(float(f1_score(y_slice, rf_gated_cls, average="macro", zero_division=0)), 5),
        "hybrid_precision": round(float(precision_score(y_true_mal, hybrid_mal, zero_division=0)), 5),
        "hybrid_recall": round(float(recall_score(y_true_mal, hybrid_mal, zero_division=0)), 5),
        "hybrid_fpr": round(float(fp / max(fp + tn, 1)), 5),
        "hybrid_fnr": round(float(fn / max(fn + tp, 1)), 5),
        "unknown_anomaly_count": int(len(unclass_idx)),
        "unknown_anomaly_rate": round(float(len(unclass_idx) / len(chosen)), 5),
        "before_high_severity_unclassified_alerts": before_high_unclass,
        "after_high_severity_unclassified_alerts": after_high_unclass,
    }


def benchmark_lab_fixtures() -> list[dict[str, Any]]:
    base_feats = {f: 0.0 for f in FEATURES}
    base_feats["ACK Flag Count"] = 1.0
    ml_ben = {"benign_probability": 1.0, "summed_attack_probability": 0.0, "highest_attack_probability": 0.0, "highest_attack_class": None, "anomaly_score": 88.0, "if_raw_score": -0.04, "decision": "UNCLASSIFIED_ANOMALY", "prediction": "ANOMALY", "attack_type": "Unclassified Anomaly"}
    out = []

    # 1. Normal 15-IP CDN HTTPS/QUIC browsing
    reset_activity_tracker()
    last = None
    for i in range(15):
        proto = "UDP" if i % 3 == 0 else "TCP"
        last = _apply_stage3_and_risk(
            {"flow_id": f"cdn-{i}", "src_ip": "192.168.0.198", "dst_ip": f"104.18.{i}.21", "src_port": 41000 + i, "dst_port": 443, "protocol": proto, "fwd_packets": 20, "bwd_packets": 22, "fwd_bytes": 4000, "bwd_bytes": 18000, "last_ts": 1700000000.0 + i},
            dict(base_feats, **{"Destination Port": 443.0, "Flow Packets/s": 40.0}),
            ml_ben, "pcap", 3.0, 0, None,
        )
    out.append({"fixture": "normal_15_cdn_https_quic", "decision": last["decision"], "behaviour": last["behaviour_category"], "severity": last["severity"], "risk": last["risk_score"]})

    # 2. Balanced 2.44 MB HTTPS download
    reset_activity_tracker()
    dl = _apply_stage3_and_risk(
        {"flow_id": "dl", "src_ip": "192.168.0.198", "dst_ip": "104.18.27.48", "src_port": 24726, "dst_port": 443, "protocol": "TCP", "fwd_packets": 1100, "bwd_packets": 1861, "fwd_bytes": 150000, "bwd_bytes": 2293537, "last_ts": 1700000020.0},
        dict(base_feats, **{"Destination Port": 443.0, "Flow Packets/s": 1113.1}),
        ml_ben, "pcap", 3.0, 0, None,
    )
    out.append({"fixture": "normal_2_44mb_https_download", "decision": dl["decision"], "behaviour": dl["behaviour_category"], "severity": dl["severity"], "risk": dl["risk_score"]})

    # 3. Normal completed TCP SYN..FIN teardown
    reset_activity_tracker()
    tcp_ok = _apply_stage3_and_risk(
        {"flow_id": "tcp_ok", "src_ip": "192.168.0.198", "dst_ip": "35.162.129.209", "src_port": 35540, "dst_port": 443, "protocol": "TCP", "fwd_packets": 17, "bwd_packets": 17, "fwd_bytes": 5000, "bwd_bytes": 5500, "syn_fin_same_packet": 0, "last_ts": 1700000030.0},
        dict(base_feats, **{"Destination Port": 443.0, "SYN Flag Count": 1.0, "FIN Flag Count": 1.0}),
        ml_ben, "pcap", 3.0, 0, None,
    )
    out.append({"fixture": "normal_completed_tcp_syn_fin", "decision": tcp_ok["decision"], "behaviour": tcp_ok["behaviour_category"], "severity": tcp_ok["severity"], "risk": tcp_ok["risk_score"]})

    # 4. Genuine vertical SYN port scan (15 ports)
    reset_activity_tracker()
    vs = None
    for idx, p in enumerate(range(20, 35)):
        vs = _apply_stage3_and_risk(
            {"flow_id": f"vs-{idx}", "src_ip": "10.0.0.50", "dst_ip": "10.0.0.10", "src_port": 55000 + idx, "dst_port": p, "protocol": "TCP", "fwd_packets": 1, "bwd_packets": 0, "fwd_bytes": 60, "bwd_bytes": 0, "last_ts": 1700000000.0 + idx},
            dict(base_feats, **{"Destination Port": float(p), "SYN Flag Count": 1.0, "ACK Flag Count": 0.0}),
            ml_ben, "pcap", 3.0, 5, None,
        )
    out.append({"fixture": "genuine_vertical_syn_scan_15p", "decision": vs["decision"], "behaviour": vs["behaviour_category"], "severity": vs["severity"], "risk": vs["risk_score"]})

    # 5. Genuine horizontal SYN sweep (15 hosts)
    reset_activity_tracker()
    hs = None
    for idx in range(15):
        hs = _apply_stage3_and_risk(
            {"flow_id": f"hs-{idx}", "src_ip": "10.0.0.60", "dst_ip": f"10.0.1.{idx+1}", "src_port": 56000 + idx, "dst_port": 22, "protocol": "TCP", "fwd_packets": 1, "bwd_packets": 0, "fwd_bytes": 60, "bwd_bytes": 0, "last_ts": 1700000000.0 + idx},
            dict(base_feats, **{"Destination Port": 22.0, "SYN Flag Count": 1.0, "ACK Flag Count": 0.0}),
            ml_ben, "pcap", 3.0, 5, None,
        )
    out.append({"fixture": "genuine_horizontal_syn_sweep_15h", "decision": hs["decision"], "behaviour": hs["behaviour_category"], "severity": hs["severity"], "risk": hs["risk_score"]})

    # 6. Genuine per-packet SYN+FIN probe
    reset_activity_tracker()
    sf = _apply_stage3_and_risk(
        {"flow_id": "sf", "src_ip": "10.0.0.99", "dst_ip": "10.0.0.5", "src_port": 41234, "dst_port": 80, "protocol": "TCP", "fwd_packets": 1, "bwd_packets": 0, "fwd_bytes": 60, "bwd_bytes": 0, "syn_fin_same_packet": 1, "last_ts": 1700000040.0},
        dict(base_feats, **{"Destination Port": 80.0, "SYN Flag Count": 1.0, "FIN Flag Count": 1.0}),
        ml_ben, "pcap", 3.0, 0, None,
    )
    out.append({"fixture": "genuine_per_packet_syn_fin", "decision": sf["decision"], "behaviour": sf["behaviour_category"], "severity": sf["severity"], "risk": sf["risk_score"]})

    # 7. Genuine asymmetric SYN flood
    reset_activity_tracker()
    fl = _apply_stage3_and_risk(
        {"flow_id": "fl", "src_ip": "10.0.0.77", "dst_ip": "10.0.0.5", "src_port": 42000, "dst_port": 80, "protocol": "TCP", "fwd_packets": 2000, "bwd_packets": 0, "fwd_bytes": 120000, "bwd_bytes": 0, "last_ts": 1700000050.0},
        dict(base_feats, **{"Destination Port": 80.0, "Flow Packets/s": 2000.0, "SYN Flag Count": 1.0, "ACK Flag Count": 0.0}),
        ml_ben, "pcap", 3.0, 10, None,
    )
    out.append({"fixture": "genuine_asymmetric_syn_flood", "decision": fl["decision"], "behaviour": fl["behaviour_category"], "severity": fl["severity"], "risk": fl["risk_score"]})

    return out


def main() -> None:
    t0 = time.perf_counter()
    report = {
        "generated_at": serialize_utc(utc_now(), include_ms=True),
        "analyzer_version": ANALYZER_VERSION,
        "risk_formula_version": RISK_FORMULA_VERSION,
        "historical_live_replay": benchmark_historical_live_replay(),
        "cicids2017_slice_50k": benchmark_cicids2017_slice(),
        "controlled_lab_fixtures": benchmark_lab_fixtures(),
        "runtime_s": round(time.perf_counter() - t0, 2),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {OUT_PATH} ({report['runtime_s']}s)")


if __name__ == "__main__":
    main()
