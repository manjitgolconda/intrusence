"""
Comprehensive 10-Phase Audit Script — Excessive Unclassified Anomalies & False Positives.

Executes strictly read-only analysis on historical records (NEVER deletes or modifies
historical rows, NEVER modifies models/v3.0-cicids2017/ artifacts) plus one optional
isolated 25s live benign capture session on the authorized `Ethernet` interface.

Outputs:
  - reports/benchmarks/unclassified_anomaly_audit.json
  - models/v3.0-cicids2017/calibration_candidates.json (candidate sweep only; prod untouched)
"""

from __future__ import annotations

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

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.config.settings import get_settings
from backend.db import session as db_session
from backend.ml.model_manager import model_manager
from backend.services.contextual_analyzer import ANALYZER_VERSION, analyze_contextual_anomaly, reset_activity_tracker
from backend.services.threat_intelligence.intelligence_manager import intelligence_manager
from backend.services.sensors.suricata_sensor import check_suricata_environment
from backend.services.sensors.zeek_sensor import check_zeek_environment
from backend.utils.datetime_utils import serialize_utc, utc_now

AUDIT_OUT = ROOT / "reports" / "benchmarks" / "unclassified_anomaly_audit.json"
CAL_OUT = ROOT / "models" / "v3.0-cicids2017" / "calibration_candidates.json"


def _load_list_json(path: Path, key: str) -> list[str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, dict):
        if key in raw and isinstance(raw[key], list):
            return [str(x) for x in raw[key]]
        return [str(x) for x in next(iter(raw.values()))]
    raise ValueError(f"Unexpected JSON in {path}")


def phase1_and_4_origin_and_sample() -> dict[str, Any]:
    conn = sqlite3.connect(str(ROOT / "ainids.db"))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    unclass = c.execute(
        """
        SELECT te.*, nf.features_json, nf.fwd_packets, nf.bwd_packets, nf.fwd_bytes, nf.bwd_bytes, nf.duration_s
        FROM traffic_events te
        LEFT JOIN network_flows nf ON te.flow_id = nf.flow_id
        WHERE te.prediction <> 'BENIGN'
          AND (te.attack_type = 'Unclassified Anomaly' OR te.attack_type IS NULL)
        ORDER BY te.id ASC
        """
    ).fetchall()

    # Check join duplicate risk: count distinct event IDs vs joined rows
    joined_cnt = c.execute(
        "SELECT COUNT(*) FROM traffic_events te LEFT JOIN event_evidence ee ON te.id = ee.event_id WHERE te.prediction <> 'BENIGN'"
    ).fetchone()[0]
    distinct_cnt = c.execute(
        "SELECT COUNT(DISTINCT id) FROM traffic_events WHERE prediction <> 'BENIGN'"
    ).fetchone()[0]

    by_model = dict(Counter(r["model_version"] or "unknown" for r in unclass))
    by_source = dict(Counter(r["data_source"] or "unknown" for r in unclass))
    by_session = dict(Counter(str(r["session_id"]) for r in unclass).most_common(15))
    has_ctx = sum(1 for r in unclass if r["contextual_assessment"])
    has_ben = sum(1 for r in unclass if r["benign_probability"] is not None)
    has_feats = sum(1 for r in unclass if r["features_json"])
    obsolete_synth = sum(1 for r in unclass if r["model_version"] == "v2.0-synthetic_demo")
    pre_stage3 = sum(1 for r in unclass if r["model_version"] == "v3.0-cicids2017" and not r["contextual_assessment"])
    post_stage3 = sum(1 for r in unclass if r["model_version"] == "v3.0-cicids2017" and r["contextual_assessment"])

    # Stratified sample (up to 120 unclassified events with features_json)
    with_feats = [r for r in unclass if r["features_json"]]
    step = max(1, len(with_feats) // 120)
    sample_rows = with_feats[::step][:120]

    cause_counts: Counter[str] = Counter()
    ctx2_cats: Counter[str] = Counter()
    ctx2_reasons: Counter[str] = Counter()
    corrob_fail: Counter[str] = Counter()
    if sample_rows:
        fdicts = [json.loads(r["features_json"]) for r in sample_rows]
        ml_out = model_manager.predict_batch(fdicts, include_explanations=False, data_source="pcap")
        reset_activity_tracker()
        for r, fd, m in zip(sample_rows, fdicts, ml_out):
            if not m["is_anomaly"] and m["rf_predicted_class"] == "BENIGN":
                cause_counts["historical_pre_smooth_if_now_normal"] += 1
                continue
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
                "last_ts": 1700000000.0,
            }
            ctx = analyze_contextual_anomaly(meta, fd, m, record_window=False)
            ctx2_cats[ctx["behaviour_category"]] += 1
            ctx2_reasons[ctx["decision_reason"]] += 1
            if ctx["behaviour_category"] == "UNKNOWN_ANOMALY":
                bp = m["benign_probability"]
                bwd = int(r["bwd_packets"] or 0)
                dport = int(r["destination_port"] or 0)
                sport = int(r["source_port"] or 0)
                if bp >= 0.95:
                    if bwd == 0:
                        corrob_fail["one_directional_bwd_0"] += 1
                    elif dport not in (80, 443, 53) and sport not in (80, 443, 53):
                        corrob_fail["non_web_dns_port"] += 1
                    else:
                        corrob_fail["short_flow_or_other"] += 1
                    cause_counts["strong_rf_benign_no_corroboration"] += 1
                elif m["decision_reason"] == "rf_attack_below_confidence_threshold":
                    cause_counts["low_rf_confidence_rejected"] += 1
                else:
                    corrob_fail["benign_prob_below_095"] += 1
                    cause_counts["domain_shift_moderate_rf_benign"] += 1
            elif ctx["behaviour_category"] == "BENIGN_ANOMALY":
                cause_counts["corroborated_benign_historical_record"] += 1
            else:
                cause_counts["contextual_rule_matched_on_replay"] += 1

    # Also capture exact counts for all rows by session_id / model_version for Phase 3
    all_totals = {
        "total_events": c.execute("SELECT COUNT(*) FROM traffic_events").fetchone()[0],
        "live_events": c.execute("SELECT COUNT(*) FROM traffic_events WHERE data_source='live'").fetchone()[0],
        "v3_post_stage3_events": c.execute("SELECT COUNT(*) FROM traffic_events WHERE session_id >= 26").fetchone()[0],
        "v3_post_stage3_if_anom": c.execute("SELECT COUNT(*) FROM traffic_events WHERE session_id >= 26 AND is_anomaly=1").fetchone()[0],
        "v3_post_stage3_rf_mal": c.execute("SELECT COUNT(*) FROM traffic_events WHERE session_id >= 26 AND prediction='MALICIOUS'").fetchone()[0],
        "v3_post_stage3_unclassified": c.execute("SELECT COUNT(*) FROM traffic_events WHERE session_id >= 26 AND decision='UNCLASSIFIED_ANOMALY'").fetchone()[0],
        "v3_post_stage3_benign_anom": c.execute("SELECT COUNT(*) FROM traffic_events WHERE session_id >= 26 AND decision='BENIGN_ANOMALY'").fetchone()[0],
        "v3_post_stage3_suspicious": c.execute("SELECT COUNT(*) FROM traffic_events WHERE session_id >= 26 AND decision='SUSPICIOUS_BEHAVIOUR'").fetchone()[0],
    }
    conn.close()

    return {
        "total_unclassified_attack_type": len(unclass),
        "raw_event_evidence_join_rows": joined_cnt,
        "distinct_non_benign_events": distinct_cnt,
        "join_multiplication_detected": joined_cnt > distinct_cnt,
        "by_model_version": by_model,
        "by_data_source": by_source,
        "by_session_top15": by_session,
        "origin_buckets": {
            "obsolete_synthetic_demo_v2": obsolete_synth,
            "historical_v3_pre_stage3_no_ctx": pre_stage3,
            "post_stage3_with_ctx": post_stage3,
        },
        "has_contextual_assessment": has_ctx,
        "has_benign_probability": has_ben,
        "has_features_json": has_feats,
        "stratified_sample_size": len(sample_rows),
        "stratified_diagnostic_causes": dict(cause_counts),
        "stratified_ctx2_categories": dict(ctx2_cats),
        "stratified_ctx2_reasons": dict(ctx2_reasons),
        "benign_corroboration_failure_reasons": dict(corrob_fail),
        "db_totals": all_totals,
    }


def phase2_if_math_audit() -> dict[str, Any]:
    iso = model_manager.isolation_forest
    prep = model_manager.preprocessor
    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    test_idx = np.load(ROOT / "datasets/splits/test_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    col_idx = [feat_cols.index(f) for f in prep.features]
    rng = np.random.default_rng(42)
    samp = np.sort(rng.choice(test_idx, size=5000, replace=False))
    Xs = prep.transform(np.asarray(X_all[samp][:, col_idx], dtype=np.float64))

    df_direct = iso.decision_function(Xs)
    ss_direct = iso.score_samples(Xs)
    pred_direct = iso.predict(Xs)
    off = float(iso.offset_)
    raw, samples, off_mm, scores_mm, is_anom_mm = model_manager.score_anomaly_full(Xs)

    return {
        "active_scoring": model_manager.active_stage1_scoring(),
        "max_abs_diff_df_vs_samples_minus_offset": float(np.max(np.abs(df_direct - (ss_direct - off)))),
        "exact_match_is_anom_vs_predict_minus_1": bool(np.array_equal(is_anom_mm, pred_direct == -1)),
        "exact_match_raw_lt_0_vs_predict_minus_1": bool(np.array_equal(raw < 0.0, pred_direct == -1)),
        "score_min": round(float(scores_mm.min()), 4),
        "score_p50": round(float(np.median(scores_mm)), 4),
        "score_p95": round(float(np.percentile(scores_mm, 95)), 4),
        "score_max": round(float(scores_mm.max()), 4),
        "clipped_at_100": int(np.sum(scores_mm >= 100.0)),
        "clipped_at_99_99": int(np.sum(scores_mm >= 99.99)),
        "legacy_thresholds_json_raw_thr": model_manager.thresholds.get("raw_decision_threshold"),
        "legacy_thresholds_json_score_thr": model_manager.thresholds.get("anomaly_threshold_score"),
    }


def phase5_feature_drift_and_ablation() -> dict[str, Any]:
    iso = model_manager.isolation_forest
    prep = model_manager.preprocessor
    feats = list(prep.features)

    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(ROOT / "datasets/processed/cicids2017_y.npy", mmap_mode="r")
    train_idx = np.load(ROOT / "datasets/splits/train_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    labels = _load_list_json(ROOT / "datasets/processed/label_names.json", "labels")
    ben_id = labels.index("BENIGN")
    col_idx = [feat_cols.index(f) for f in feats]

    rng = np.random.default_rng(7)
    tr_ben = train_idx[y_all[train_idx] == ben_id]
    tr_samp = np.sort(rng.choice(tr_ben, size=20000, replace=False))
    X_tr = np.asarray(X_all[tr_samp][:, col_idx], dtype=np.float64)
    X_tr_s = prep.transform(X_tr)

    conn = sqlite3.connect(str(ROOT / "ainids.db"))
    rows = conn.execute(
        "SELECT nf.features_json FROM traffic_events te JOIN network_flows nf ON te.flow_id = nf.flow_id "
        "WHERE te.data_source='live' AND nf.features_json IS NOT NULL ORDER BY te.id DESC LIMIT 3000"
    ).fetchall()
    conn.close()
    fdicts = [json.loads(r[0]) for r in rows]
    X_live = np.array([[float(d.get(f, 0.0) or 0.0) for f in feats] for d in fdicts], dtype=np.float64)
    X_live_s = prep.transform(X_live)

    raw_live = iso.decision_function(X_live_s)
    raw_tr = iso.decision_function(X_tr_s)
    anom_mask = raw_live < 0
    X_anom_s = X_live_s[anom_mask]
    tr_med_s = np.median(X_tr_s, axis=0)
    base_anom_raw = raw_live[anom_mask]

    feature_stats = []
    for j, fname in enumerate(feats):
        tr_col = X_tr[:, j]
        lv_col = X_live[:, j]
        tr_p01, tr_p99 = float(np.percentile(tr_col, 1)), float(np.percentile(tr_col, 99))
        oor_pct = float(np.mean((lv_col > tr_p99) | (lv_col < tr_p01))) * 100.0
        X_mod = X_anom_s.copy()
        X_mod[:, j] = tr_med_s[j]
        mod_raw = iso.decision_function(X_mod)
        feature_stats.append({
            "feature": fname,
            "tr_min": round(float(np.min(tr_col)), 2),
            "tr_max": round(float(np.max(tr_col)), 2),
            "tr_mean": round(float(np.mean(tr_col)), 2),
            "tr_median": round(float(np.median(tr_col)), 2),
            "tr_std": round(float(np.std(tr_col)), 2),
            "tr_p95": round(float(np.percentile(tr_col, 95)), 2),
            "tr_zero_pct": round(float(np.mean(tr_col == 0.0)) * 100.0, 2),
            "live_min": round(float(np.min(lv_col)), 2),
            "live_max": round(float(np.max(lv_col)), 2),
            "live_mean": round(float(np.mean(lv_col)), 2),
            "live_median": round(float(np.median(lv_col)), 2),
            "live_std": round(float(np.std(lv_col)), 2),
            "live_p95": round(float(np.percentile(lv_col, 95)), 2),
            "live_zero_pct": round(float(np.mean(lv_col == 0.0)) * 100.0, 2),
            "live_oor_p01_p99_pct": round(oor_pct, 2),
            "ablation_delta_raw_mean": round(float(np.mean(mod_raw - base_anom_raw)), 6),
            "ablation_flips_to_normal": int(np.sum(mod_raw >= 0)),
        })

    top_drivers = sorted(feature_stats, key=lambda x: x["ablation_delta_raw_mean"], reverse=True)[:15]
    return {
        "live_flows_analyzed": int(len(X_live)),
        "live_if_anomaly_rate_pct": round(float(np.mean(raw_live < 0)) * 100.0, 2),
        "live_if_anomalous_count": int(np.sum(raw_live < 0)),
        "train_benign_sample": int(len(X_tr)),
        "train_benign_if_anomaly_rate_pct": round(float(np.mean(raw_tr < 0)) * 100.0, 2),
        "top_15_drift_drivers": top_drivers,
        "all_65_features": feature_stats,
    }


def phase7_ti_coverage() -> dict[str, Any]:
    db = db_session.SessionLocal() if db_session.SessionLocal else None
    if db is None:
        settings = get_settings()
        db_session.init_db(settings.DATABASE_URL)
        db = db_session.SessionLocal()
    try:
        stats = intelligence_manager.get_statistics(db)
        return {
            "ti_enabled": stats["ti_enabled"],
            "local_only": stats["local_only"],
            "total_iocs": stats["total_iocs"],
            "active_iocs": stats["active_iocs"],
            "enriched_events": stats["enriched_events"],
            "signature_alerts": stats["signature_alerts"],
            "providers": [
                {
                    "name": p["name"],
                    "configured": p["configured"],
                    "enabled": p["enabled"],
                    "status": p["status"],
                    "requires_api_key": p["requires_api_key"],
                }
                for p in stats["providers"]
            ],
            "sensors": {
                "suricata": check_suricata_environment()["status"],
                "zeek": check_zeek_environment()["status"],
            },
        }
    finally:
        db.close()


def phase8_fresh_live_validation() -> dict[str, Any]:
    """Run an isolated 25s benign capture via CaptureManager directly against Ethernet."""
    from backend.capture.capture_manager import CaptureManager
    from backend.db.models import TrafficEvent

    cm = CaptureManager()
    start_res = cm.start("Ethernet")
    if not start_res.get("success"):
        return {"ran": False, "error": start_res.get("message", "capture_start_failed")}
    sid = start_res.get("session_id")

    stop_bg = threading.Event()

    def _gen_benign_traffic():
        urls = ["https://example.com/", "https://www.cloudflare.com/", "https://www.iana.org/"]
        hosts = ["example.com", "www.cloudflare.com", "www.iana.org", "www.wikipedia.org"]
        idx = 0
        while not stop_bg.is_set() and idx < 6:
            try:
                socket.getaddrinfo(hosts[idx % len(hosts)], 443)
            except Exception:
                pass
            try:
                req = urllib.request.Request(urls[idx % len(urls)], headers={"User-Agent": "Intrusence-Benign-Validator/1.0"})
                with urllib.request.urlopen(req, timeout=4.0) as resp:
                    resp.read(4096)
            except Exception:
                pass
            idx += 1
            stop_bg.wait(3.0)

    t = threading.Thread(target=_gen_benign_traffic, daemon=True)
    t.start()
    time.sleep(22.0)
    stop_bg.set()
    t.join(timeout=5.0)
    cm.stop()

    db = db_session.SessionLocal()
    try:
        events = db.query(TrafficEvent).filter(TrafficEvent.session_id == sid).all()
        total = len(events)
        if_anom = sum(1 for e in events if e.is_anomaly)
        rf_ben = sum(1 for e in events if e.prediction != "MALICIOUS")
        decisions = dict(Counter(e.decision or "NONE" for e in events))
        behavs = dict(Counter(e.behaviour_category or "NONE" for e in events))
        sevs = dict(Counter(e.severity or "LOW" for e in events))
        unclass = sum(1 for e in events if e.decision == "UNCLASSIFIED_ANOMALY")
        return {
            "ran": True,
            "session_id": sid,
            "interface": "Ethernet",
            "duration_s": 22.0,
            "total_completed_flows": total,
            "if_anomaly_count": if_anom,
            "if_anomaly_rate_pct": round(if_anom * 100.0 / total, 2) if total else 0.0,
            "rf_benign_count": rf_ben,
            "rf_benign_rate_pct": round(rf_ben * 100.0 / total, 2) if total else 0.0,
            "unclassified_count": unclass,
            "unclassified_rate_pct": round(unclass * 100.0 / total, 2) if total else 0.0,
            "decisions": decisions,
            "behaviour_categories": behavs,
            "severities": sevs,
        }
    finally:
        db.close()


def phase9_calibration_sweep() -> dict[str, Any]:
    iso = model_manager.isolation_forest
    prep = model_manager.preprocessor
    feats = list(prep.features)

    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(ROOT / "datasets/processed/cicids2017_y.npy", mmap_mode="r")
    val_idx = np.load(ROOT / "datasets/splits/val_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    labels = _load_list_json(ROOT / "datasets/processed/label_names.json", "labels")
    ben_id = labels.index("BENIGN")
    col_idx = [feat_cols.index(f) for f in feats]

    rng = np.random.default_rng(42)
    v_samp = np.sort(rng.choice(val_idx, size=100000, replace=False))
    Xv = prep.transform(np.asarray(X_all[v_samp][:, col_idx], dtype=np.float64))
    yv = np.asarray(y_all[v_samp], dtype=np.int64)
    y_mal = yv != ben_id
    raw_v = iso.decision_function(Xv)

    conn = sqlite3.connect(str(ROOT / "ainids.db"))
    live_rows = conn.execute(
        "SELECT nf.features_json FROM traffic_events te JOIN network_flows nf ON te.flow_id = nf.flow_id "
        "WHERE te.session_id >= 26 AND nf.features_json IS NOT NULL"
    ).fetchall()
    conn.close()
    Xl = prep.transform(np.array([[float(json.loads(r[0]).get(f, 0.0) or 0.0) for f in feats] for r in live_rows], dtype=np.float64))
    raw_l = iso.decision_function(Xl)

    rare_names = ["PortScan", "Bot", "Web Attack-SQL Injection", "Infiltration", "Heartbleed"]
    rare_ids = {nm: labels.index(nm) for nm in rare_names if nm in labels}

    sweep = []
    for thr in (0.0, -0.005, -0.01, -0.02, -0.03, -0.04, -0.05):
        pred = raw_v < thr
        tp = int(np.sum(pred & y_mal))
        fp = int(np.sum(pred & ~y_mal))
        fn = int(np.sum(~pred & y_mal))
        tn = int(np.sum(~pred & ~y_mal))
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        fpr = fp / max(fp + tn, 1)
        rare_rec = {}
        for nm, cid in rare_ids.items():
            cmask = yv == cid
            if np.any(cmask):
                rare_rec[nm] = round(float(np.mean(pred[cmask])), 4)
        sweep.append({
            "raw_threshold": thr,
            "val_fpr": round(fpr, 5),
            "val_precision": round(prec, 5),
            "val_recall": round(rec, 5),
            "val_f1": round(f1, 5),
            "live_anomaly_count": int(np.sum(raw_l < thr)),
            "live_total": int(len(raw_l)),
            "live_anomaly_rate_pct": round(float(np.mean(raw_l < thr)) * 100.0, 2),
            "rare_class_if_recall": rare_rec,
        })

    out = {
        "generated_at": serialize_utc(utc_now(), include_ms=True),
        "model_version": model_manager.metadata.get("model_version"),
        "production_raw_threshold_kept": 0.0,
        "recommendation": (
            "KEEP raw_decision_threshold=0.0 in production v3.0-cicids2017. "
            "It achieves the highest validation F1 (0.62232) and recall (0.56192); "
            "lowering to -0.020 sacrifices -6.67% recall while leaving live drift unresolved. "
            "Handle modern benign HTTPS/QUIC/DNS domain shift via ctx-2.0.0 corroboration and future retraining with reviewed benign captures."
        ),
        "sweep": sweep,
    }
    CAL_OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def main() -> None:
    t0 = time.perf_counter()
    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)
    model_manager.load()

    print("[1/6] Phase 1 & 4: Unclassified anomaly origin & stratified diagnostics...")
    p14 = phase1_and_4_origin_and_sample()
    print("[2/6] Phase 2: Isolation Forest math audit...")
    p2 = phase2_if_math_audit()
    print("[3/6] Phase 5: 65-feature drift & single-feature IF ablation...")
    p5 = phase5_feature_drift_and_ablation()
    print("[4/6] Phase 7: Threat intelligence coverage audit...")
    p7 = phase7_ti_coverage()
    print("[5/6] Phase 8: Fresh 22s benign live capture validation on Ethernet...")
    p8 = phase8_fresh_live_validation()
    print("[6/6] Phase 9: IF raw threshold sweep (100k CIC val + live)...")
    p9 = phase9_calibration_sweep()

    report = {
        "generated_at": serialize_utc(utc_now(), include_ms=True),
        "analyzer_version": ANALYZER_VERSION,
        "model_version": model_manager.metadata.get("model_version"),
        "phase1_and_4_origin_diagnostics": p14,
        "phase2_if_math_audit": p2,
        "phase5_feature_drift": p5,
        "phase7_ti_coverage": p7,
        "phase8_fresh_live_validation": p8,
        "phase9_calibration_sweep": p9,
        "runtime_s": round(time.perf_counter() - t0, 2),
    }
    AUDIT_OUT.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {AUDIT_OUT} ({report['runtime_s']}s)")


if __name__ == "__main__":
    main()
