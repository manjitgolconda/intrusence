"""
Phase 11 — Before/After Evaluation & Unseen-Attack Holdout Experiment.

Executes three reproducible, read-only evaluations (never modifies models/v3.0-cicids2017/):
  1. Full held-out CIC-IDS2017 test set (test_idx.npy, chunked 50k batches):
     Compares BEFORE (linear p05 clip, thr=95.0, no RF attack threshold) vs
     AFTER (smooth exponential tail aligned with raw < 0, RF attack threshold=0.60).
     Measures Accuracy, Precision, Recall, Macro F1, Per-class F1, FPR, FNR,
     Unknown Anomaly Rate, Classification Coverage, Accuracy among Accepted Predictions,
     ECE / Brier calibration, and inference latency.
  2. Unseen-Attack Holdout Experiment:
     Trains a temporary in-memory RandomForest excluding 'PortScan' and 'Bot'
     on a stratified sample of train_idx.npy, then measures how held-out 'PortScan'
     and 'Bot' flows behave under Stage 1 + Stage 2 (threshold=0.60) + Stage 3 routing.
  3. Historical Live UNCLASSIFIED_ANOMALY Replay (read-only on ainids.db):
     Compares old scores/decisions vs new smooth IF + Fwd PSH Flags parity fix + Stage 3.

Saves full empirical JSON evidence to:
  reports/benchmarks/anomaly_classification_evaluation.json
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
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.ml.model_manager import (
    ANOMALY_SCORE_TAIL_SCALE,
    RF_ATTACK_CONFIDENCE_THRESHOLD,
    model_manager,
)
from backend.services.contextual_analyzer import analyze_contextual_anomaly, reset_activity_tracker
from backend.utils.datetime_utils import serialize_utc, utc_now

OUT_PATH = ROOT / "reports" / "benchmarks" / "anomaly_classification_evaluation.json"
BATCH_SIZE = 50_000


def _load_list_json(path: Path, key: str) -> list[str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, dict):
        if key in raw and isinstance(raw[key], list):
            return [str(x) for x in raw[key]]
        return [str(x) for x in next(iter(raw.values()))]
    raise ValueError(f"Unexpected JSON structure in {path}")


def _compute_ece_and_brier(probas: np.ndarray, y_true_cols: np.ndarray, n_bins: int = 15) -> tuple[float, float]:
    max_p = np.max(probas, axis=1)
    preds = np.argmax(probas, axis=1)
    correct = (preds == y_true_cols).astype(np.float64)
    # Multiclass Brier score
    one_hot = np.zeros_like(probas, dtype=np.float64)
    one_hot[np.arange(len(y_true_cols)), y_true_cols] = 1.0
    brier = float(np.mean(np.sum((probas - one_hot) ** 2, axis=1)))
    # Top-label ECE
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(max_p)
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (max_p > lo) & (max_p <= hi) if lo > 0 else (max_p >= lo) & (max_p <= hi)
        if np.any(mask):
            ece += (np.sum(mask) / n) * abs(float(np.mean(correct[mask])) - float(np.mean(max_p[mask])))
    return round(ece, 5), round(brier, 5)


def evaluate_full_test_split() -> dict[str, Any]:
    print("[1/3] Evaluating full CIC-IDS2017 held-out test split (chunked 50k batches)...")
    iso = model_manager.isolation_forest
    rf = model_manager.random_forest
    prep = model_manager.preprocessor

    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(ROOT / "datasets/processed/cicids2017_y.npy", mmap_mode="r")
    test_idx = np.load(ROOT / "datasets/splits/test_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    label_names = _load_list_json(ROOT / "datasets/processed/label_names.json", "labels")

    col_idx = [feat_cols.index(f) for f in prep.features]
    benign_id = label_names.index("BENIGN")
    cls_to_col = {int(c): i for i, c in enumerate(rf.classes_)}
    old_p05 = float((model_manager.metadata.get("stage1_calibration") or {}).get("benign_p05", -0.001635))
    old_p95 = float((model_manager.metadata.get("stage1_calibration") or {}).get("benign_p95", 0.197015))
    old_span = max(old_p95 - old_p05, 1e-6)

    n = len(test_idx)
    y_true = np.empty(n, dtype=np.int64)
    y_pred_raw = np.empty(n, dtype=np.int64)
    pred_conf = np.empty(n, dtype=np.float32)
    raw_if = np.empty(n, dtype=np.float32)
    old_anom_score = np.empty(n, dtype=np.float32)
    new_anom_score = np.empty(n, dtype=np.float32)
    y_true_cols = np.empty(n, dtype=np.int64)

    # Track exact ECE/Brier via incremental sums
    ece_bins = np.linspace(0.0, 1.0, 16)
    bin_counts = np.zeros(15, dtype=np.int64)
    bin_conf_sum = np.zeros(15, dtype=np.float64)
    bin_acc_sum = np.zeros(15, dtype=np.float64)
    brier_sum = 0.0

    t0 = time.perf_counter()
    for start in range(0, n, BATCH_SIZE):
        end = min(start + BATCH_SIZE, n)
        sl = test_idx[start:end]
        Xb_raw = np.asarray(X_all[sl][:, col_idx], dtype=np.float64)
        yb = np.asarray(y_all[sl], dtype=np.int64)
        Xb = prep.transform(Xb_raw)

        df_b = iso.decision_function(Xb)
        pb = rf.predict_proba(Xb)
        best_cols = np.argmax(pb, axis=1)
        preds = rf.classes_[best_cols]
        confs = pb[np.arange(len(Xb)), best_cols]

        y_true[start:end] = yb
        y_pred_raw[start:end] = preds
        pred_conf[start:end] = confs
        raw_if[start:end] = df_b

        # Old linear clipped score
        old_anom_score[start:end] = np.clip((old_p95 - df_b) / old_span * 100.0, 0.0, 100.0)
        # New smooth exponential score
        norm_p = np.clip((old_p95 - df_b) / max(old_p95, 1e-6) * 75.0, 0.0, 75.0)
        anom_p = np.clip(75.0 + 25.0 * (1.0 - np.exp(df_b / ANOMALY_SCORE_TAIL_SCALE)), 75.0, 99.99)
        new_anom_score[start:end] = np.where(df_b >= 0.0, norm_p, anom_p)

        # Calibration accumulators
        yt_cols = np.array([cls_to_col[int(c)] for c in yb], dtype=np.int64)
        y_true_cols[start:end] = yt_cols
        p_true = pb[np.arange(len(Xb)), yt_cols]
        brier_sum += float(np.sum(np.sum(pb.astype(np.float64) ** 2, axis=1) - 2.0 * p_true + 1.0))
        correct = (preds == yb).astype(np.float64)
        for bi in range(15):
            lo, hi = ece_bins[bi], ece_bins[bi + 1]
            m = (confs > lo) & (confs <= hi) if bi > 0 else (confs >= lo) & (confs <= hi)
            if np.any(m):
                bin_counts[bi] += int(np.sum(m))
                bin_conf_sum[bi] += float(np.sum(confs[m]))
                bin_acc_sum[bi] += float(np.sum(correct[m]))

    elapsed_s = time.perf_counter() - t0
    ece = float(np.sum(np.abs(bin_acc_sum - bin_conf_sum)) / n)
    brier = float(brier_sum / n)

    is_true_atk = y_true != benign_id
    is_pred_atk = y_pred_raw != benign_id

    def _summarize(is_anom_arr: np.ndarray, rf_atk_thr: float) -> dict[str, Any]:
        accepted_atk = is_pred_atk & (pred_conf >= rf_atk_thr)
        rejected_atk = is_pred_atk & (pred_conf < rf_atk_thr)
        normal_traffic = (~is_pred_atk) & (~is_anom_arr)
        unclassified_or_uncertain = rejected_atk | ((~is_pred_atk) & is_anom_arr)

        # Accepted predictions = NORMAL_TRAFFIC + accepted known attack predictions
        accepted_mask = normal_traffic | accepted_atk
        acc_among_accepted = float(np.mean(y_pred_raw[accepted_mask] == y_true[accepted_mask])) if np.any(accepted_mask) else 0.0

        # Binary metrics for accepted attack predictions (excluding rejected uncertain attacks)
        tp = int(np.sum(accepted_atk & is_true_atk))
        fp = int(np.sum(accepted_atk & (~is_true_atk)))
        fn = int(np.sum((~accepted_atk) & is_true_atk))
        tn = int(np.sum((~accepted_atk) & (~is_true_atk)))
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        fpr = fp / max(fp + tn, 1)
        fnr = fn / max(fn + tp, 1)

        # Exact multiclass metrics across accepted predictions (rejected labeled as -1)
        eval_pred = np.where(accepted_atk, y_pred_raw, benign_id)
        macro_f1 = float(f1_score(y_true, eval_pred, average="macro", zero_division=0))
        per_cls_f1 = f1_score(y_true, eval_pred, labels=list(range(len(label_names))), average=None, zero_division=0)

        return {
            "accuracy_overall_rf_accepted": round(float(np.mean(eval_pred == y_true)), 5),
            "accuracy_among_accepted": round(acc_among_accepted, 5),
            "classification_coverage": round(float(np.mean(accepted_mask)), 5),
            "unknown_anomaly_rate": round(float(np.mean(unclassified_or_uncertain)), 5),
            "unknown_anomaly_count": int(np.sum(unclassified_or_uncertain)),
            "rejected_low_conf_attacks": int(np.sum(rejected_atk)),
            "accepted_attack_predictions": int(np.sum(accepted_atk)),
            "accepted_attack_exact_class_accuracy": round(
                float(np.mean(y_pred_raw[accepted_atk] == y_true[accepted_atk])) if np.any(accepted_atk) else 0.0, 5
            ),
            "binary_precision": round(prec, 5),
            "binary_recall": round(rec, 5),
            "binary_fpr": round(fpr, 5),
            "binary_fnr": round(fnr, 5),
            "macro_f1": round(macro_f1, 5),
            "per_class_f1": {label_names[i]: round(float(per_cls_f1[i]), 5) for i in range(len(label_names))},
        }

    before_is_anom = old_anom_score >= 95.0
    after_is_anom = raw_if < 0.0

    # Saturation check on genuine anomalies
    old_sat_100 = int(np.sum(old_anom_score >= 99.99))
    new_sat_100 = int(np.sum(new_anom_score >= 99.99))
    old_mild_anom = int(np.sum((old_anom_score >= 95.0) & (raw_if >= 0.0)))

    return {
        "test_samples": n,
        "elapsed_seconds": round(elapsed_s, 2),
        "inference_ms_per_flow_batched": round(elapsed_s * 1000.0 / n, 4),
        "calibration": {"ece_top_label": round(ece, 5), "brier_multiclass": round(brier, 5)},
        "score_saturation": {
            "before_clipped_to_100_count": old_sat_100,
            "before_clipped_to_100_pct": round(old_sat_100 * 100.0 / n, 3),
            "before_flagged_despite_if_predict_normal": old_mild_anom,
            "after_clipped_to_100_count": new_sat_100,
            "after_clipped_to_100_pct": round(new_sat_100 * 100.0 / n, 3),
            "after_new_score_p50_benign": round(float(np.median(new_anom_score[~is_true_atk])), 2),
            "after_new_score_p95_benign": round(float(np.percentile(new_anom_score[~is_true_atk], 95)), 2),
            "after_new_score_p50_attack": round(float(np.median(new_anom_score[is_true_atk])), 2),
            "after_new_score_p95_attack": round(float(np.percentile(new_anom_score[is_true_atk], 95)), 2),
        },
        "before_linear_p05_no_rf_threshold": _summarize(before_is_anom, 0.0),
        "after_smooth_if_rf_thr_060": _summarize(after_is_anom, RF_ATTACK_CONFIDENCE_THRESHOLD),
    }


def run_unseen_attack_holdout() -> dict[str, Any]:
    print("[2/3] Running unseen-attack holdout experiment (excluding PortScan & Bot)...")
    iso = model_manager.isolation_forest
    prep = model_manager.preprocessor

    X_all = np.load(ROOT / "datasets/processed/cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(ROOT / "datasets/processed/cicids2017_y.npy", mmap_mode="r")
    train_idx = np.load(ROOT / "datasets/splits/train_idx.npy")
    test_idx = np.load(ROOT / "datasets/splits/test_idx.npy")
    feat_cols = _load_list_json(ROOT / "datasets/processed/cicids2017_feature_cols.json", "features")
    label_names = _load_list_json(ROOT / "datasets/processed/label_names.json", "labels")
    col_idx = [feat_cols.index(f) for f in prep.features]

    benign_id = label_names.index("BENIGN")
    held_names = ["PortScan", "Bot"]
    held_ids = [label_names.index(nm) for nm in held_names]

    rng = np.random.default_rng(42)
    # Sample 80k training flows excluding held-out classes
    sub_tr = train_idx[rng.choice(len(train_idx), size=min(120_000, len(train_idx)), replace=False)]
    y_tr_full = np.asarray(y_all[sub_tr], dtype=np.int64)
    keep_mask = ~np.isin(y_tr_full, held_ids)
    sub_tr = sub_tr[keep_mask][:80_000]
    X_tr = prep.transform(np.asarray(X_all[sub_tr][:, col_idx], dtype=np.float64))
    y_tr = np.asarray(y_all[sub_tr], dtype=np.int64)

    rf_tmp = RandomForestClassifier(
        n_estimators=40, max_depth=24, class_weight="balanced_subsample", random_state=42, n_jobs=1
    )
    rf_tmp.fit(X_tr, y_tr)

    y_test_all = np.asarray(y_all[test_idx], dtype=np.int64)
    out: dict[str, Any] = {"held_out_classes": held_names, "temp_train_samples": int(len(sub_tr)), "per_held_class": {}}

    for cname, cid in zip(held_names, held_ids):
        idxs = test_idx[y_test_all == cid]
        if len(idxs) > 1000:
            idxs = idxs[rng.choice(len(idxs), size=1000, replace=False)]
        Xh = prep.transform(np.asarray(X_all[idxs][:, col_idx], dtype=np.float64))
        df_h = iso.decision_function(Xh)
        is_anom = df_h < 0.0
        pb = rf_tmp.predict_proba(Xh)
        best_c = np.argmax(pb, axis=1)
        preds = rf_tmp.classes_[best_c]
        confs = pb[np.arange(len(Xh)), best_c]

        pred_benign = preds == benign_id
        accepted_wrong_atk = (~pred_benign) & (confs >= RF_ATTACK_CONFIDENCE_THRESHOLD)
        rejected_low_conf_atk = (~pred_benign) & (confs < RF_ATTACK_CONFIDENCE_THRESHOLD)
        kept_unknown_or_anom = rejected_low_conf_atk | (pred_benign & is_anom)
        missed_as_normal = pred_benign & (~is_anom)

        out["per_held_class"][cname] = {
            "test_samples": int(len(idxs)),
            "kept_unknown_or_anomalous_count": int(np.sum(kept_unknown_or_anom)),
            "kept_unknown_or_anomalous_pct": round(float(np.mean(kept_unknown_or_anom)) * 100.0, 2),
            "rejected_low_conf_wrong_attack_count": int(np.sum(rejected_low_conf_atk)),
            "misclassified_wrong_known_attack_count": int(np.sum(accepted_wrong_atk)),
            "misclassified_wrong_known_attack_pct": round(float(np.mean(accepted_wrong_atk)) * 100.0, 2),
            "missed_as_normal_count": int(np.sum(missed_as_normal)),
            "missed_as_normal_pct": round(float(np.mean(missed_as_normal)) * 100.0, 2),
            "if_flagged_rate_pct": round(float(np.mean(is_anom)) * 100.0, 2),
        }
    return out


def replay_historical_live_anomalies() -> dict[str, Any]:
    print("[3/3] Replaying historical live UNCLASSIFIED_ANOMALY flows (read-only)...")
    db_path = ROOT / "ainids.db"
    if not db_path.exists():
        return {"available": False}

    con = sqlite3.connect(str(db_path))
    cur = con.cursor()
    rows = cur.execute("""
        SELECT e.flow_id, e.source_ip, e.destination_ip, e.source_port, e.destination_port,
               e.protocol, e.packet_count, e.byte_count, e.anomaly_score, e.if_raw_score,
               f.duration_s, f.fwd_packets, f.bwd_packets, f.fwd_bytes, f.bwd_bytes,
               f.termination_reason, f.features_json
        FROM traffic_events e
        JOIN network_flows f ON e.flow_id = f.flow_id
        WHERE e.data_source = 'live' AND e.decision = 'UNCLASSIFIED_ANOMALY' AND f.features_json IS NOT NULL
    """).fetchall()
    con.close()

    if not rows:
        return {"available": True, "replayed": 0}

    reset_activity_tracker()
    feat_dicts = []
    metas = []
    old_scores = []
    for r in rows:
        fid, sip, dip, sp, dp, proto, pcnt, bcnt, old_a, old_raw, dur, fp, bp, fb, bb, trea, fj_s = r
        fj = json.loads(fj_s)
        if len(fj) != len(model_manager.preprocessor.features):
            continue
        # Apply Fwd PSH Flags parity fix for fair live replay
        fj["Fwd PSH Flags"] = float(fj.get("SYN Flag Count", 0.0))
        feat_dicts.append(fj)
        metas.append({
            "flow_id": fid, "src_ip": sip, "dst_ip": dip, "src_port": sp, "dst_port": dp,
            "protocol": proto, "duration_s": dur, "fwd_packets": fp, "bwd_packets": bp,
            "fwd_bytes": fb, "bwd_bytes": bb, "termination_reason": trea,
        })
        old_scores.append(float(old_a or 0.0))

    ml_results = model_manager.predict_batch(feat_dicts, include_explanations=False, data_source="live")

    old_100 = sum(1 for s in old_scores if s >= 99.99)
    new_100 = sum(1 for m in ml_results if m["anomaly_score"] >= 99.99)
    new_decisions = Counter()
    ctx_categories = Counter()
    for meta, feats, ml in zip(metas, feat_dicts, ml_results):
        if ml["decision"] == "NORMAL_TRAFFIC":
            new_decisions["NORMAL_TRAFFIC"] += 1
        elif ml["decision"] in ("STRONG_SUSPECTED_ATTACK", "SUSPECTED_KNOWN_ATTACK"):
            new_decisions["KNOWN_ATTACK_PREDICTION"] += 1
        else:
            ctx = analyze_contextual_anomaly(meta, feats, ml, baseline_eval=None, record_window=True)
            cat = ctx["behaviour_category"]
            ctx_categories[cat] += 1
            if cat == "BENIGN_ANOMALY":
                new_decisions["BENIGN_ANOMALY"] += 1
            elif cat == "UNKNOWN_ANOMALY":
                new_decisions["UNCLASSIFIED_ANOMALY"] += 1
            else:
                new_decisions["SUSPICIOUS_BEHAVIOUR"] += 1

    new_scores = [m["anomaly_score"] for m in ml_results]
    return {
        "available": True,
        "replayed_count": len(feat_dicts),
        "old_score_100_count": old_100,
        "old_score_100_pct": round(old_100 * 100.0 / len(feat_dicts), 2),
        "new_score_100_count": new_100,
        "new_score_100_pct": round(new_100 * 100.0 / len(feat_dicts), 2),
        "new_score_p10_p50_p90": [round(float(v), 2) for v in np.percentile(new_scores, [10, 50, 90])],
        "new_decision_distribution": dict(new_decisions),
        "stage3_contextual_categories": dict(ctx_categories),
    }


def main() -> None:
    model_manager.load()
    res = {
        "generated_at_utc": serialize_utc(utc_now(), include_ms=True),
        "model_version": model_manager.metadata.get("model_version"),
        "rf_attack_confidence_threshold": RF_ATTACK_CONFIDENCE_THRESHOLD,
        "anomaly_score_tail_scale": ANOMALY_SCORE_TAIL_SCALE,
        "full_test_split_comparison": evaluate_full_test_split(),
        "unseen_attack_holdout": run_unseen_attack_holdout(),
        "historical_live_unclassified_replay": replay_historical_live_anomalies(),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"Saved evaluation report to {OUT_PATH}")


if __name__ == "__main__":
    main()
