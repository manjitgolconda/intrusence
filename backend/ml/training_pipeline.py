"""
Genuine Machine Learning Training Pipeline for Intrusence (Phase 12).

Trains genuine scikit-learn models on the cleaned, deduplicated CIC-IDS2017
dataset (datasets/processed/) using the validated shared feature schema (v3.0.0)
and hardware-safe memory budgets (16 GB RAM, float32, n_jobs=2).

Outputs versioned candidate artifacts in models/v3.0-cicids2017/:
  - isolation_forest.joblib
  - random_forest.joblib
  - preprocessor.joblib
  - label_encoder.joblib
  - feature_schema.json
  - model_metadata.json
  - training_config.json
  - training_history.json
  - dataset_manifest.json
  - evaluation_metrics.json
  - thresholds.json
  - artifact_checksums.json

And updates models/registry.json after verifying reload, estimator types,
schema hash, and SHA-256 checksums.

Usage:
    python -m backend.ml.training_pipeline [--smoke-test]
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import logging
import os
import platform
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import psutil
import scipy
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.flows.feature_schema import FEATURES, SCHEMA_VERSION, schema_document, schema_hash
from backend.ml.preprocessing import FlowPreprocessor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("intrusence.train")

PROCESSED_DIR = ROOT_DIR / "datasets" / "processed"
SPLITS_DIR = ROOT_DIR / "datasets" / "splits"
DATASET_REPORTS_DIR = ROOT_DIR / "reports" / "dataset"
MODELS_DIR = ROOT_DIR / "models"
CANDIDATE_VERSION = "v3.0-cicids2017"
DEMO_VERSION = "v2.0-synthetic_demo"
RANDOM_SEED = 42


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def expected_calibration_error(y_true_bin: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = max(len(y_true_bin), 1)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (probs >= lo) & (probs <= hi)
        else:
            mask = (probs >= lo) & (probs < hi)
        cnt = int(mask.sum())
        if cnt > 0:
            acc = float(y_true_bin[mask].mean())
            conf = float(probs[mask].mean())
            ece += (cnt / n) * abs(acc - conf)
    return round(float(ece), 5)


def archive_synthetic_demo_model() -> None:
    """Preserve existing synthetic model under models/v2.0-synthetic_demo/ for demo mode."""
    demo_dir = MODELS_DIR / DEMO_VERSION
    if (demo_dir / "model_metadata.json").exists():
        logger.info("Synthetic demo archive already exists at %s", demo_dir)
        return
    meta_path = MODELS_DIR / "model_metadata.json"
    if not meta_path.exists():
        return
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta.get("dataset_type") != "synthetic_demo":
        return
    demo_dir.mkdir(parents=True, exist_ok=True)
    for fname in (
        "isolation_forest.joblib",
        "random_forest.joblib",
        "preprocessor.joblib",
        "label_encoder.joblib",
        "feature_schema.json",
        "model_metadata.json",
        "evaluation_metrics.json",
    ):
        src = MODELS_DIR / fname
        if src.exists():
            shutil.copy2(src, demo_dir / fname)
    checksums = {f.name: sha256_file(f) for f in sorted(demo_dir.iterdir()) if f.is_file()}
    (demo_dir / "artifact_checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")
    logger.info("Archived existing synthetic demo model -> %s", demo_dir)


def create_leakage_aware_splits(
    y: np.ndarray,
    label_names: list[str],
    day: np.ndarray,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = RANDOM_SEED,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[str, Any]]:
    """
    Create stratified 70/15/15 splits from already-deduplicated dataset.
    Handles ultra-rare classes cleanly so train/val/test all get coverage when count >= 3.
    """
    SPLITS_DIR.mkdir(parents=True, exist_ok=True)
    rng = np.random.RandomState(seed)

    train_parts: list[np.ndarray] = []
    val_parts: list[np.ndarray] = []
    test_parts: list[np.ndarray] = []
    rare_notes: list[str] = []

    for cls_id, cls_name in enumerate(label_names):
        cls_idx = np.flatnonzero(y == cls_id)
        rng.shuffle(cls_idx)
        n = len(cls_idx)
        if n == 0:
            continue
        if n < 6:
            # Guarantee train gets majority, val & test each get at least 1 if possible
            if n >= 3:
                n_test = 1
                n_val = 1
                n_train = n - 2
            elif n == 2:
                n_train, n_val, n_test = 1, 0, 1
            else:
                n_train, n_val, n_test = 1, 0, 0
            rare_notes.append(f"{cls_name} (n={n}): split train={n_train}, val={n_val}, test={n_test}")
        else:
            n_test = max(1, int(round(n * test_ratio)))
            n_val = max(1, int(round(n * val_ratio)))
            n_train = n - n_val - n_test

        train_parts.append(cls_idx[:n_train])
        if n_val > 0:
            val_parts.append(cls_idx[n_train : n_train + n_val])
        if n_test > 0:
            test_parts.append(cls_idx[n_train + n_val :])

    train_idx = np.sort(np.concatenate(train_parts)).astype(np.int32)
    val_idx = np.sort(np.concatenate(val_parts)).astype(np.int32)
    test_idx = np.sort(np.concatenate(test_parts)).astype(np.int32)

    # Assert strict disjointness
    assert len(np.intersect1d(train_idx, val_idx)) == 0, "Train/Val index overlap!"
    assert len(np.intersect1d(train_idx, test_idx)) == 0, "Train/Test index overlap!"
    assert len(np.intersect1d(val_idx, test_idx)) == 0, "Val/Test index overlap!"

    np.save(SPLITS_DIR / "train_idx.npy", train_idx)
    np.save(SPLITS_DIR / "val_idx.npy", val_idx)
    np.save(SPLITS_DIR / "test_idx.npy", test_idx)

    # Distribution & capture-day coupling report
    per_class = {}
    day_coupling = {}
    for cls_id, cls_name in enumerate(label_names):
        tr_c = int(np.sum(y[train_idx] == cls_id))
        va_c = int(np.sum(y[val_idx] == cls_id))
        te_c = int(np.sum(y[test_idx] == cls_id))
        per_class[cls_name] = {"total": tr_c + va_c + te_c, "train": tr_c, "val": va_c, "test": te_c}
        unique_days = sorted({int(d) for d in np.unique(day[y == cls_id])})
        day_coupling[cls_name] = unique_days

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "method": "deduplicated_stratified_70_15_15",
        "random_seed": seed,
        "ratios_target": {"train": train_ratio, "val": val_ratio, "test": test_ratio},
        "counts": {"total": int(len(y)), "train": int(len(train_idx)), "val": int(len(val_idx)), "test": int(len(test_idx))},
        "zero_index_overlap_verified": True,
        "exact_duplicate_isolation": "Enforced in Phase 10 via 16-byte blake2b feature-vector deduplication before splitting.",
        "rare_class_notes": rare_notes,
        "per_class_split": per_class,
        "class_capture_day_indices": day_coupling,
        "limitations": [
            "Several CIC-IDS2017 attack classes occur on a single capture day (see class_capture_day_indices); stratified splits measure in-distribution generalisation across flows, while cross-day temporal generalisation is limited by single-day attack capture design.",
            "Exact duplicate removal prevents identical flow vectors from appearing across train/val/test, but near-duplicate flows generated within the same attack burst may still share statistical similarity.",
        ],
    }
    (SPLITS_DIR / "split_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return train_idx, val_idx, test_idx, manifest


def binary_metrics_dict(y_true_bin: np.ndarray, y_pred_bin: np.ndarray, scores: np.ndarray | None = None) -> dict[str, Any]:
    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    spec = tn / max(tn + fp, 1)
    rec = tp / max(tp + fn, 1)
    prec = tp / max(tp + fp, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    bal_acc = 0.5 * (rec + spec)
    out = {
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "accuracy": round(float(acc), 5),
        "precision": round(float(prec), 5),
        "recall": round(float(rec), 5),
        "f1_score": round(float(f1), 5),
        "specificity": round(float(spec), 5),
        "balanced_accuracy": round(float(bal_acc), 5),
        "false_positive_rate": round(float(fpr), 5),
        "false_negative_rate": round(float(fnr), 5),
        "roc_auc": None,
        "pr_auc": None,
    }
    if scores is not None and len(np.unique(y_true_bin)) == 2:
        out["roc_auc"] = round(float(roc_auc_score(y_true_bin, scores)), 5)
        out["pr_auc"] = round(float(average_precision_score(y_true_bin, scores)), 5)
    return out


def stratified_subset_indices(y: np.ndarray, max_total: int, min_keep_all: int = 5000, seed: int = RANDOM_SEED) -> tuple[np.ndarray, dict[str, Any]]:
    """
    Create a stratified subset preserving 100% of rare/small classes (<= min_keep_all)
    and capping large classes proportionally so training stays inside 16 GB RAM.
    """
    rng = np.random.RandomState(seed)
    n_total = len(y)
    if n_total <= max_total:
        return np.arange(n_total, dtype=np.int32), {"sampled": False, "ratio": 1.0, "kept": int(n_total), "original": int(n_total)}

    classes, counts = np.unique(y, return_counts=True)
    small_kept: list[np.ndarray] = []
    large_classes: list[tuple[int, int]] = []
    small_sum = 0
    for c, cnt in zip(classes, counts):
        if cnt <= min_keep_all:
            small_kept.append(np.flatnonzero(y == c))
            small_sum += int(cnt)
        else:
            large_classes.append((int(c), int(cnt)))

    budget = max(1000, max_total - small_sum)
    large_total = sum(cnt for _, cnt in large_classes)
    chosen = list(small_kept)
    per_class_sampling: dict[str, Any] = {}
    for c, cnt in zip(classes, counts):
        if cnt <= min_keep_all:
            per_class_sampling[str(int(c))] = {"orig": int(cnt), "kept": int(cnt), "ratio": 1.0}

    for c, cnt in large_classes:
        quota = max(min_keep_all, int(round(budget * (cnt / max(large_total, 1)))))
        quota = min(quota, cnt)
        idx = np.flatnonzero(y == c)
        pick = rng.choice(idx, size=quota, replace=False)
        chosen.append(pick)
        per_class_sampling[str(c)] = {"orig": cnt, "kept": quota, "ratio": round(quota / cnt, 4)}

    out = np.sort(np.concatenate(chosen)).astype(np.int32)
    return out, {
        "sampled": True,
        "ratio": round(len(out) / n_total, 4),
        "kept": int(len(out)),
        "original": int(n_total),
        "per_class_id": per_class_sampling,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Train genuine Intrusence v3.0 CIC-IDS2017 models.")
    parser.add_argument("--smoke-test", action="store_true", help="Quick 20k pipeline smoke test without overwriting v3.0.")
    parser.add_argument("--rf-tune-max", type=int, default=200_000, help="Row cap for RF hyperparameter search.")
    parser.add_argument("--rf-final-max", type=int, default=900_000, help="Max rows for final RF fit (keeps 100%% of rare classes; caps BENIGN/huge classes if needed for RAM).")
    parser.add_argument("--if-benign-max", type=int, default=400_000, help="Max benign training rows for Isolation Forest.")
    parser.add_argument("--n-jobs", type=int, default=2, help="Parallel CPU workers (safe for 16 GB RAM).")
    args = parser.parse_args()

    t_all = time.perf_counter()
    archive_synthetic_demo_model()

    # Load processed metadata and memory-map X
    feat_meta = json.loads((PROCESSED_DIR / "cicids2017_feature_cols.json").read_text(encoding="utf-8"))
    label_meta = json.loads((PROCESSED_DIR / "label_names.json").read_text(encoding="utf-8"))
    ds_manifest = json.loads((DATASET_REPORTS_DIR / "dataset_manifest.json").read_text(encoding="utf-8"))

    all_cols: list[str] = feat_meta["features"]
    label_names: list[str] = label_meta["labels"]
    benign_id = label_meta["label_to_id"]["BENIGN"]

    # Map active v3.0 FEATURES -> column indices in cicids2017_X.npy
    missing_cols = [c for c in FEATURES if c not in all_cols]
    if missing_cols:
        raise ValueError(f"Processed dataset missing schema features: {missing_cols}")
    col_indices = np.array([all_cols.index(c) for c in FEATURES], dtype=np.int32)
    logger.info("Using schema v%s (hash=%s) with %d validated features.", SCHEMA_VERSION, schema_hash(FEATURES), len(FEATURES))

    X_mmap = np.load(PROCESSED_DIR / "cicids2017_X.npy", mmap_mode="r")
    y_all = np.load(PROCESSED_DIR / "cicids2017_y.npy")
    day_all = np.load(PROCESSED_DIR / "cicids2017_day.npy")
    logger.info("Loaded mmap X=%s, y=%s, classes=%d | RAM avail=%.2f GB",
                X_mmap.shape, y_all.shape, len(label_names), psutil.virtual_memory().available / 1e9)

    if args.smoke_test:
        sub_idx, _ = stratified_subset_indices(y_all, max_total=20_000, min_keep_all=200)
        X_sub = np.asarray(X_mmap[sub_idx][:, col_indices], dtype=np.float32)
        y_sub = y_all[sub_idx]
        tr, te = train_test_split(np.arange(len(y_sub)), test_size=0.2, random_state=RANDOM_SEED, stratify=y_sub)
        prep = FlowPreprocessor(FEATURES).fit(X_sub[tr])
        Xtr, Xte = prep.transform(X_sub[tr]), prep.transform(X_sub[te])
        iso = IsolationForest(n_estimators=50, max_samples=256, contamination=0.05, random_state=RANDOM_SEED, n_jobs=args.n_jobs)
        iso.fit(Xtr[y_sub[tr] == benign_id])
        rf = RandomForestClassifier(n_estimators=50, max_depth=20, class_weight="balanced_subsample", random_state=RANDOM_SEED, n_jobs=args.n_jobs)
        rf.fit(Xtr, y_sub[tr])
        preds = rf.predict(Xte)
        assert isinstance(iso, IsolationForest) and isinstance(rf, RandomForestClassifier)
        logger.info("SMOKE TEST PASSED: acc=%.4f macro_f1=%.4f (%.1fs)",
                    accuracy_score(y_sub[te], preds),
                    f1_score(y_sub[te], preds, average="macro", zero_division=0),
                    time.perf_counter() - t_all)
        return 0

    # ── 12.1 Leakage-aware 70 / 15 / 15 split ──
    train_idx, val_idx, test_idx, split_manifest = create_leakage_aware_splits(y_all, label_names, day_all)
    logger.info("Splits created: train=%d, val=%d, test=%d", len(train_idx), len(val_idx), len(test_idx))

    # Materialize selected feature columns as float32 (chunked read to avoid spike)
    def _slice_cols(indices: np.ndarray) -> np.ndarray:
        out = np.empty((len(indices), len(col_indices)), dtype=np.float32)
        step = 100_000
        for s in range(0, len(indices), step):
            e = min(s + step, len(indices))
            out[s:e] = X_mmap[indices[s:e]][:, col_indices]
        return out

    logger.info("Materializing float32 splits and fitting FlowPreprocessor strictly on X_train...")
    X_train_raw = _slice_cols(train_idx)
    y_train = y_all[train_idx]
    preprocessor = FlowPreprocessor(FEATURES).fit(X_train_raw)
    X_train = preprocessor.transform(X_train_raw)
    del X_train_raw
    gc.collect()

    X_val_raw = _slice_cols(val_idx)
    y_val = y_all[val_idx]
    y_val_bin = np.where(y_val == benign_id, 0, 1)
    X_val = preprocessor.transform(X_val_raw)
    del X_val_raw
    gc.collect()

    X_test_raw = _slice_cols(test_idx)
    y_test = y_all[test_idx]
    y_test_bin = np.where(y_test == benign_id, 0, 1)
    X_test = preprocessor.transform(X_test_raw)
    del X_test_raw
    gc.collect()

    logger.info("Preprocessed matrices ready | train=%s val=%s test=%s | RAM avail=%.2f GB",
                X_train.shape, X_val.shape, X_test.shape, psutil.virtual_memory().available / 1e9)

    # ── 12.2 Stage 1: Genuine IsolationForest (benign X_train only + val tuning) ──
    benign_train_mask = y_train == benign_id
    X_benign_all = X_train[benign_train_mask]
    rng = np.random.RandomState(RANDOM_SEED)
    if len(X_benign_all) > args.if_benign_max:
        b_pick = rng.choice(len(X_benign_all), size=args.if_benign_max, replace=False)
        X_benign_fit = X_benign_all[b_pick]
        if_sampling = {"sampled": True, "kept": int(args.if_benign_max), "original": int(len(X_benign_all)), "ratio": round(args.if_benign_max / len(X_benign_all), 4)}
    else:
        X_benign_fit = X_benign_all
        if_sampling = {"sampled": False, "kept": int(len(X_benign_all)), "original": int(len(X_benign_all)), "ratio": 1.0}

    # Subsample validation for fast IF grid search (keep full X_val for final threshold sweep)
    if_val_sub_idx, _ = stratified_subset_indices(y_val, max_total=120_000, min_keep_all=2000)
    X_val_if_sub = X_val[if_val_sub_idx]
    y_val_if_sub_bin = y_val_bin[if_val_sub_idx]

    if_candidates = [
        {"n_estimators": 100, "max_samples": 256, "max_features": 1.0, "contamination": 0.05},
        {"n_estimators": 150, "max_samples": 512, "max_features": 1.0, "contamination": 0.05},
        {"n_estimators": 150, "max_samples": 512, "max_features": 0.8, "contamination": 0.05},
        {"n_estimators": 200, "max_samples": 1024, "max_features": 0.8, "contamination": 0.03},
        {"n_estimators": 200, "max_samples": 512, "max_features": 0.8, "contamination": 0.02},
    ]

    if_history: list[dict[str, Any]] = []
    best_if = None
    best_if_cfg = None
    best_if_auc = -1.0
    best_if_time = 0.0

    logger.info("Tuning Stage 1 IsolationForest (%d candidates on %d benign training flows)...",
                len(if_candidates), len(X_benign_fit))
    for i, cfg in enumerate(if_candidates, 1):
        t0 = time.perf_counter()
        est = IsolationForest(random_state=RANDOM_SEED, n_jobs=args.n_jobs, **cfg)
        est.fit(X_benign_fit)
        dt = round(time.perf_counter() - t0, 2)
        val_raw = est.decision_function(X_val_if_sub)
        val_auc = float(roc_auc_score(y_val_if_sub_bin, -val_raw))
        val_pred = np.where(est.predict(X_val_if_sub) == -1, 1, 0)
        bm = binary_metrics_dict(y_val_if_sub_bin, val_pred, -val_raw)
        rec = {"candidate": i, "params": cfg, "train_seconds": dt, "val_metrics_sub": bm}
        if_history.append(rec)
        logger.info("  IF [%d/%d] %s -> val_roc_auc=%.4f f1=%.4f fpr=%.4f (%.1fs)",
                    i, len(if_candidates), cfg, val_auc, bm["f1_score"], bm["false_positive_rate"], dt)
        if val_auc > best_if_auc:
            best_if_auc = val_auc
            best_if = est
            best_if_cfg = cfg
            best_if_time = dt

    assert isinstance(best_if, IsolationForest)

    # Calibrate 0-100 score on benign training flows (p05/p95 of raw decision_function)
    benign_cal_sample = X_benign_fit[: min(100_000, len(X_benign_fit))]
    benign_raw = best_if.decision_function(benign_cal_sample)
    benign_p05 = float(np.percentile(benign_raw, 5))
    benign_p95 = float(np.percentile(benign_raw, 95))
    span = max(benign_p95 - benign_p05, 1e-6)

    # Sweep normalized threshold on FULL X_val (never X_test!)
    logger.info("Calibrating Stage 1 anomaly threshold on full X_val (%d flows)...", len(X_val))
    val_raw_full = best_if.decision_function(X_val)
    val_scores_full = np.clip((benign_p95 - val_raw_full) / span * 100.0, 0.0, 100.0)
    threshold_sweep: list[dict[str, Any]] = []
    best_thresh = 70.0
    best_thresh_score = -1.0
    for th in (40.0, 50.0, 60.0, 70.0, 80.0, 85.0, 90.0, 95.0, 98.0, 100.0):
        pred_b = (val_scores_full >= th).astype(int)
        bm = binary_metrics_dict(y_val_bin, pred_b)
        threshold_sweep.append({"threshold": th, **bm})
        # Objective: maximise F1 while preferring low FPR (penalty if FPR > 0.15)
        obj = bm["f1_score"] - max(0.0, bm["false_positive_rate"] - 0.15) * 0.5
        if obj > best_thresh_score:
            best_thresh_score = obj
            best_thresh = th

    # Save raw decision threshold too
    raw_threshold = float(benign_p95 - (best_thresh / 100.0) * span)
    logger.info("Selected IF threshold=%.1f (raw_decision=%.6f, val_roc_auc=%.4f)",
                best_thresh, raw_threshold, best_if_auc)

    del X_benign_all, X_benign_fit, benign_raw, val_raw_full, val_scores_full
    gc.collect()

    # ── 12.3 Stage 2: Genuine RandomForestClassifier (tune on val, fit final on train) ──
    tune_idx, rf_tune_sampling = stratified_subset_indices(y_train, max_total=args.rf_tune_max, min_keep_all=5000)
    X_tune = X_train[tune_idx]
    y_tune = y_train[tune_idx]
    logger.info("Tuning Stage 2 RandomForestClassifier on %d rows (eval on FULL X_val=%d)...", len(X_tune), len(X_val))

    rf_candidates = [
        {"n_estimators": 100, "max_depth": 20, "min_samples_split": 2, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": None},
        {"n_estimators": 100, "max_depth": 25, "min_samples_split": 2, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced_subsample"},
        {"n_estimators": 150, "max_depth": 30, "min_samples_split": 2, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced_subsample"},
        {"n_estimators": 150, "max_depth": 30, "min_samples_split": 4, "min_samples_leaf": 2, "max_features": "sqrt", "class_weight": "balanced_subsample"},
        {"n_estimators": 150, "max_depth": None, "min_samples_split": 2, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": None},
        {"n_estimators": 150, "max_depth": 25, "min_samples_split": 2, "min_samples_leaf": 1, "max_features": "log2", "class_weight": "balanced_subsample"},
    ]

    rf_history: list[dict[str, Any]] = []
    best_rf_cfg = None
    best_rf_sel_score = -1.0

    for i, cfg in enumerate(rf_candidates, 1):
        t0 = time.perf_counter()
        clf = RandomForestClassifier(random_state=RANDOM_SEED, n_jobs=args.n_jobs, **cfg)
        clf.fit(X_tune, y_tune)
        train_dt = round(time.perf_counter() - t0, 2)
        t_p = time.perf_counter()
        vp = clf.predict(X_val)
        inf_ms = round((time.perf_counter() - t_p) * 1000.0 / max(len(X_val), 1), 4)
        macro_f1 = float(f1_score(y_val, vp, average="macro", zero_division=0))
        weighted_f1 = float(f1_score(y_val, vp, average="weighted", zero_division=0))
        acc = float(accuracy_score(y_val, vp))
        vb = binary_metrics_dict(y_val_bin, np.where(vp == benign_id, 0, 1))
        sel = macro_f1 - 0.5 * vb["false_positive_rate"]
        rf_history.append({
            "candidate": i,
            "params": cfg,
            "train_seconds": train_dt,
            "val_inference_ms_per_flow": inf_ms,
            "val_accuracy": round(acc, 5),
            "val_macro_f1": round(macro_f1, 5),
            "val_weighted_f1": round(weighted_f1, 5),
            "val_binary_fpr": vb["false_positive_rate"],
            "val_binary_fnr": vb["false_negative_rate"],
            "selection_score": round(sel, 5),
        })
        logger.info("  RF [%d/%d] %s -> macro_f1=%.4f weighted_f1=%.4f acc=%.4f fpr=%.4f (%.1fs)",
                    i, len(rf_candidates), cfg, macro_f1, weighted_f1, acc, vb["false_positive_rate"], train_dt)
        if sel > best_rf_sel_score:
            best_rf_sel_score = sel
            best_rf_cfg = dict(cfg)
        del clf, vp
        gc.collect()

    del X_tune, y_tune
    gc.collect()

    # Final RandomForest fit on full X_train (or documented RAM-safe cap)
    assert best_rf_cfg is not None
    final_idx, rf_final_sampling = stratified_subset_indices(y_train, max_total=args.rf_final_max, min_keep_all=20_000)
    X_rf_final = X_train[final_idx]
    y_rf_final = y_train[final_idx]
    logger.info("Training FINAL RandomForestClassifier %s on %d rows (sampling=%s | RAM avail=%.2f GB)...",
                best_rf_cfg, len(X_rf_final), rf_final_sampling["sampled"], psutil.virtual_memory().available / 1e9)
    t0 = time.perf_counter()
    best_rf = RandomForestClassifier(random_state=RANDOM_SEED, n_jobs=args.n_jobs, **best_rf_cfg)
    best_rf.fit(X_rf_final, y_rf_final)
    rf_final_train_s = round(time.perf_counter() - t0, 2)
    assert isinstance(best_rf, RandomForestClassifier)
    logger.info("Final RandomForest trained in %.1fs.", rf_final_train_s)

    del X_rf_final, y_rf_final, X_train
    gc.collect()

    # Check probability calibration on X_val
    val_probas = best_rf.predict_proba(X_val)
    val_benign_col = list(best_rf.classes_).index(benign_id)
    val_mal_prob = 1.0 - val_probas[:, val_benign_col]
    val_brier = round(float(brier_score_loss(y_val_bin, val_mal_prob)), 5)
    val_ece = expected_calibration_error(y_val_bin, val_mal_prob)
    del val_probas, X_val
    gc.collect()

    # ── 12.4 SINGLE Final Evaluation on Untouched X_test ──
    logger.info("Running FINAL evaluation on untouched X_test (%d flows)...", len(X_test))

    # Stage 1 IF on X_test
    t_if = time.perf_counter()
    test_if_raw = best_if.decision_function(X_test)
    if_inf_ms = round((time.perf_counter() - t_if) * 1000.0 / max(len(X_test), 1), 4)
    test_anom_scores = np.clip((benign_p95 - test_if_raw) / span * 100.0, 0.0, 100.0)
    test_if_pred = (test_anom_scores >= best_thresh).astype(int)
    if_test_metrics = binary_metrics_dict(y_test_bin, test_if_pred, test_anom_scores)
    if_test_metrics["inference_ms_per_flow"] = if_inf_ms
    if_test_metrics["train_seconds"] = best_if_time
    if_test_metrics["algorithm"] = "sklearn.ensemble.IsolationForest"
    if_test_metrics["training_benign_samples"] = if_sampling["kept"]
    if_test_metrics["threshold_score"] = best_thresh

    # Stage 2 RF on X_test
    t_rf = time.perf_counter()
    test_rf_probas = best_rf.predict_proba(X_test)
    rf_inf_ms = round((time.perf_counter() - t_rf) * 1000.0 / max(len(X_test), 1), 4)
    rf_best_cols = np.argmax(test_rf_probas, axis=1)
    y_test_rf_pred = best_rf.classes_[rf_best_cols]
    benign_col_idx = list(best_rf.classes_).index(benign_id)
    test_rf_mal_prob = 1.0 - test_rf_probas[:, benign_col_idx]
    test_rf_bin_pred = np.where(y_test_rf_pred == benign_id, 0, 1)

    rf_bin_metrics = binary_metrics_dict(y_test_bin, test_rf_bin_pred, test_rf_mal_prob)
    test_brier = round(float(brier_score_loss(y_test_bin, test_rf_mal_prob)), 5)
    test_ece = expected_calibration_error(y_test_bin, test_rf_mal_prob)

    all_cls_ids = list(range(len(label_names)))
    cm_mc = confusion_matrix(y_test, y_test_rf_pred, labels=all_cls_ids)
    per_class_report = {}
    for cid, cname in enumerate(label_names):
        tp = int(cm_mc[cid, cid])
        support = int(cm_mc[cid, :].sum())
        pred_cnt = int(cm_mc[:, cid].sum())
        p = tp / max(pred_cnt, 1)
        r = tp / max(support, 1)
        f = 2 * p * r / max(p + r, 1e-12)
        per_class_report[cname] = {
            "precision": round(p, 5),
            "recall": round(r, 5),
            "f1_score": round(f, 5),
            "support": support,
        }

    rf_test_metrics = {
        "algorithm": "sklearn.ensemble.RandomForestClassifier",
        "training_samples": rf_final_sampling["kept"],
        "training_sampling": rf_final_sampling,
        "test_samples": int(len(X_test)),
        "n_classes": len(label_names),
        "train_seconds": rf_final_train_s,
        "inference_ms_per_flow": rf_inf_ms,
        "accuracy": round(float(accuracy_score(y_test, y_test_rf_pred)), 5),
        "balanced_accuracy_multiclass": round(float(balanced_accuracy_score(y_test, y_test_rf_pred)), 5),
        "precision_macro": round(float(precision_score(y_test, y_test_rf_pred, average="macro", zero_division=0)), 5),
        "recall_macro": round(float(recall_score(y_test, y_test_rf_pred, average="macro", zero_division=0)), 5),
        "macro_f1": round(float(f1_score(y_test, y_test_rf_pred, average="macro", zero_division=0)), 5),
        "weighted_f1": round(float(f1_score(y_test, y_test_rf_pred, average="weighted", zero_division=0)), 5),
        "binary_metrics": rf_bin_metrics,
        "binary_fpr": rf_bin_metrics["false_positive_rate"],
        "binary_fnr": rf_bin_metrics["false_negative_rate"],
        "binary_roc_auc": rf_bin_metrics["roc_auc"],
        "binary_pr_auc": rf_bin_metrics["pr_auc"],
        "calibration": {"val_brier": val_brier, "val_ece": val_ece, "test_brier": test_brier, "test_ece": test_ece},
        "per_class_metrics": per_class_report,
        "per_class_f1": {k: v["f1_score"] for k, v in per_class_report.items()},
        "labels": label_names,
        "confusion_matrix": cm_mc.tolist(),
        "top_feature_importances": [
            {"feature": FEATURES[int(i)], "importance": round(float(best_rf.feature_importances_[int(i)]), 6)}
            for i in np.argsort(best_rf.feature_importances_)[::-1][:20]
        ],
    }

    # Hybrid Decision Matrix on X_test
    is_an = test_if_pred == 1
    is_mal = test_rf_bin_pred == 1
    n_normal_traffic = int(np.sum((~is_an) & (~is_mal)))
    n_strong_mal = int(np.sum(is_an & is_mal))
    n_known_mal = int(np.sum((~is_an) & is_mal))
    n_unclass_anom = int(np.sum(is_an & (~is_mal)))

    hybrid_alert_or = (is_an | is_mal).astype(int)
    hybrid_or_metrics = binary_metrics_dict(y_test_bin, hybrid_alert_or, np.maximum(test_rf_mal_prob, test_anom_scores / 100.0))
    hybrid_known_plus_strong = binary_metrics_dict(y_test_bin, is_mal.astype(int), test_rf_mal_prob)

    combined_metrics = {
        "decision_counts": {
            "NORMAL_TRAFFIC": n_normal_traffic,
            "STRONG_SUSPECTED_ATTACK": n_strong_mal,
            "SUSPECTED_KNOWN_ATTACK": n_known_mal,
            "UNCLASSIFIED_ANOMALY": n_unclass_anom,
        },
        "hybrid_any_alert_binary": hybrid_or_metrics,
        "hybrid_rf_confirmed_binary": hybrid_known_plus_strong,
        "combined_binary_precision": hybrid_or_metrics["precision"],
        "combined_binary_recall": hybrid_or_metrics["recall"],
        "combined_binary_f1": hybrid_or_metrics["f1_score"],
        "combined_fpr": hybrid_or_metrics["false_positive_rate"],
        "combined_fnr": hybrid_or_metrics["false_negative_rate"],
        "note": "Unclassified anomalies are flagged for analyst review, NOT automatically labeled as confirmed zero-day attacks. Hybrid OR union increases recall on novel deviations at the cost of higher FPR compared to RF alone.",
    }

    logger.info("TEST RESULTS | IF F1=%.4f AUC=%.4f FPR=%.4f | RF Acc=%.4f MacroF1=%.4f WtF1=%.4f FPR=%.4f AUC=%.4f | HybridOR F1=%.4f Recall=%.4f FPR=%.4f",
                if_test_metrics["f1_score"], if_test_metrics["roc_auc"] or 0, if_test_metrics["false_positive_rate"],
                rf_test_metrics["accuracy"], rf_test_metrics["macro_f1"], rf_test_metrics["weighted_f1"],
                rf_test_metrics["binary_fpr"], rf_test_metrics["binary_roc_auc"] or 0,
                combined_metrics["combined_binary_f1"], combined_metrics["combined_binary_recall"], combined_metrics["combined_fpr"])

    # Fit standard LabelEncoder with identical class order
    le = LabelEncoder()
    le.fit(label_names)
    # Verify order matches
    assert list(le.classes_) == label_names, "LabelEncoder class ordering mismatch!"

    # ── 12.5 Persist ALL 12 versioned artifacts in models/v3.0-cicids2017/ ──
    cand_dir = MODELS_DIR / CANDIDATE_VERSION
    cand_dir.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(timezone.utc).isoformat()
    total_dur = round(time.perf_counter() - t_all, 2)

    joblib.dump(best_if, cand_dir / "isolation_forest.joblib", compress=3)
    joblib.dump(best_rf, cand_dir / "random_forest.joblib", compress=3)
    joblib.dump(preprocessor, cand_dir / "preprocessor.joblib")
    joblib.dump(le, cand_dir / "label_encoder.joblib")

    schema_doc = schema_document()
    (cand_dir / "feature_schema.json").write_text(json.dumps(schema_doc, indent=2), encoding="utf-8")

    thresholds = {
        "method": "benign_decision_function_p05_p95_linear_0_100",
        "note": "Anomaly score is a 0-100 normalised deviation metric, NOT an attack probability.",
        "benign_p05": round(benign_p05, 6),
        "benign_p95": round(benign_p95, 6),
        "anomaly_threshold_score": best_thresh,
        "raw_decision_threshold": round(raw_threshold, 6),
        "validation_sweep": threshold_sweep,
    }
    (cand_dir / "thresholds.json").write_text(json.dumps(thresholds, indent=2), encoding="utf-8")

    training_config = {
        "version": CANDIDATE_VERSION,
        "random_seed": RANDOM_SEED,
        "n_jobs": args.n_jobs,
        "if_best_params": best_if_cfg,
        "if_sampling": if_sampling,
        "rf_best_params": best_rf_cfg,
        "rf_tune_sampling": rf_tune_sampling,
        "rf_final_sampling": rf_final_sampling,
        "hardware": {
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "ram_total_gb": round(psutil.virtual_memory().total / 1e9, 2),
            "note": "scikit-learn RandomForestClassifier and IsolationForest train on CPU (not GPU).",
        },
    }
    (cand_dir / "training_config.json").write_text(json.dumps(training_config, indent=2), encoding="utf-8")

    training_history = {
        "isolation_forest_candidates": if_history,
        "random_forest_candidates": rf_history,
    }
    (cand_dir / "training_history.json").write_text(json.dumps(training_history, indent=2), encoding="utf-8")

    (cand_dir / "dataset_manifest.json").write_text(json.dumps({**ds_manifest, "split_manifest": split_manifest}, indent=2), encoding="utf-8")

    eval_report = {
        "model_version": CANDIDATE_VERSION,
        "dataset_type": "cic-ids2017",
        "dataset_warning": None,
        "evaluated_at": now_iso,
        "split": split_manifest["counts"],
        "stage1_isolation_forest": if_test_metrics,
        "stage2_random_forest": rf_test_metrics,
        "combined_system": combined_metrics,
    }
    (cand_dir / "evaluation_metrics.json").write_text(json.dumps(eval_report, indent=2), encoding="utf-8")

    metadata = {
        "model_version": CANDIDATE_VERSION,
        "status": "candidate",
        "schema_version": SCHEMA_VERSION,
        "schema_hash": schema_hash(FEATURES),
        "n_features": len(FEATURES),
        "dataset_type": "cic-ids2017",
        "dataset_name": "CIC-IDS2017 (MachineLearningCSV)",
        "dataset_files": list(ds_manifest["raw_files_sha256"].keys()),
        "dataset_sha256": ds_manifest["processed_artifacts"]["cicids2017_X.npy"]["sha256"],
        "dataset_warning": None,
        "trained_at": now_iso,
        "training_duration_seconds": total_dur,
        "counts": {
            "train_total": int(len(train_idx)),
            "val_total": int(len(val_idx)),
            "test_total": int(len(test_idx)),
            "if_benign_fit": if_sampling["kept"],
            "rf_fit": rf_final_sampling["kept"],
        },
        "classes": label_names,
        "package_versions": {
            "python": sys.version.split()[0],
            "scikit-learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scipy": scipy.__version__,
            "joblib": joblib.__version__,
        },
        "stage1_params": best_if_cfg,
        "stage2_params": best_rf_cfg,
        "stage1_calibration": {
            "method": thresholds["method"],
            "note": thresholds["note"],
            "benign_p05": thresholds["benign_p05"],
            "benign_p95": thresholds["benign_p95"],
            "anomaly_threshold_score": best_thresh,
        },
        "split": split_manifest["method"],
        "limitations": split_manifest["limitations"],
    }
    (cand_dir / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    # Compute artifact checksums
    artifact_files = [
        "isolation_forest.joblib", "random_forest.joblib", "preprocessor.joblib",
        "label_encoder.joblib", "feature_schema.json", "model_metadata.json",
        "training_config.json", "training_history.json", "dataset_manifest.json",
        "evaluation_metrics.json", "thresholds.json",
    ]
    checksums = {fn: sha256_file(cand_dir / fn) for fn in artifact_files}
    (cand_dir / "artifact_checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")

    # Verify reload + estimator types + schema hash + checksums before promotion!
    t_load = time.perf_counter()
    loaded_iso = joblib.load(cand_dir / "isolation_forest.joblib")
    loaded_rf = joblib.load(cand_dir / "random_forest.joblib")
    loaded_prep = joblib.load(cand_dir / "preprocessor.joblib")
    loaded_le = joblib.load(cand_dir / "label_encoder.joblib")
    load_s = round(time.perf_counter() - t_load, 3)

    assert isinstance(loaded_iso, IsolationForest), "Reloaded Stage 1 is not IsolationForest!"
    assert isinstance(loaded_rf, RandomForestClassifier), "Reloaded Stage 2 is not RandomForestClassifier!"
    loaded_prep.verify_schema(FEATURES)
    assert list(loaded_le.classes_) == label_names
    for fn, expected_sha in checksums.items():
        assert sha256_file(cand_dir / fn) == expected_sha, f"Checksum mismatch for {fn}"

    # Verify prediction round-trip
    sample_out = loaded_rf.predict_proba(X_test[:5])
    assert sample_out.shape == (5, len(label_names))

    # Promote to validated & write registry.json
    metadata["status"] = "validated"
    metadata["model_load_seconds"] = load_s
    (cand_dir / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    # Update checksum for updated metadata
    checksums["model_metadata.json"] = sha256_file(cand_dir / "model_metadata.json")
    (cand_dir / "artifact_checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")

    registry = {
        "updated_at": now_iso,
        "active_version": CANDIDATE_VERSION,
        "demo_version": DEMO_VERSION,
        "versions": [
            {
                "version": DEMO_VERSION,
                "path": f"models/{DEMO_VERSION}",
                "dataset_type": "synthetic_demo",
                "status": "demo_only",
                "schema_version": "2.0.0",
                "promoted_for_live": False,
                "note": "Preserved synthetic lab model for Demo Mode ONLY. Blocked in Live Mode.",
            },
            {
                "version": CANDIDATE_VERSION,
                "path": f"models/{CANDIDATE_VERSION}",
                "dataset_type": "cic-ids2017",
                "status": "validated",
                "schema_version": SCHEMA_VERSION,
                "schema_hash": schema_hash(FEATURES),
                "n_features": len(FEATURES),
                "n_classes": len(label_names),
                "trained_at": now_iso,
                "model_load_seconds": load_s,
                "promoted_for_live": True,
                "summary_metrics": {
                    "if_f1": if_test_metrics["f1_score"],
                    "if_roc_auc": if_test_metrics["roc_auc"],
                    "if_fpr": if_test_metrics["false_positive_rate"],
                    "rf_accuracy": rf_test_metrics["accuracy"],
                    "rf_macro_f1": rf_test_metrics["macro_f1"],
                    "rf_weighted_f1": rf_test_metrics["weighted_f1"],
                    "rf_binary_fpr": rf_test_metrics["binary_fpr"],
                    "rf_binary_roc_auc": rf_test_metrics["binary_roc_auc"],
                    "hybrid_f1": combined_metrics["combined_binary_f1"],
                    "hybrid_recall": combined_metrics["combined_binary_recall"],
                    "hybrid_fpr": combined_metrics["combined_fpr"],
                },
            },
        ],
    }
    (MODELS_DIR / "registry.json").write_text(json.dumps(registry, indent=2), encoding="utf-8")

    # Sync active model copies into models/ root for backward compatibility
    for fn in artifact_files + ["artifact_checksums.json"]:
        shutil.copy2(cand_dir / fn, MODELS_DIR / fn)
    shutil.copy2(cand_dir / "evaluation_metrics.json", MODELS_DIR / "metrics.json")

    logger.info("Phase 12 COMPLETE in %.1fs | Validated & registered %s (load=%.2fs)", total_dur, CANDIDATE_VERSION, load_s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
