"""
Genuine Model Training Pipeline for Intrusence (Memory-Efficient for 16 GB RAM).

Trains:
  - Stage 1: sklearn.ensemble.IsolationForest on BENIGN training flows only.
  - Stage 2: sklearn.ensemble.RandomForestClassifier on all training classes.

Uses the exact versioned 67-feature schema (backend/flows/feature_schema.py) shared
with live packet capture and PCAP analysis. Fits FlowPreprocessor on training split
only (leakage-free). Supports a single CSV or a directory of CIC-IDS2017 CSVs via
chunked loading.

Artifacts written to models/:
  - isolation_forest.joblib
  - random_forest.joblib
  - preprocessor.joblib
  - label_encoder.joblib
  - feature_schema.json
  - model_metadata.json
  - evaluation_metrics.json

Usage:
    python -m backend.scripts.train_models [--csv PATH_OR_DIR] [--max-rows 200000]
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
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
from backend.ml.preprocessing import FlowPreprocessor, clean_label, normalize_dataframe_columns
from backend.services.risk_engine import calculate_risk_score
from backend.ml.model_manager import ATTACK_SEVERITY_MAP

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("ainids.train")

MODELS_DIR = ROOT_DIR / "models"
RAW_DIR = ROOT_DIR / "datasets" / "raw"
SYNTHETIC_CSV = ROOT_DIR / "datasets" / "demo" / "synthetic_cicids2017.csv"


def _discover_csvs(path_arg: str | None) -> tuple[list[Path], str]:
    """Return (csv_files, dataset_type)."""
    if path_arg:
        p = Path(path_arg)
        if not p.exists():
            raise FileNotFoundError(f"Dataset path not found: {p}")
        if p.is_dir():
            files = sorted(p.glob("*.csv"))
            if not files:
                raise FileNotFoundError(f"No .csv files found in directory: {p}")
            return files, "cic-ids2017"
        return [p], ("synthetic_demo" if "synthetic" in p.name.lower() else "cic-ids2017")

    raw_csvs = sorted(RAW_DIR.glob("*.csv"))
    if raw_csvs:
        return raw_csvs, "cic-ids2017"

    if not SYNTHETIC_CSV.exists():
        logger.warning("No CIC-IDS2017 CSVs in datasets/raw/. Generating synthetic lab dataset...")
        from backend.scripts.generate_synthetic_dataset import generate_dataset
        SYNTHETIC_CSV.parent.mkdir(parents=True, exist_ok=True)
        generate_dataset().to_csv(SYNTHETIC_CSV, index=False)

    return [SYNTHETIC_CSV], "synthetic_demo"


def load_csvs_chunked(csv_files: list[Path], max_rows: int = 250_000, chunk_size: int = 50_000) -> pd.DataFrame:
    """Memory-efficient chunked loader suitable for 16 GB RAM."""
    frames: list[pd.DataFrame] = []
    per_file_cap = max(10_000, max_rows // max(len(csv_files), 1))

    for csv_path in csv_files:
        logger.info("Reading %s (chunk_size=%d)...", csv_path.name, chunk_size)
        kept = 0
        for chunk in pd.read_csv(csv_path, chunksize=chunk_size, low_memory=False, encoding_errors="replace"):
            chunk = normalize_dataframe_columns(chunk)
            if "Label" not in chunk.columns:
                raise ValueError(f"{csv_path.name} has no 'Label' column.")

            missing = [c for c in FEATURES if c not in chunk.columns]
            if missing:
                raise ValueError(f"{csv_path.name} is missing {len(missing)} required schema features: {missing[:5]}")

            sub = chunk[FEATURES + ["Label"]].copy()
            sub["Label"] = sub["Label"].map(clean_label)
            for col in FEATURES:
                sub[col] = pd.to_numeric(sub[col], errors="coerce")
            sub.replace([np.inf, -np.inf], np.nan, inplace=True)
            sub.fillna(0.0, inplace=True)

            if kept + len(sub) > per_file_cap:
                sub = sub.iloc[: max(0, per_file_cap - kept)]
            frames.append(sub)
            kept += len(sub)
            if kept >= per_file_cap:
                break

    df = pd.concat(frames, ignore_index=True)
    before = len(df)
    df.drop_duplicates(inplace=True)
    logger.info("Loaded %d unique rows (%d duplicates removed).", len(df), before - len(df))

    # Drop ultra-rare classes with < 2 samples (cannot be stratified)
    counts = df["Label"].value_counts()
    rare = counts[counts < 2].index.tolist()
    if rare:
        logger.warning("Dropping classes with <2 samples (cannot stratify): %s", rare)
        df = df[~df["Label"].isin(rare)].reset_index(drop=True)
    return df


def main() -> None:
    parser = argparse.ArgumentParser(description="Train genuine Intrusence Isolation Forest + Random Forest models.")
    parser.add_argument("--csv", type=str, default=None, help="Path to CIC-IDS2017 CSV file or directory.")
    parser.add_argument("--max-rows", type=int, default=250_000, help="Row budget for 16 GB RAM training.")
    parser.add_argument("--n-estimators-if", type=int, default=150)
    parser.add_argument("--n-estimators-rf", type=int, default=200)
    args = parser.parse_args()

    csv_files, dataset_type = _discover_csvs(args.csv)
    if dataset_type == "synthetic_demo":
        logger.warning(
            "TRAINING ON SYNTHETIC LAB DATA (%s). Results DO NOT represent real-world CIC-IDS2017 performance. "
            "Place genuine CIC-IDS2017 CSV files in datasets/raw/ and re-run.",
            csv_files[0].name,
        )

    df = load_csvs_chunked(csv_files, max_rows=args.max_rows)
    class_dist = {str(k): int(v) for k, v in df["Label"].value_counts().items()}
    logger.info("Class distribution (%d classes): %s", len(class_dist), class_dist)

    X = df[FEATURES].to_numpy(dtype=np.float64)
    y_labels = df["Label"].to_numpy()
    y_binary = np.where(y_labels == "BENIGN", 0, 1)

    # Leakage-aware stratified 80/20 split BEFORE fitting preprocessor
    X_train_raw, X_test_raw, y_train_str, y_test_str, y_train_bin, y_test_bin = train_test_split(
        X, y_labels, y_binary, test_size=0.2, random_state=42, stratify=y_labels
    )

    preprocessor = FlowPreprocessor(FEATURES).fit(X_train_raw)
    X_train = preprocessor.transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    # ── Stage 1: Genuine sklearn IsolationForest (benign training flows only) ──
    X_benign_train = X_train[y_train_bin == 0]
    if len(X_benign_train) < 10:
        raise ValueError("Not enough BENIGN training samples to fit IsolationForest.")

    logger.info("Training Stage 1 sklearn.ensemble.IsolationForest on %d benign flows...", len(X_benign_train))
    t0 = time.perf_counter()
    iso = IsolationForest(
        n_estimators=args.n_estimators_if,
        max_samples=min(512, len(X_benign_train)),
        contamination=0.05,
        random_state=42,
        n_jobs=2,
    )
    iso.fit(X_benign_train)
    s1_train_s = round(time.perf_counter() - t0, 3)

    # Calibrate 0-100 anomaly score mapping from benign training decision scores
    benign_raw = iso.decision_function(X_benign_train)
    benign_p05 = float(np.percentile(benign_raw, 5))
    benign_p95 = float(np.percentile(benign_raw, 95))
    span = max(benign_p95 - benign_p05, 1e-6)

    test_raw_if = iso.decision_function(X_test)
    test_anom_scores = np.clip((benign_p95 - test_raw_if) / span * 100.0, 0.0, 100.0)
    if_pred_bin = np.where(iso.predict(X_test) == -1, 1, 0)

    tn_if = int(np.sum((if_pred_bin == 0) & (y_test_bin == 0)))
    fp_if = int(np.sum((if_pred_bin == 1) & (y_test_bin == 0)))
    fn_if = int(np.sum((if_pred_bin == 0) & (y_test_bin == 1)))
    tp_if = int(np.sum((if_pred_bin == 1) & (y_test_bin == 1)))
    if_roc_auc = round(float(roc_auc_score(y_test_bin, -test_raw_if)), 4) if len(np.unique(y_test_bin)) == 2 else None

    stage1_metrics = {
        "algorithm": "sklearn.ensemble.IsolationForest",
        "training_benign_samples": int(len(X_benign_train)),
        "test_samples": int(len(X_test)),
        "train_seconds": s1_train_s,
        "precision": round(float(precision_score(y_test_bin, if_pred_bin, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test_bin, if_pred_bin, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test_bin, if_pred_bin, zero_division=0)), 4),
        "false_positive_rate": round(fp_if / max(fp_if + tn_if, 1), 4),
        "false_negative_rate": round(fn_if / max(fn_if + tp_if, 1), 4),
        "roc_auc": if_roc_auc,
    }
    logger.info("Stage 1 holdout metrics: %s", stage1_metrics)

    # ── Stage 2: Genuine sklearn RandomForestClassifier ──
    le = LabelEncoder()
    y_train_enc = le.fit_transform(y_train_str)
    y_test_enc = le.transform(y_test_str)

    logger.info("Training Stage 2 sklearn.ensemble.RandomForestClassifier on %d flows (%d classes)...",
                len(X_train), len(le.classes_))
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=args.n_estimators_rf,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=2,
    )
    rf.fit(X_train, y_train_enc)
    s2_train_s = round(time.perf_counter() - t0, 3)

    t_inf = time.perf_counter()
    rf_probas = rf.predict_proba(X_test)
    rf_pred_cols = np.argmax(rf_probas, axis=1)
    rf_pred_enc = rf.classes_[rf_pred_cols]
    rf_pred_str = le.inverse_transform(rf_pred_enc)
    rf_conf = rf_probas[np.arange(len(X_test)), rf_pred_cols]
    inf_ms_per_flow = round((time.perf_counter() - t_inf) * 1000.0 / max(len(X_test), 1), 4)

    labels_sorted = list(le.classes_)
    cm = confusion_matrix(y_test_str, rf_pred_str, labels=labels_sorted)
    per_class_f1 = {}
    for idx, cls in enumerate(labels_sorted):
        tp = cm[idx, idx]
        denom = int(cm[idx, :].sum() + cm[:, idx].sum())
        per_class_f1[str(cls)] = round(float(2 * tp / denom), 4) if denom else 0.0

    rf_bin_pred = np.where(rf_pred_str == "BENIGN", 0, 1)
    tn_rf = int(np.sum((rf_bin_pred == 0) & (y_test_bin == 0)))
    fp_rf = int(np.sum((rf_bin_pred == 1) & (y_test_bin == 0)))
    fn_rf = int(np.sum((rf_bin_pred == 0) & (y_test_bin == 1)))
    tp_rf = int(np.sum((rf_bin_pred == 1) & (y_test_bin == 1)))

    benign_idx = list(le.classes_).index("BENIGN") if "BENIGN" in le.classes_ else None
    rf_roc_auc = (
        round(float(roc_auc_score(y_test_bin, 1.0 - rf_probas[:, benign_idx])), 4)
        if benign_idx is not None and len(np.unique(y_test_bin)) == 2
        else None
    )

    top_features = [
        {"feature": FEATURES[i], "importance": round(float(rf.feature_importances_[i]), 5)}
        for i in np.argsort(rf.feature_importances_)[::-1][:15]
    ]

    stage2_metrics = {
        "algorithm": "sklearn.ensemble.RandomForestClassifier",
        "training_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "n_classes": len(labels_sorted),
        "train_seconds": s2_train_s,
        "inference_ms_per_flow": inf_ms_per_flow,
        "accuracy": round(float(accuracy_score(y_test_str, rf_pred_str)), 4),
        "precision_macro": round(float(precision_score(y_test_str, rf_pred_str, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_test_str, rf_pred_str, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_test_str, rf_pred_str, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_test_str, rf_pred_str, average="weighted", zero_division=0)), 4),
        "binary_fpr": round(fp_rf / max(fp_rf + tn_rf, 1), 4),
        "binary_fnr": round(fn_rf / max(fn_rf + tp_rf, 1), 4),
        "binary_roc_auc": rf_roc_auc,
        "per_class_f1": per_class_f1,
        "labels": labels_sorted,
        "confusion_matrix": cm.tolist(),
        "top_feature_importances": top_features,
    }
    logger.info("Stage 2 holdout accuracy=%.4f macro_f1=%.4f weighted_f1=%.4f",
                stage2_metrics["accuracy"], stage2_metrics["macro_f1"], stage2_metrics["weighted_f1"])

    # ── Combined detection & risk-prioritised evaluation ──
    combined_alert = ((if_pred_bin == 1) | (rf_bin_pred == 1)).astype(int)
    tn_c = int(np.sum((combined_alert == 0) & (y_test_bin == 0)))
    fp_c = int(np.sum((combined_alert == 1) & (y_test_bin == 0)))
    fn_c = int(np.sum((combined_alert == 0) & (y_test_bin == 1)))
    tp_c = int(np.sum((combined_alert == 1) & (y_test_bin == 1)))

    risk_flags = []
    for i in range(len(X_test)):
        is_mal = rf_pred_str[i] != "BENIGN"
        is_an = bool(if_pred_bin[i] == 1)
        dec = (
            "STRONG_SUSPECTED_ATTACK" if (is_mal and is_an)
            else "SUSPECTED_KNOWN_ATTACK" if is_mal
            else "UNCLASSIFIED_ANOMALY" if is_an
            else "NORMAL_TRAFFIC"
        )
        rr = calculate_risk_score(
            attack_severity=ATTACK_SEVERITY_MAP.get(str(rf_pred_str[i]), 0),
            model_confidence=float(rf_conf[i]) if is_mal else 0.0,
            anomaly_score=float(test_anom_scores[i]) / 100.0,
            attack_frequency=0,
            asset_criticality=3.0,
            decision=dec,
        )
        risk_flags.append(1 if rr["risk_score"] >= 25 else 0)
    risk_flags_arr = np.array(risk_flags)

    combined_metrics = {
        "combined_binary_precision": round(float(precision_score(y_test_bin, combined_alert, zero_division=0)), 4),
        "combined_binary_recall": round(float(recall_score(y_test_bin, combined_alert, zero_division=0)), 4),
        "combined_binary_f1": round(float(f1_score(y_test_bin, combined_alert, zero_division=0)), 4),
        "combined_fpr": round(fp_c / max(fp_c + tn_c, 1), 4),
        "combined_fnr": round(fn_c / max(fn_c + tp_c, 1), 4),
        "risk_prioritised_f1_at_25": round(float(f1_score(y_test_bin, risk_flags_arr, zero_division=0)), 4),
        "risk_prioritised_recall_at_25": round(float(recall_score(y_test_bin, risk_flags_arr, zero_division=0)), 4),
    }

    # ── Persist all 7 artifacts ──
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(timezone.utc).isoformat()
    model_version = f"v2.0-{dataset_type}"

    joblib.dump(iso, MODELS_DIR / "isolation_forest.joblib")
    joblib.dump(rf, MODELS_DIR / "random_forest.joblib")
    joblib.dump(preprocessor, MODELS_DIR / "preprocessor.joblib")
    joblib.dump(le, MODELS_DIR / "label_encoder.joblib")

    (MODELS_DIR / "feature_schema.json").write_text(json.dumps(schema_document(), indent=2), encoding="utf-8")

    metadata = {
        "model_version": model_version,
        "schema_version": SCHEMA_VERSION,
        "schema_hash": schema_hash(FEATURES),
        "dataset_type": dataset_type,
        "dataset_files": [p.name for p in csv_files],
        "dataset_warning": (
            "Trained on synthetic lab data — DO NOT treat as real-world CIC-IDS2017 benchmark performance."
            if dataset_type == "synthetic_demo"
            else None
        ),
        "trained_at": now_iso,
        "class_distribution": class_dist,
        "stage1_calibration": {
            "method": "benign_decision_function_p05_p95_linear_0_100",
            "note": "Anomaly score is a 0-100 normalised deviation metric, NOT a probability.",
            "benign_p05": round(benign_p05, 6),
            "benign_p95": round(benign_p95, 6),
            "anomaly_threshold_score": 70.0,
        },
        "split": {"method": "stratified_holdout", "test_size": 0.2, "random_state": 42},
    }
    (MODELS_DIR / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    eval_report = {
        "dataset_type": dataset_type,
        "dataset_warning": metadata["dataset_warning"],
        "evaluated_at": now_iso,
        "split": metadata["split"],
        "stage1_isolation_forest": stage1_metrics,
        "stage2_random_forest": stage2_metrics,
        "combined_system": combined_metrics,
    }
    (MODELS_DIR / "evaluation_metrics.json").write_text(json.dumps(eval_report, indent=2), encoding="utf-8")
    # Also write legacy metrics.json for backward compatibility
    (MODELS_DIR / "metrics.json").write_text(json.dumps(eval_report, indent=2), encoding="utf-8")

    # Persist metadata rows to DB
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT_DIR / ".env")
        from backend.config.settings import get_settings
        from backend.db import session as db_session
        from backend.db.models import MLModel

        settings = get_settings()
        db_session.init_db(settings.DATABASE_URL)
        db = db_session.SessionLocal()
        try:
            now_dt = datetime.now(timezone.utc)
            db.query(MLModel).update({"is_active": False})
            db.add(MLModel(
                name="Isolation Forest (sklearn)",
                version=model_version,
                algorithm="IsolationForest",
                precision=stage1_metrics["precision"],
                recall=stage1_metrics["recall"],
                f1_score=stage1_metrics["f1_score"],
                trained_at=now_dt,
                is_active=True,
            ))
            db.add(MLModel(
                name="Random Forest Classifier (sklearn)",
                version=model_version,
                algorithm="RandomForestClassifier",
                accuracy=stage2_metrics["accuracy"],
                precision=stage2_metrics["precision_macro"],
                recall=stage2_metrics["recall_macro"],
                f1_score=stage2_metrics["weighted_f1"],
                macro_f1=stage2_metrics["macro_f1"],
                trained_at=now_dt,
                is_active=True,
            ))
            db.commit()
        finally:
            db.close()
        logger.info("Saved model metadata to database.")
    except Exception as exc:
        logger.warning("Could not save model metadata to DB: %s", exc)

    logger.info("Training complete. All 7 artifacts written to %s", MODELS_DIR)


if __name__ == "__main__":
    main()
