"""
Unified Data Preprocessing Pipeline.

Shared identically by model training, offline evaluation, PCAP analysis, and live
inference. Fits StandardScaler on training data only, validates feature schema hash,
clips infinities/outliers, and reports data-quality diagnostics without ever silently
zero-filling missing required features during inference.
"""

from __future__ import annotations

import logging
from typing import Any

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from backend.flows.feature_schema import (
    FEATURES,
    SCHEMA_VERSION,
    FeatureSchemaError,
    schema_hash,
    validate_feature_dict,
)

logger = logging.getLogger("ainids.ml.preprocessing")

CLIP_LIMIT = 1e12

# CIC-IDS2017 CSV label normalisation (handles unicode dashes/encoding quirks)
LABEL_NORMALIZATION = {
    "Web Attack \x96 Brute Force": "Web Attack-Brute Force",
    "Web Attack – Brute Force": "Web Attack-Brute Force",
    "Web Attack - Brute Force": "Web Attack-Brute Force",
    "Web Attack Brute Force": "Web Attack-Brute Force",
    "Web Attack \x96 XSS": "Web Attack-XSS",
    "Web Attack – XSS": "Web Attack-XSS",
    "Web Attack - XSS": "Web Attack-XSS",
    "Web Attack XSS": "Web Attack-XSS",
    "Web Attack \x96 Sql Injection": "Web Attack-SQL Injection",
    "Web Attack – Sql Injection": "Web Attack-SQL Injection",
    "Web Attack - Sql Injection": "Web Attack-SQL Injection",
    "Web Attack SQL Injection": "Web Attack-SQL Injection",
    "Web Attack ï¿½ Brute Force": "Web Attack-Brute Force",
    "Web Attack ï¿½ XSS": "Web Attack-XSS",
    "Web Attack ï¿½ Sql Injection": "Web Attack-SQL Injection",
    "DoS slowloris": "DoS Slowloris",
    "DoS Slowhttptest": "DoS SlowHTTPTest",
}

# Column aliases seen in real CIC-IDS2017 CSVs
COLUMN_ALIASES = {
    "Minimum Packet Length": "Min Packet Length",
    "Maximum Packet Length": "Max Packet Length",
}


def clean_label(raw: Any) -> str:
    text = str(raw).strip()
    return LABEL_NORMALIZATION.get(text, text)


def normalize_dataframe_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [COLUMN_ALIASES.get(c.strip(), c.strip()) for c in df.columns]
    return df


class FlowPreprocessor:
    """Versioned, leakage-aware preprocessor persisted alongside trained models.

    Fits median imputation (for NaN / converted ±Inf), StandardScaler, range bounds,
    and 10-bin quantile baseline histograms strictly on training data so live
    inference and drift monitoring never leak test information.
    """

    def __init__(self, features: list[str] | None = None) -> None:
        self.features: list[str] = list(features or FEATURES)
        self.schema_version: str = SCHEMA_VERSION
        self.schema_hash: str = schema_hash(self.features)
        self.scaler = StandardScaler()
        self.median_: np.ndarray | None = None
        self.feature_min_: np.ndarray | None = None
        self.feature_max_: np.ndarray | None = None
        self.feature_mean_: np.ndarray | None = None
        self.feature_std_: np.ndarray | None = None
        self.baseline_edges_: list[list[float]] = []
        self.baseline_props_: list[list[float]] = []
        self.is_fitted: bool = False

    def verify_schema(self, expected_features: list[str] | None = None) -> None:
        expected = expected_features or FEATURES
        if self.features != expected or self.schema_hash != schema_hash(expected):
            raise FeatureSchemaError(
                f"Preprocessor schema mismatch (artifact={self.schema_hash}, live={schema_hash(expected)}). "
                "Retrain models with backend.scripts.train_models."
            )

    def _impute_and_clip(self, X: np.ndarray) -> np.ndarray:
        arr = np.asarray(X, dtype=np.float64)
        arr = np.where(np.isinf(arr), np.nan, arr)
        if self.median_ is not None and np.isnan(arr).any():
            nan_rows, nan_cols = np.where(np.isnan(arr))
            arr = arr.copy()
            arr[nan_rows, nan_cols] = self.median_[nan_cols]
        else:
            arr = np.nan_to_num(arr, nan=0.0, posinf=CLIP_LIMIT, neginf=-CLIP_LIMIT)
        return np.clip(arr, -CLIP_LIMIT, CLIP_LIMIT)

    def fit(self, X: np.ndarray) -> "FlowPreprocessor":
        raw = np.asarray(X, dtype=np.float64)
        raw = np.where(np.isinf(raw), np.nan, raw)
        raw_clipped = np.clip(raw, -CLIP_LIMIT, CLIP_LIMIT)

        # Per-column median strictly on training data (fallback 0.0 if entire col NaN)
        medians = np.zeros(raw_clipped.shape[1], dtype=np.float64)
        for j in range(raw_clipped.shape[1]):
            col = raw_clipped[:, j]
            fin = col[np.isfinite(col)]
            medians[j] = float(np.median(fin)) if fin.size > 0 else 0.0
        self.median_ = medians

        X_clean = self._impute_and_clip(raw_clipped)
        self.scaler.fit(X_clean)
        self.feature_min_ = np.min(X_clean, axis=0)
        self.feature_max_ = np.max(X_clean, axis=0)
        self.feature_mean_ = np.mean(X_clean, axis=0)
        self.feature_std_ = np.std(X_clean, axis=0)

        # Compute 10-bin quantile baseline histograms for Phase 14.4 drift monitoring (PSI)
        self.baseline_edges_ = []
        self.baseline_props_ = []
        q_points = np.linspace(0.0, 1.0, 11)
        for j in range(X_clean.shape[1]):
            col = X_clean[:, j]
            # Sample up to 200k values deterministically if huge to keep fit fast
            if col.size > 200_000:
                idx = np.linspace(0, col.size - 1, 200_000, dtype=np.int64)
                col_s = col[idx]
            else:
                col_s = col
            edges = np.unique(np.quantile(col_s, q_points))
            if edges.size < 2:
                edges = np.array([float(col_s[0]) - 1e-6, float(col_s[0]) + 1e-6])
            else:
                edges[0] = -np.inf
                edges[-1] = np.inf
            counts, _ = np.histogram(col_s, bins=edges)
            props = (counts.astype(np.float64) + 1e-6) / (col_s.size + 1e-6 * len(counts))
            self.baseline_edges_.append([float(v) if np.isfinite(v) else ("-inf" if v < 0 else "inf") for v in edges])
            self.baseline_props_.append([round(float(p), 6) for p in props])

        self.is_fitted = True
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        if not self.is_fitted:
            raise FeatureSchemaError("Preprocessor is not fitted.")
        X_clean = self._impute_and_clip(X)
        return self.scaler.transform(X_clean).astype(np.float32)

    def transform_dicts(self, records: list[dict[str, Any]]) -> tuple[np.ndarray, dict[str, Any]]:
        """
        Validate and transform a batch of live/PCAP feature dicts.
        Raises FeatureSchemaError if any required schema feature is missing.
        """
        if not records:
            return np.empty((0, len(self.features)), dtype=np.float32), {"out_of_range": 0, "invalid_values": 0}

        rows = np.zeros((len(records), len(self.features)), dtype=np.float64)
        invalid_values = 0
        out_of_range = 0

        for i, rec in enumerate(records):
            missing = validate_feature_dict(rec, self.features)
            if missing:
                raise FeatureSchemaError(
                    f"Missing {len(missing)} required schema features: {missing[:5]}"
                )
            for j, name in enumerate(self.features):
                raw = rec[name]
                try:
                    val = float(raw)
                    if not np.isfinite(val):
                        invalid_values += 1
                        val = np.nan
                except (TypeError, ValueError, OverflowError):
                    invalid_values += 1
                    val = np.nan
                if np.isfinite(val):
                    val = max(-CLIP_LIMIT, min(val, CLIP_LIMIT))
                rows[i, j] = val

        rows_imp = self._impute_and_clip(rows)
        if self.feature_min_ is not None and self.feature_max_ is not None:
            oor_mask = (rows_imp < self.feature_min_) | (rows_imp > self.feature_max_)
            out_of_range = int(np.sum(oor_mask))

        X_scaled = self.scaler.transform(rows_imp).astype(np.float32)
        return X_scaled, {"out_of_range": out_of_range, "invalid_values": invalid_values}

    @staticmethod
    def _sanitize_matrix(X: np.ndarray) -> np.ndarray:
        arr = np.asarray(X, dtype=np.float64)
        arr = np.nan_to_num(arr, nan=0.0, posinf=CLIP_LIMIT, neginf=-CLIP_LIMIT)
        return np.clip(arr, -CLIP_LIMIT, CLIP_LIMIT)
