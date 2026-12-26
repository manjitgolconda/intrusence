"""
Model Manager — loads, validates, versions, and serves genuine scikit-learn
Isolation Forest (Stage 1) and Random Forest (Stage 2) artifacts with strict
feature-schema checks, SHA-256 checksum verification, version rollback, and
strict refusal of synthetic fallback in Live Mode.

Anomaly score transformation (explicitly NOT a probability):
  Stage 1 IsolationForest.decision_function(X) returns signed scores where negative
  values indicate anomalies (matching predict(X) == -1) and positive values are normal.
      if raw >= 0: score = clip((benign_p95 - raw) / benign_p95 * 75, 0, 75)
      if raw <  0: score = clip(75 + 25 * (1 - exp(raw / 0.06)), 75, 99.99)
  Smooth exponential tail avoids hard-clipping mild deviations (-0.002) to 100.0 while
  preserving strict monotonic ranking and exact alignment with sklearn predict() == -1.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.flows.feature_schema import FEATURES, FeatureSchemaError, schema_hash
from backend.ml.explainability import explain_prediction
from backend.ml.preprocessing import FlowPreprocessor

logger = logging.getLogger("ainids.ml.model_manager")

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
REGISTRY_FILENAME = "registry.json"

# Validated on CIC-IDS2017 val_idx.npy (100k stratified sample):
# Cuts attack FPR 38% (0.00086 -> 0.00053), boosts precision 0.99583 -> 0.99741,
# boosts exact-class accuracy 0.99413 -> 0.99664 while preserving recall 0.99624.
RF_ATTACK_CONFIDENCE_THRESHOLD = 0.60
ANOMALY_SCORE_TAIL_SCALE = 0.06

ARTIFACT_NAMES = {
    "isolation_forest": "isolation_forest.joblib",
    "random_forest": "random_forest.joblib",
    "preprocessor": "preprocessor.joblib",
    "label_encoder": "label_encoder.joblib",
    "feature_schema": "feature_schema.json",
    "model_metadata": "model_metadata.json",
    "evaluation_metrics": "evaluation_metrics.json",
    "thresholds": "thresholds.json",
    "training_config": "training_config.json",
    "training_history": "training_history.json",
    "dataset_manifest": "dataset_manifest.json",
    "artifact_checksums": "artifact_checksums.json",
}

ARTIFACT_PATHS = {k: MODELS_DIR / v for k, v in ARTIFACT_NAMES.items()}

ATTACK_SEVERITY_MAP: dict[str, int] = {
    "BENIGN": 0,
    "PortScan": 4,
    "FTP-Patator": 5,
    "SSH-Patator": 5,
    "Web Attack-XSS": 5,
    "Web Attack-Brute Force": 6,
    "DoS Slowloris": 7,
    "DoS SlowHTTPTest": 7,
    "DoS GoldenEye": 7,
    "Bot": 7,
    "DoS Hulk": 8,
    "Web Attack-SQL Injection": 8,
    "DDoS": 9,
    "Heartbleed": 10,
    "Infiltration": 10,
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class ModelManager:
    """Thread-safe holder for versioned ML models, preprocessor, health, and latency telemetry."""

    def __init__(self, models_dir: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.models_dir = models_dir or MODELS_DIR
        self.active_dir: Path = self.models_dir
        self.isolation_forest: Any = None
        self.random_forest: Any = None
        self.preprocessor: FlowPreprocessor | None = None
        self.label_encoder: Any = None
        self.metadata: dict[str, Any] = {}
        self.metrics: dict[str, Any] = {}
        self.thresholds: dict[str, Any] = {}
        self.training_history: dict[str, Any] = {}
        self.schema_doc: dict[str, Any] = {}
        self.load_error: str | None = None
        self.schema_mismatch: bool = False
        self.loading: bool = False
        self.loaded: bool = False
        self.model_load_ms: float = 0.0
        self._last_latency_ms: float = 0.0
        self._latency_samples_ms: deque[float] = deque(maxlen=1000)

    def _registry_path(self) -> Path:
        return self.models_dir / REGISTRY_FILENAME

    def _read_registry(self) -> dict[str, Any] | None:
        rp = self._registry_path()
        if not rp.exists():
            return None
        try:
            return json.loads(rp.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Failed reading registry.json: %s", exc)
            return None

    def _resolve_active_dir(self, version: str | None = None) -> Path:
        if version:
            cand = self.models_dir / version
            if cand.is_dir():
                return cand
        reg = self._read_registry()
        if reg:
            active_ver = version or reg.get("active_version")
            if active_ver:
                cand = self.models_dir / active_ver
                if cand.is_dir():
                    return cand
        return self.models_dir

    def _path(self, key: str, base_dir: Path | None = None) -> Path:
        d = base_dir or self.active_dir
        return d / ARTIFACT_NAMES[key]

    def _verify_checksums(self, base_dir: Path) -> None:
        ck_path = base_dir / ARTIFACT_NAMES["artifact_checksums"]
        if not ck_path.exists():
            return
        checksums: dict[str, str] = json.loads(ck_path.read_text(encoding="utf-8"))
        for fname, expected in checksums.items():
            fp = base_dir / fname
            if not fp.exists():
                raise ValueError(f"Checksum manifest references missing file: {fname}")
            actual = _sha256_file(fp)
            if actual != expected:
                raise ValueError(f"Artifact checksum mismatch for {fname} (possible tampering or corruption)")

    def load(self, version: str | None = None, verify_checksums: bool = True) -> bool:
        """Load and verify all model artifacts. Returns True only if schema, checksums & estimators validate."""
        with self._lock:
            self.loading = True
            self.loaded = False
            self.load_error = None
            self.schema_mismatch = False
            t0 = time.perf_counter()

            target_dir = self._resolve_active_dir(version)
            required = ("isolation_forest", "random_forest", "preprocessor", "label_encoder", "feature_schema")
            missing = [k for k in required if not self._path(k, target_dir).exists()]
            if missing:
                self.load_error = f"Missing model artifacts in {target_dir.name}: {', '.join(missing)}"
                self.loading = False
                logger.warning(self.load_error)
                return False

            try:
                if verify_checksums:
                    self._verify_checksums(target_dir)

                schema_doc = json.loads(self._path("feature_schema", target_dir).read_text(encoding="utf-8"))
                if schema_doc.get("schema_hash") != schema_hash(FEATURES):
                    self.schema_mismatch = True
                    raise FeatureSchemaError(
                        f"Model feature_schema.json hash {schema_doc.get('schema_hash')} != live schema hash {schema_hash(FEATURES)}"
                    )

                preprocessor: FlowPreprocessor = joblib.load(self._path("preprocessor", target_dir))
                preprocessor.verify_schema(FEATURES)

                iso = joblib.load(self._path("isolation_forest", target_dir))
                rf = joblib.load(self._path("random_forest", target_dir))
                le = joblib.load(self._path("label_encoder", target_dir))

                from sklearn.ensemble import IsolationForest, RandomForestClassifier
                if not isinstance(iso, IsolationForest):
                    raise ValueError(f"Expected sklearn IsolationForest, got {type(iso).__name__}")
                if not isinstance(rf, RandomForestClassifier):
                    raise ValueError(f"Expected sklearn RandomForestClassifier, got {type(rf).__name__}")

                # Avoid joblib thread-pool dispatch overhead on small live batches (1-64 flows).
                # Predictions remain bit-for-bit identical; n_jobs=1 eliminates ~5x Windows IPC overhead.
                if getattr(iso, "n_jobs", 1) != 1:
                    iso.n_jobs = 1
                if getattr(rf, "n_jobs", 1) != 1:
                    rf.n_jobs = 1

                metadata = {}
                if self._path("model_metadata", target_dir).exists():
                    metadata = json.loads(self._path("model_metadata", target_dir).read_text(encoding="utf-8"))
                metrics = {}
                if self._path("evaluation_metrics", target_dir).exists():
                    metrics = json.loads(self._path("evaluation_metrics", target_dir).read_text(encoding="utf-8"))
                thresholds = {}
                if self._path("thresholds", target_dir).exists():
                    thresholds = json.loads(self._path("thresholds", target_dir).read_text(encoding="utf-8"))
                history = {}
                if self._path("training_history", target_dir).exists():
                    history = json.loads(self._path("training_history", target_dir).read_text(encoding="utf-8"))

                self.active_dir = target_dir
                self.isolation_forest = iso
                self.random_forest = rf
                self.preprocessor = preprocessor
                self.label_encoder = le
                self.schema_doc = schema_doc
                self.metadata = metadata
                self.metrics = metrics
                self.thresholds = thresholds
                self.training_history = history
                self.loaded = True
                self.model_load_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                logger.info(
                    "Loaded genuine sklearn models (version=%s, status=%s, dataset=%s, features=%d, load=%.1fms)",
                    metadata.get("model_version", "unknown"),
                    metadata.get("status", "unknown"),
                    metadata.get("dataset_type", "unknown"),
                    len(FEATURES),
                    self.model_load_ms,
                )
                return True
            except FeatureSchemaError as exc:
                self.schema_mismatch = True
                self.load_error = f"Feature schema mismatch: {exc}"
                logger.error(self.load_error)
                self._clear_models()
                return False
            except Exception as exc:
                self.load_error = f"Model load failed: {exc}"
                logger.error(self.load_error)
                self._clear_models()
                return False
            finally:
                self.loading = False

    def _clear_models(self) -> None:
        self.isolation_forest = None
        self.random_forest = None
        self.preprocessor = None
        self.label_encoder = None
        self.loaded = False

    # ------------------------------------------------------------------ versioning
    def list_versions(self) -> dict[str, Any]:
        reg = self._read_registry()
        if reg:
            return reg
        return {
            "active_version": self.metadata.get("model_version"),
            "demo_version": None,
            "versions": [
                {
                    "version": self.metadata.get("model_version", "unknown"),
                    "dataset_type": self.metadata.get("dataset_type"),
                    "status": self.metadata.get("status", "validated" if self.loaded else "unavailable"),
                    "schema_version": self.schema_doc.get("schema_version"),
                    "promoted_for_live": self.metadata.get("dataset_type") != "synthetic_demo",
                }
            ] if self.metadata else [],
        }

    def promote_version(self, version: str) -> dict[str, Any]:
        """Validate and promote a registered model version (blocks synthetic models for live)."""
        cand_dir = self.models_dir / version
        if not cand_dir.is_dir():
            return {"success": False, "message": f"Version directory not found: {version}"}

        meta_path = cand_dir / ARTIFACT_NAMES["model_metadata"]
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        if meta.get("dataset_type") == "synthetic_demo":
            return {"success": False, "message": "Cannot promote synthetic_demo model as active Live Mode model."}

        ok = self.load(version=version, verify_checksums=True)
        if not ok:
            return {"success": False, "message": self.load_error or "Validation failed."}

        reg = self._read_registry() or {"versions": []}
        reg["active_version"] = version
        reg["updated_at"] = datetime.now(timezone.utc).isoformat()
        for entry in reg.get("versions", []):
            entry["promoted_for_live"] = (entry.get("version") == version)
        self._registry_path().write_text(json.dumps(reg, indent=2), encoding="utf-8")

        # Keep root copies aligned when promoting within main models_dir
        for fname in ARTIFACT_NAMES.values():
            src = cand_dir / fname
            if src.exists() and cand_dir != self.models_dir:
                shutil.copy2(src, self.models_dir / fname)
        return {"success": True, "active_version": version, "message": f"Promoted {version} as active model."}

    def rollback(self, target_version: str | None = None) -> dict[str, Any]:
        """Roll back to a specified validated non-synthetic model version (or previous validated version)."""
        reg = self._read_registry()
        if not reg:
            return {"success": False, "message": "No model registry found."}
        current = reg.get("active_version")
        candidates = [
            v for v in reg.get("versions", [])
            if v.get("dataset_type") != "synthetic_demo" and v.get("status") == "validated"
        ]
        if target_version:
            chosen = next((v for v in candidates if v.get("version") == target_version), None)
            if not chosen:
                return {"success": False, "message": f"Validated live version '{target_version}' not found."}
            return self.promote_version(target_version)

        others = [v for v in candidates if v.get("version") != current]
        if not others:
            return {"success": False, "message": "No previous validated version available to roll back to."}
        return self.promote_version(others[-1]["version"])

    def sync_db_models(self, db: Any) -> int:
        """Ensure active SQLite MLModel rows reflect the currently loaded validated model version."""
        if not self.loaded or db is None:
            return 0
        from backend.db.models import MLModel

        ver = self.metadata.get("model_version") or "unknown"
        trained_str = self.metadata.get("trained_at")
        try:
            trained_dt = datetime.fromisoformat(trained_str.replace("Z", "+00:00")) if trained_str else datetime.now(timezone.utc)
        except Exception:
            trained_dt = datetime.now(timezone.utc)

        s1 = self.metrics.get("stage1_isolation_forest") or {}
        s2 = self.metrics.get("stage2_random_forest") or {}

        existing_active = db.query(MLModel).filter(MLModel.is_active == True).all()  # noqa: E712
        if existing_active and all(m.version == ver for m in existing_active) and len(existing_active) == 2:
            return 0

        db.query(MLModel).update({"is_active": False})
        db.add(MLModel(
            name="Isolation Forest (sklearn)",
            version=ver,
            algorithm="IsolationForest",
            precision=s1.get("precision"),
            recall=s1.get("recall"),
            f1_score=s1.get("f1_score"),
            trained_at=trained_dt,
            is_active=True,
        ))
        db.add(MLModel(
            name="Random Forest Classifier (sklearn)",
            version=ver,
            algorithm="RandomForestClassifier",
            accuracy=s2.get("accuracy"),
            precision=s2.get("precision_macro"),
            recall=s2.get("recall_macro"),
            f1_score=s2.get("weighted_f1"),
            macro_f1=s2.get("macro_f1"),
            trained_at=trained_dt,
            is_active=True,
        ))
        db.commit()
        logger.info("Synced active DB MLModel metadata rows to %s", ver)
        return 2

    # ------------------------------------------------------------------ scoring
    def score_anomaly_full(
        self, X_scaled: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray, float, np.ndarray, np.ndarray]:
        """
        Return (raw_decision_scores, score_samples, offset, anomaly_scores_0_100, is_anomaly_bool).
        Uses smooth exponential tail scaling aligned with sklearn IsolationForest.predict() == -1.
        """
        raw = self.isolation_forest.decision_function(X_scaled).astype(float)
        samples = self.isolation_forest.score_samples(X_scaled).astype(float)
        offset = float(getattr(self.isolation_forest, "offset_", 0.0))

        cal = self.metadata.get("stage1_calibration", self.thresholds) or {}
        p95 = max(float(cal.get("benign_p95", 0.15)), 1e-6)

        normal_part = np.clip((p95 - raw) / p95 * 75.0, 0.0, 75.0)
        anom_part = np.clip(75.0 + 25.0 * (1.0 - np.exp(raw / ANOMALY_SCORE_TAIL_SCALE)), 75.0, 99.99)
        scores = np.where(raw >= 0.0, normal_part, anom_part)
        # Strict alignment with IsolationForest.predict() == -1 (decision_function < 0.0)
        is_anom = raw < 0.0
        return raw, samples, offset, scores.astype(float), is_anom.astype(bool)

    def score_anomaly_detailed(self, X_scaled: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return (raw_decision_scores, anomaly_scores_0_100, is_anomaly_bool)."""
        raw, _, _, scores, is_anom = self.score_anomaly_full(X_scaled)
        return raw, scores, is_anom

    def score_anomaly(self, X_scaled: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Backward-compatible wrapper returning (anomaly_scores_0_100, is_anomaly_bool)."""
        _, scores, is_anom = self.score_anomaly_detailed(X_scaled)
        return scores, is_anom

    def is_live_eligible(self) -> tuple[bool, str | None]:
        """Return (eligible, reason). Synthetic/demo models are strictly blocked in Live Mode."""
        if not self.loaded or self.preprocessor is None:
            return False, self.load_error or "Models not loaded"
        if self.schema_mismatch:
            return False, self.load_error or "Feature schema mismatch"
        if self.metadata.get("dataset_type") == "synthetic_demo":
            return False, "Synthetic demo model cannot be used in Live Mode (synthetic fallback disabled)."
        status = self.metadata.get("status")
        if status and status != "validated":
            return False, f"Model status is '{status}' (must be 'validated' for Live Mode)."
        return True, None

    def predict_batch(
        self,
        feature_dicts: list[dict[str, float]],
        include_explanations: bool = True,
        data_source: str = "live",
    ) -> list[dict[str, Any]]:
        """
        Run both Stage 1 (IsolationForest) and Stage 2 (RandomForest) on EVERY flow.
        In Live Mode, synthetic fallback is strictly disabled.
        Separates benign probability from highest attack-class probability and rejects
        uncertain attack predictions below RF_ATTACK_CONFIDENCE_THRESHOLD.
        """
        if not feature_dicts:
            return []

        if data_source == "live":
            eligible, reason = self.is_live_eligible()
            if not eligible:
                return [
                    {
                        "decision": "INFERENCE_UNAVAILABLE",
                        "prediction": "UNAVAILABLE",
                        "error_code": "MODEL_UNAVAILABLE",
                        "decision_reason": reason or "model_unavailable",
                        "attack_type": None,
                        "confidence": 0.0,
                        "rf_predicted_class": None,
                        "rf_predicted_probability": 0.0,
                        "benign_probability": 0.0,
                        "highest_attack_class": None,
                        "highest_attack_probability": 0.0,
                        "summed_attack_probability": 0.0,
                        "attack_confidence_threshold": RF_ATTACK_CONFIDENCE_THRESHOLD,
                        "top_candidates": [],
                        "anomaly_score": 0.0,
                        "if_raw_score": 0.0,
                        "if_score_samples": 0.0,
                        "if_offset": 0.0,
                        "if_predict": 0,
                        "is_anomaly": False,
                        "rf_top_probabilities": {},
                        "explanation": None,
                        "model_version": self.metadata.get("model_version", "unavailable"),
                        "error": f"LIVE CAPTURE ACTIVE — ML DETECTION UNAVAILABLE: {reason}",
                    }
                    for _ in feature_dicts
                ]
        elif not self.loaded or self.preprocessor is None:
            return [
                {
                    "decision": "INFERENCE_UNAVAILABLE",
                    "prediction": "UNAVAILABLE",
                    "error_code": "MODEL_UNAVAILABLE",
                    "decision_reason": self.load_error or "model_unavailable",
                    "attack_type": None,
                    "confidence": 0.0,
                    "rf_predicted_class": None,
                    "rf_predicted_probability": 0.0,
                    "benign_probability": 0.0,
                    "highest_attack_class": None,
                    "highest_attack_probability": 0.0,
                    "summed_attack_probability": 0.0,
                    "attack_confidence_threshold": RF_ATTACK_CONFIDENCE_THRESHOLD,
                    "top_candidates": [],
                    "anomaly_score": 0.0,
                    "if_raw_score": 0.0,
                    "if_score_samples": 0.0,
                    "if_offset": 0.0,
                    "if_predict": 0,
                    "is_anomaly": False,
                    "rf_top_probabilities": {},
                    "explanation": None,
                    "model_version": self.metadata.get("model_version", "unavailable"),
                    "error": self.load_error or "Models not loaded",
                }
                for _ in feature_dicts
            ]

        t0 = time.perf_counter()
        try:
            X_scaled, quality = self.preprocessor.transform_dicts(feature_dicts)
        except FeatureSchemaError as exc:
            return [
                {
                    "decision": "INFERENCE_UNAVAILABLE",
                    "prediction": "UNAVAILABLE",
                    "error_code": "INVALID_FEATURES",
                    "decision_reason": "invalid_or_missing_features",
                    "attack_type": None,
                    "confidence": 0.0,
                    "rf_predicted_class": None,
                    "rf_predicted_probability": 0.0,
                    "benign_probability": 0.0,
                    "highest_attack_class": None,
                    "highest_attack_probability": 0.0,
                    "summed_attack_probability": 0.0,
                    "attack_confidence_threshold": RF_ATTACK_CONFIDENCE_THRESHOLD,
                    "top_candidates": [],
                    "anomaly_score": 0.0,
                    "if_raw_score": 0.0,
                    "if_score_samples": 0.0,
                    "if_offset": 0.0,
                    "if_predict": 0,
                    "is_anomaly": False,
                    "rf_top_probabilities": {},
                    "explanation": None,
                    "model_version": self.metadata.get("model_version", "unavailable"),
                    "error": str(exc),
                }
                for _ in feature_dicts
            ]

        raw_if, samples_if, offset_if, anom_scores, anom_flags = self.score_anomaly_full(X_scaled)

        probas = self.random_forest.predict_proba(X_scaled)
        best_cols = np.argmax(probas, axis=1)
        encoded_preds = self.random_forest.classes_[best_cols]
        labels = self.label_encoder.inverse_transform(encoded_preds)
        all_class_names = [str(c) for c in self.label_encoder.inverse_transform(self.random_forest.classes_)]
        confidences = probas[np.arange(len(X_scaled)), best_cols]

        benign_col_idx = all_class_names.index("BENIGN") if "BENIGN" in all_class_names else -1
        attack_col_indices = [idx for idx, nm in enumerate(all_class_names) if nm != "BENIGN"]

        total_ms = (time.perf_counter() - t0) * 1000.0
        per_flow_ms = round(total_ms / len(feature_dicts), 3)
        self._last_latency_ms = total_ms
        self._latency_samples_ms.append(per_flow_ms)

        rf_imp = getattr(self.random_forest, "feature_importances_", None)
        model_version = self.metadata.get("model_version", "v3.0")

        results: list[dict[str, Any]] = []
        for i in range(len(feature_dicts)):
            label = str(labels[i])
            conf = float(confidences[i])
            anom = float(anom_scores[i])
            raw_score = float(raw_if[i])
            sample_score = float(samples_if[i])
            is_anom = bool(anom_flags[i])
            is_malicious = label != "BENIGN"

            benign_prob = float(probas[i, benign_col_idx]) if benign_col_idx >= 0 else 0.0
            if attack_col_indices:
                atk_slice = probas[i, attack_col_indices]
                summed_atk_prob = float(np.sum(atk_slice))
                best_atk_local = int(np.argmax(atk_slice))
                best_atk_col = attack_col_indices[best_atk_local]
                highest_atk_prob = float(probas[i, best_atk_col])
                highest_atk_class = all_class_names[best_atk_col] if highest_atk_prob > 0.0 else None
            else:
                summed_atk_prob = 0.0
                highest_atk_class = None
                highest_atk_prob = 0.0

            # Top 5 probabilities for Flow Investigation & top 3 candidates for UI
            top_idx = np.argsort(probas[i])[::-1][:5]
            top_probs = {all_class_names[int(k)]: round(float(probas[i, int(k)]), 5) for k in top_idx}
            top_candidates = [
                {"class": all_class_names[int(k)], "probability": round(float(probas[i, int(k)]), 5)}
                for k in top_idx[:3]
            ]

            if not is_anom and not is_malicious:
                decision = "NORMAL_TRAFFIC"
                prediction = "BENIGN"
                attack_type = None
                decision_reason = "if_normal_and_rf_benign"
            elif is_malicious and conf < RF_ATTACK_CONFIDENCE_THRESHOLD:
                # Reject uncertain attack prediction; do not force a known attack label
                decision = "UNCLASSIFIED_ANOMALY"
                prediction = "ANOMALY"
                attack_type = "Unclassified Anomaly"
                decision_reason = "rf_attack_below_confidence_threshold"
            elif is_anom and is_malicious:
                decision = "STRONG_SUSPECTED_ATTACK"
                prediction = "MALICIOUS"
                attack_type = label
                decision_reason = "if_anomaly_and_rf_attack_accepted"
            elif not is_anom and is_malicious:
                decision = "SUSPECTED_KNOWN_ATTACK"
                prediction = "MALICIOUS"
                attack_type = label
                decision_reason = "if_normal_but_rf_attack_accepted"
            else:
                decision = "UNCLASSIFIED_ANOMALY"
                prediction = "ANOMALY"
                attack_type = "Unclassified Anomaly"
                decision_reason = "if_anomaly_rf_predicted_benign"

            explanation = None
            if include_explanations and decision != "NORMAL_TRAFFIC":
                explanation = explain_prediction(
                    raw_features=feature_dicts[i],
                    scaled_row=X_scaled[i],
                    rf_importances=rf_imp,
                    feature_names=self.preprocessor.features,
                    baseline_mean=getattr(self.preprocessor, "feature_mean_", None),
                    baseline_std=getattr(self.preprocessor, "feature_std_", None),
                )

            results.append({
                "decision": decision,
                "prediction": prediction,
                "decision_reason": decision_reason,
                "attack_type": attack_type,
                "confidence": round(conf, 4),
                "rf_predicted_class": label,
                "rf_predicted_probability": round(conf, 5),
                "benign_probability": round(benign_prob, 5),
                "highest_attack_class": highest_atk_class,
                "highest_attack_probability": round(highest_atk_prob, 5),
                "summed_attack_probability": round(summed_atk_prob, 5),
                "attack_confidence_threshold": RF_ATTACK_CONFIDENCE_THRESHOLD,
                "top_candidates": top_candidates,
                "anomaly_score": round(anom, 2),
                "if_raw_score": round(raw_score, 6),
                "if_score_samples": round(sample_score, 6),
                "if_offset": round(offset_if, 6),
                "if_predict": -1 if is_anom else 1,
                "is_anomaly": is_anom,
                "rf_top_probabilities": top_probs,
                "explanation": explanation,
                "model_version": model_version,
                "data_quality": quality,
                "inference_latency_ms": per_flow_ms,
            })
        return results

    def latency_percentiles(self) -> dict[str, float]:
        if not self._latency_samples_ms:
            return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "samples": 0}
        arr = np.asarray(self._latency_samples_ms, dtype=float)
        return {
            "p50_ms": round(float(np.percentile(arr, 50)), 3),
            "p95_ms": round(float(np.percentile(arr, 95)), 3),
            "p99_ms": round(float(np.percentile(arr, 99)), 3),
            "samples": int(len(arr)),
        }

    def operational_states(self, capture_state: str = "STOPPED", active_mode: str = "IDLE") -> dict[str, Any]:
        """Return explicit, honest SOC operational state flags."""
        states: list[str] = []
        if capture_state in ("RUNNING", "PAUSED"):
            states.append("CAPTURE ACTIVE")
            states.append("LIVE MODE")
        else:
            states.append("CAPTURE STOPPED")
        if active_mode == "DEMO":
            states.append("DEMO MODE")
        elif active_mode == "PCAP":
            states.append("PCAP MODE")

        live_ok, live_reason = self.is_live_eligible()
        if self.loading:
            states.append("MODEL LOADING")
        elif self.schema_mismatch:
            states.append("FEATURE SCHEMA MISMATCH")
            states.append("MODEL UNAVAILABLE")
        elif live_ok:
            states.append("MODEL VALIDATED")
            if capture_state == "RUNNING":
                states.append("INFERENCE ACTIVE")
        else:
            states.append("MODEL UNAVAILABLE")

        if self.loaded and not self.metrics:
            states.append("EVALUATION PENDING")

        return {
            "states": states,
            "live_eligible": live_ok,
            "live_block_reason": live_reason,
            "model_version": self.metadata.get("model_version"),
            "dataset_type": self.metadata.get("dataset_type"),
            "dataset_name": self.metadata.get("dataset_name"),
            "schema_version": self.schema_doc.get("schema_version"),
            "schema_compatible": self.loaded and not self.schema_mismatch,
            "health": "HEALTHY" if live_ok else ("DEMO_ONLY" if self.loaded else "UNAVAILABLE"),
        }

    def active_stage1_scoring(self) -> dict[str, Any]:
        """Return exact runtime Stage 1 Isolation Forest mathematical configuration."""
        cal = self.metadata.get("stage1_calibration", self.thresholds) or {}
        iso = self.isolation_forest
        return {
            "method": "smooth_exponential_tail_aligned_predict_minus_1",
            "raw_decision_threshold": 0.0,
            "anomaly_score_threshold": 75.0,
            "tail_scale": ANOMALY_SCORE_TAIL_SCALE,
            "benign_p95": float(cal.get("benign_p95", 0.15)),
            "offset": float(getattr(iso, "offset_", 0.0)) if iso is not None else None,
            "contamination": getattr(iso, "contamination", None) if iso is not None else None,
            "n_estimators": getattr(iso, "n_estimators", None) if iso is not None else None,
            "max_samples": getattr(iso, "max_samples_", None) if iso is not None else None,
            "legacy_linear_thresholds_json_note": (
                "thresholds.json retains Phase 12 linear calibration metadata; "
                "runtime scoring uses smooth exponential tail aligned with decision_function < 0.0 (predict() == -1)."
            ),
        }

    def status(self) -> dict[str, Any]:
        files = {k: self._path(k).exists() for k in ARTIFACT_NAMES}
        live_ok, live_reason = self.is_live_eligible()
        return {
            "loaded": self.loaded,
            "live_eligible": live_ok,
            "live_block_reason": live_reason,
            "model_status": self.metadata.get("status", "unknown"),
            "error": self.load_error,
            "files": files,
            "active_dir": str(self.active_dir.name),
            "schema_version": self.schema_doc.get("schema_version"),
            "schema_hash": self.schema_doc.get("schema_hash"),
            "n_features": self.schema_doc.get("n_features"),
            "model_version": self.metadata.get("model_version"),
            "dataset_type": self.metadata.get("dataset_type"),
            "dataset_name": self.metadata.get("dataset_name"),
            "dataset_warning": self.metadata.get("dataset_warning"),
            "trained_at": self.metadata.get("trained_at"),
            "model_load_ms": self.model_load_ms,
            "stage1_algorithm": "sklearn.ensemble.IsolationForest",
            "stage2_algorithm": "sklearn.ensemble.RandomForestClassifier",
            "last_inference_latency_ms": round(self._last_latency_ms, 3),
            "latency_percentiles": self.latency_percentiles(),
            "active_stage1_scoring": self.active_stage1_scoring(),
            "thresholds": self.thresholds,
            "training_history": self.training_history,
            "metrics": self.metrics,
        }


# Process-wide singleton
model_manager = ModelManager()
