"""
Model Drift Monitoring Service (Phase 14.4).

Monitors statistical divergence between training-set baseline distributions
(persisted in FlowPreprocessor.baseline_edges_ / baseline_props_) and live
captured flow distributions.

Tracks:
  - Per-feature Population Stability Index (PSI)
  - Per-feature mean z-shift vs training baseline
  - Anomaly score distribution
  - Prediction class distribution
  - Missing/invalid feature rate & out-of-range value rate
  - Unclassified anomaly frequency
  - Analyst-confirmed false-positive rate (from analyst_feedback)

Strictly passive: NEVER automatically retrains models on unverified live traffic.
"""

from __future__ import annotations

import threading
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

import numpy as np
from sqlalchemy.orm import Session

from backend.db.models import AnalystFeedback, ModelDriftSnapshot


def compute_psi_from_edges(
    edges_raw: list[Any],
    expected_props: list[float],
    observed_vals: np.ndarray,
) -> float:
    """Compute Population Stability Index (PSI) against baseline quantile bin edges."""
    if observed_vals.size == 0 or len(edges_raw) < 2:
        return 0.0
    edges = np.array([-np.inf if e == "-inf" else np.inf if e == "inf" else float(e) for e in edges_raw], dtype=np.float64)
    exp_p = np.asarray(expected_props, dtype=np.float64)
    obs_counts, _ = np.histogram(observed_vals, bins=edges)
    if obs_counts.size != exp_p.size:
        return 0.0
    obs_p = (obs_counts.astype(np.float64) + 1e-6) / (observed_vals.size + 1e-6 * obs_counts.size)
    exp_p = np.maximum(exp_p, 1e-6)
    psi = float(np.sum((obs_p - exp_p) * np.log(obs_p / exp_p)))
    return round(max(0.0, psi), 5)


class DriftMonitor:
    """Bounded in-memory live flow drift tracker."""

    def __init__(self, max_window: int = 5000) -> None:
        self._lock = threading.Lock()
        self.max_window = max_window
        self._feature_rows: deque[list[float]] = deque(maxlen=max_window)
        self._feature_names: list[str] = []
        self._anom_scores: deque[float] = deque(maxlen=max_window)
        self._predictions: deque[str] = deque(maxlen=max_window)
        self._decisions: deque[str] = deque(maxlen=max_window)
        self._invalid_total: int = 0
        self._oor_total: int = 0
        self._cell_total: int = 0

    def reset(self) -> None:
        with self._lock:
            self._feature_rows.clear()
            self._anom_scores.clear()
            self._predictions.clear()
            self._decisions.clear()
            self._invalid_total = 0
            self._oor_total = 0
            self._cell_total = 0

    def observe_batch(
        self,
        feature_dicts: list[dict[str, float]],
        predictions: list[dict[str, Any]],
        feature_names: list[str],
    ) -> None:
        if not feature_dicts or not predictions:
            return
        with self._lock:
            self._feature_names = list(feature_names)
            n_f = len(feature_names)
            for feats, pred in zip(feature_dicts, predictions):
                self._feature_rows.append([float(feats.get(name, 0.0)) for name in feature_names])
                self._anom_scores.append(float(pred.get("anomaly_score", 0.0)))
                self._predictions.append(str(pred.get("attack_type") or pred.get("prediction") or "UNKNOWN"))
                self._decisions.append(str(pred.get("decision") or "UNKNOWN"))
                dq = pred.get("data_quality") or {}
                self._invalid_total += int(dq.get("invalid_values", 0))
                self._oor_total += int(dq.get("out_of_range", 0))
                self._cell_total += n_f

    def report(self, preprocessor: Any, model_version: str | None = None, db: Session | None = None) -> dict[str, Any]:
        with self._lock:
            n_obs = len(self._feature_rows)
            names = list(self._feature_names)
            rows = np.asarray(self._feature_rows, dtype=np.float64) if n_obs else np.empty((0, 0))
            anoms = np.asarray(self._anom_scores, dtype=np.float64) if n_obs else np.empty((0,))
            preds = list(self._predictions)
            decs = list(self._decisions)
            inv_tot = self._invalid_total
            oor_tot = self._oor_total
            cell_tot = max(self._cell_total, 1)

        # Query analyst-confirmed false positive rate separately from auto labels
        fp_rate = 0.0
        feedback_counts: dict[str, int] = {}
        if db is not None:
            fb_rows = db.query(AnalystFeedback.label).all()
            if fb_rows:
                cnt = Counter(r[0] for r in fb_rows)
                feedback_counts = dict(cnt)
                reviewed = sum(cnt.values())
                fp_rate = round(cnt.get("false_positive", 0) / max(reviewed, 1), 4)

        pred_dist = dict(Counter(preds))
        dec_dist = dict(Counter(decs))
        unclassified_cnt = dec_dist.get("UNCLASSIFIED_ANOMALY", 0)
        anom_cnt = sum(1 for d in decs if d in ("STRONG_SUSPECTED_ATTACK", "UNCLASSIFIED_ANOMALY"))

        anom_summary = {
            "mean": round(float(anoms.mean()), 2) if anoms.size else 0.0,
            "p50": round(float(np.percentile(anoms, 50)), 2) if anoms.size else 0.0,
            "p95": round(float(np.percentile(anoms, 95)), 2) if anoms.size else 0.0,
            "max": round(float(anoms.max()), 2) if anoms.size else 0.0,
        }

        feature_drift: list[dict[str, Any]] = []
        drifted_features: list[dict[str, Any]] = []
        max_psi = 0.0
        mean_psi = 0.0

        edges_all = getattr(preprocessor, "baseline_edges_", None) or []
        props_all = getattr(preprocessor, "baseline_props_", None) or []
        b_mean = getattr(preprocessor, "feature_mean_", None)
        b_std = getattr(preprocessor, "feature_std_", None)

        if n_obs >= 20 and edges_all and len(names) == len(edges_all):
            psis: list[float] = []
            for j, name in enumerate(names):
                col = rows[:, j]
                col = col[np.isfinite(col)]
                psi = compute_psi_from_edges(edges_all[j], props_all[j], col)
                psis.append(psi)
                z_shift = 0.0
                if b_mean is not None and b_std is not None and col.size > 0:
                    std_j = float(b_std[j])
                    z_shift = round(abs(float(col.mean()) - float(b_mean[j])) / (std_j if std_j > 1e-9 else 1.0), 3)
                lvl = "DRIFT" if psi >= 0.25 else "WARNING" if psi >= 0.10 else "STABLE"
                entry = {"feature": name, "psi": psi, "mean_z_shift": z_shift, "status": lvl}
                feature_drift.append(entry)
                if psi >= 0.10:
                    drifted_features.append(entry)
            feature_drift.sort(key=lambda x: x["psi"], reverse=True)
            drifted_features.sort(key=lambda x: x["psi"], reverse=True)
            max_psi = round(float(max(psis)), 5) if psis else 0.0
            mean_psi = round(float(np.mean(psis)), 5) if psis else 0.0

        if n_obs < 20:
            status = "INSUFFICIENT_DATA"
            warnings = [f"Need at least 20 live observed flows for statistical drift analysis (currently {n_obs})."]
        elif max_psi >= 0.25:
            status = "DRIFT_DETECTED"
            warnings = [f"Significant distribution shift detected (max PSI={max_psi:.3f} >= 0.25 across {len(drifted_features)} feature(s))."]
        elif max_psi >= 0.10:
            status = "WARNING"
            warnings = [f"Moderate distribution shift detected (max PSI={max_psi:.3f} in [0.10, 0.25))."]
        else:
            status = "NORMAL"
            warnings = []

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "model_version": model_version,
            "window_flows": n_obs,
            "max_window_capacity": self.max_window,
            "status": status,
            "max_psi": max_psi,
            "mean_psi": mean_psi,
            "anomaly_rate": round(anom_cnt / max(n_obs, 1), 4),
            "unclassified_anomaly_rate": round(unclassified_cnt / max(n_obs, 1), 4),
            "missing_invalid_rate": round(inv_tot / cell_tot, 6),
            "out_of_range_rate": round(oor_tot / cell_tot, 6),
            "analyst_false_positive_rate": fp_rate,
            "feedback_counts": feedback_counts,
            "anomaly_score_distribution": anom_summary,
            "prediction_distribution": pred_dist,
            "decision_distribution": dec_dist,
            "top_drifted_features": feature_drift[:15],
            "drifted_count": len(drifted_features),
            "warnings": warnings,
            "auto_retrain_enabled": False,
            "retrain_policy": "Automatic retraining on unverified live traffic is DISABLED. Analyst-reviewed labelled data is required for model updates.",
        }

    def persist_snapshot(self, db: Session, preprocessor: Any, model_version: str | None = None) -> ModelDriftSnapshot:
        rep = self.report(preprocessor=preprocessor, model_version=model_version, db=db)
        snap = ModelDriftSnapshot(
            model_version=model_version,
            window_flows=rep["window_flows"],
            max_psi=rep["max_psi"],
            mean_psi=rep["mean_psi"],
            drifted_features=rep["top_drifted_features"][:10],
            anomaly_rate=rep["anomaly_rate"],
            unclassified_rate=rep["unclassified_anomaly_rate"],
            missing_rate=rep["missing_invalid_rate"],
            oor_rate=rep["out_of_range_rate"],
            fp_rate=rep["analyst_false_positive_rate"],
            status=rep["status"],
            details={"warnings": rep["warnings"], "prediction_distribution": rep["prediction_distribution"]},
        )
        db.add(snap)
        db.commit()
        return snap


drift_monitor = DriftMonitor()
