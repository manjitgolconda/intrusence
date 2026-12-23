"""
Explainable ML Module (Phase 14.2).

Two genuine, mathematically grounded attribution methods:
  1. Fast inline local attribution (`explain_prediction`): |z-score| * RF global importance
     with observed feature values and baseline mean/std comparisons.
  2. Deep on-demand attribution (`explain_rf_tree_path`): uses shap.TreeExplainer if
     installed, otherwise computes exact Saabas / decision-path parent-to-child probability
     delta decomposition averaged across all fitted RandomForestClassifier trees!

Explicitly distinguishes model attribution from confirmed causal root cause.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from backend.flows.feature_schema import FEATURES

ATTRIBUTION_DISCLAIMER = (
    "Model feature attributions explain classifier behavior relative to training data; "
    "they are NOT proof of a confirmed attack root cause."
)

FEATURE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "Flow Packets/s": ("Packet rate is unusually high", "Packet rate is unusually low"),
    "Flow Bytes/s": ("Traffic throughput exceeds baseline", "Traffic throughput is below baseline"),
    "Fwd Packets/s": ("Forward packet rate is elevated", "Forward packet rate is low"),
    "Bwd Packets/s": ("Backward packet rate is elevated", "Backward packet rate is low"),
    "Total Fwd Packets": ("High forward packet count observed", "Very few forward packets observed"),
    "Total Backward Packets": ("High backward packet count observed", "Few or no response packets observed"),
    "Down/Up Ratio": ("Forward/backward packet ratio is imbalanced", "Traffic is strongly one-directional"),
    "SYN Flag Count": ("SYN flag present in flow", "No SYN flag observed"),
    "FIN Flag Count": ("FIN flag present in flow", "No FIN flag observed"),
    "RST Flag Count": ("RST flag present in flow", "No RST flag observed"),
    "PSH Flag Count": ("PSH flag present in flow", "No PSH flag observed"),
    "ACK Flag Count": ("ACK flag present in flow", "No ACK flag observed"),
    "Flow Duration": ("Flow duration is unusually long", "Flow duration is unusually short"),
    "Destination Port": ("Targeted destination port stands out from baseline", "Low-numbered destination port targeted"),
    "Total Length of Fwd Packets": ("Forward payload volume exceeds baseline", "Minimal forward payload volume"),
    "Total Length of Bwd Packets": ("Backward payload volume exceeds baseline", "Minimal backward payload volume"),
    "Average Packet Size": ("Average packet size deviates above baseline", "Average packet size is unusually small"),
    "Flow IAT Mean": ("Inter-arrival time between packets is unusually long", "Packets arrived in rapid bursts"),
    "Init_Win_bytes_forward": ("Initial forward TCP window size is unusual", "Small or missing forward TCP window"),
    "Init_Win_bytes_backward": ("Initial backward TCP window size is unusual", "Small or missing backward TCP window"),
}


def _describe(name: str, z_val: float) -> str:
    if name in FEATURE_DESCRIPTIONS:
        high_msg, low_msg = FEATURE_DESCRIPTIONS[name]
        return high_msg if z_val >= 0 else low_msg
    return f"{name} is {abs(z_val):.1f} std {'above' if z_val >= 0 else 'below'} training baseline"


def explain_prediction(
    raw_features: dict[str, float],
    scaled_row: np.ndarray,
    rf_importances: np.ndarray | None,
    feature_names: list[str] | None = None,
    baseline_mean: np.ndarray | None = None,
    baseline_std: np.ndarray | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    """Fast inline attribution using |training z-score| * RF global importance."""
    names = feature_names or FEATURES
    z = np.asarray(scaled_row, dtype=np.float64).reshape(-1)
    if len(z) != len(names):
        return {"top_features": [], "summary": [], "method": "local_zscore_x_rf_importance", "disclaimer": ATTRIBUTION_DISCLAIMER}

    if rf_importances is not None and len(rf_importances) == len(names):
        weights = np.asarray(rf_importances, dtype=np.float64)
        scores = np.abs(z) * (weights + 1e-3)
    else:
        scores = np.abs(z)

    top_idx = np.argsort(scores)[::-1][:top_k]
    top_features: list[dict[str, Any]] = []
    summary: list[str] = []

    for idx in top_idx:
        j = int(idx)
        name = names[j]
        z_val = float(z[j])
        measured = float(raw_features.get(name, 0.0))
        imp = float(rf_importances[j]) if rf_importances is not None and len(rf_importances) == len(names) else None
        b_mean = round(float(baseline_mean[j]), 4) if baseline_mean is not None and j < len(baseline_mean) else None
        b_std = round(float(baseline_std[j]), 4) if baseline_std is not None and j < len(baseline_std) else None

        direction = "above_baseline" if z_val >= 0 else "below_baseline"
        reason = _describe(name, z_val)

        top_features.append({
            "feature": name,
            "measured_value": round(measured, 4),
            "baseline_mean": b_mean,
            "baseline_std": b_std,
            "z_score": round(z_val, 3),
            "model_importance": round(imp, 5) if imp is not None else None,
            "attribution": round(float(scores[j]), 4),
            "direction": direction,
            "reason": reason,
        })
        if abs(z_val) >= 0.75:
            summary.append(f"{reason} ({name}={measured:.2f}, z={z_val:+.2f}).")

    if not summary and top_features:
        f0 = top_features[0]
        summary.append(f"Primary measured driver: {f0['feature']}={f0['measured_value']} (z={f0['z_score']:+.2f}).")

    return {
        "method": "local_zscore_x_rf_importance",
        "top_features": top_features,
        "summary": summary,
        "disclaimer": ATTRIBUTION_DISCLAIMER,
    }


def explain_rf_tree_path(
    rf: Any,
    x_scaled_row: np.ndarray,
    predicted_class_idx: int,
    feature_names: list[str],
    raw_features: dict[str, float],
    baseline_mean: np.ndarray | None = None,
    baseline_std: np.ndarray | None = None,
    anomaly_score: float | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    """
    Exact tree-path contribution decomposition for a single prediction.
    Uses shap.TreeExplainer if available; otherwise computes exact Saabas
    decision-path probability deltas averaged across rf.estimators_.
    """
    x_row = np.asarray(x_scaled_row, dtype=np.float32).reshape(1, -1)
    n_feat = len(feature_names)
    contribs: np.ndarray | None = None
    method = "rf_exact_tree_path_saabas"
    base_value = 0.0

    # Try SHAP TreeExplainer when installed
    try:
        import shap  # type: ignore
        explainer = shap.TreeExplainer(rf)
        sv = explainer.shap_values(x_row)
        if isinstance(sv, list):
            contribs = np.asarray(sv[predicted_class_idx][0], dtype=np.float64)
            bv = explainer.expected_value
            base_value = float(bv[predicted_class_idx]) if hasattr(bv, "__len__") else float(bv)
        else:
            arr = np.asarray(sv, dtype=np.float64)
            if arr.ndim == 3:
                contribs = arr[0, :, predicted_class_idx]
            else:
                contribs = arr[0]
            bv = explainer.expected_value
            base_value = float(bv[predicted_class_idx]) if hasattr(bv, "__len__") else float(bv)
        method = "shap_tree_explainer"
    except Exception:
        # Exact Saabas tree-path decomposition over all RandomForest estimators
        contribs = np.zeros(n_feat, dtype=np.float64)
        estimators = getattr(rf, "estimators_", [])
        n_trees = max(len(estimators), 1)
        x_flat = x_row[0]
        base_sum = 0.0
        for est in estimators:
            tree = est.tree_
            node_vals = tree.value  # shape (n_nodes, 1, n_classes)
            # Compute class probability at each node along the decision path
            node_id = 0
            root_vec = node_vals[0, 0]
            root_tot = float(root_vec.sum()) or 1.0
            prev_p = float(root_vec[predicted_class_idx]) / root_tot
            base_sum += prev_p
            while tree.children_left[node_id] != tree.children_right[node_id]:
                feat_idx = int(tree.feature[node_id])
                thresh = float(tree.threshold[node_id])
                if x_flat[feat_idx] <= thresh:
                    next_node = int(tree.children_left[node_id])
                else:
                    next_node = int(tree.children_right[node_id])
                nxt_vec = node_vals[next_node, 0]
                nxt_tot = float(nxt_vec.sum()) or 1.0
                nxt_p = float(nxt_vec[predicted_class_idx]) / nxt_tot
                if 0 <= feat_idx < n_feat:
                    contribs[feat_idx] += (nxt_p - prev_p)
                prev_p = nxt_p
                node_id = next_node
        contribs /= n_trees
        base_value = base_sum / n_trees

    assert contribs is not None
    rf_imp = getattr(rf, "feature_importances_", None)
    order = np.argsort(np.abs(contribs))[::-1][:top_k]

    top_features: list[dict[str, Any]] = []
    summary: list[str] = []
    for idx in order:
        j = int(idx)
        name = feature_names[j]
        c_val = float(contribs[j])
        z_val = float(x_row[0, j])
        measured = float(raw_features.get(name, 0.0))
        b_mean = round(float(baseline_mean[j]), 4) if baseline_mean is not None and j < len(baseline_mean) else None
        b_std = round(float(baseline_std[j]), 4) if baseline_std is not None and j < len(baseline_std) else None
        imp = round(float(rf_imp[j]), 5) if rf_imp is not None and j < len(rf_imp) else None
        effect = "increases_class_prob" if c_val >= 0 else "decreases_class_prob"
        top_features.append({
            "feature": name,
            "contribution": round(c_val, 5),
            "measured_value": round(measured, 4),
            "baseline_mean": b_mean,
            "baseline_std": b_std,
            "z_score": round(z_val, 3),
            "model_importance": imp,
            "direction": effect,
            "reason": _describe(name, z_val),
        })
        sign = "+" if c_val >= 0 else ""
        summary.append(f"{name}={measured:.2f} shifted class probability by {sign}{c_val:.4f} (z={z_val:+.2f}).")

    global_top = []
    if rf_imp is not None and len(rf_imp) == n_feat:
        g_idx = np.argsort(rf_imp)[::-1][:10]
        global_top = [{"feature": feature_names[int(k)], "importance": round(float(rf_imp[int(k)]), 5)} for k in g_idx]

    anomaly_evidence = None
    if anomaly_score is not None:
        level = "HIGH" if anomaly_score >= 95 else "ELEVATED" if anomaly_score >= 70 else "NORMAL"
        anomaly_evidence = {
            "anomaly_score_0_100": round(float(anomaly_score), 2),
            "level": level,
            "note": "Normalized deviation from benign Isolation Forest baseline (NOT an attack probability).",
        }

    return {
        "method": method,
        "base_probability": round(base_value, 5),
        "predicted_probability_approx": round(float(base_value + contribs.sum()), 5),
        "top_features": top_features,
        "global_top_features": global_top,
        "anomaly_evidence": anomaly_evidence,
        "summary": summary,
        "disclaimer": ATTRIBUTION_DISCLAIMER,
    }
