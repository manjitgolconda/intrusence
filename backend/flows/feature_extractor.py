"""
Feature extraction — converts a FlowRecord into the exact ordered feature vector
defined by backend/flows/feature_schema.py.

Every value is computed from measured packet metadata. No random or placeholder
values are produced; any feature that cannot be computed is a schema error.
"""

from __future__ import annotations

import math

from backend.flows.feature_schema import FEATURES
from backend.flows.flow_record import FlowRecord


def _safe_rate(count: float, duration_us: float) -> float:
    # CICFlowMeter divides by duration in seconds; zero-duration flows yield 0 here
    # (CIC-IDS2017 contains Infinity/NaN for these, which the preprocessor maps to 0).
    return count / (duration_us / 1e6) if duration_us > 0 else 0.0


def extract_features(flow: FlowRecord) -> dict[str, float]:
    duration_us = flow.duration_s * 1e6
    total_pkts = flow.total_packets
    total_payload = flow.fwd_len.total + flow.bwd_len.total
    fl = flow.flag_counts

    f: dict[str, float] = {
        "Destination Port": float(flow.dst_port),
        "Flow Duration": duration_us,
        "Total Fwd Packets": float(flow.fwd_pkts),
        "Total Backward Packets": float(flow.bwd_pkts),
        "Total Length of Fwd Packets": flow.fwd_len.total,
        "Total Length of Bwd Packets": flow.bwd_len.total,
        "Fwd Packet Length Max": flow.fwd_len.max if flow.fwd_len.n else 0.0,
        "Fwd Packet Length Min": flow.fwd_len.min if flow.fwd_len.n else 0.0,
        "Fwd Packet Length Mean": flow.fwd_len.mean,
        "Fwd Packet Length Std": flow.fwd_len.std,
        "Bwd Packet Length Max": flow.bwd_len.max if flow.bwd_len.n else 0.0,
        "Bwd Packet Length Min": flow.bwd_len.min if flow.bwd_len.n else 0.0,
        "Bwd Packet Length Mean": flow.bwd_len.mean,
        "Bwd Packet Length Std": flow.bwd_len.std,
        "Flow Bytes/s": _safe_rate(total_payload, duration_us),
        "Flow Packets/s": _safe_rate(total_pkts, duration_us),
        "Flow IAT Mean": flow.flow_iat.mean,
        "Flow IAT Std": flow.flow_iat.std,
        "Flow IAT Max": flow.flow_iat.max if flow.flow_iat.n else 0.0,
        "Flow IAT Min": flow.flow_iat.min if flow.flow_iat.n else 0.0,
        "Fwd IAT Total": flow.fwd_iat.total,
        "Fwd IAT Mean": flow.fwd_iat.mean,
        "Fwd IAT Std": flow.fwd_iat.std,
        "Fwd IAT Max": flow.fwd_iat.max if flow.fwd_iat.n else 0.0,
        "Fwd IAT Min": flow.fwd_iat.min if flow.fwd_iat.n else 0.0,
        "Bwd IAT Total": flow.bwd_iat.total,
        "Bwd IAT Mean": flow.bwd_iat.mean,
        "Bwd IAT Std": flow.bwd_iat.std,
        "Bwd IAT Max": flow.bwd_iat.max if flow.bwd_iat.n else 0.0,
        "Bwd IAT Min": flow.bwd_iat.min if flow.bwd_iat.n else 0.0,
        # CICFlowMeter copies TCP SYN presence into "Fwd PSH Flags" (verified 100.0000%
        # exact equality with "SYN Flag Count" across 100,000 CIC-IDS2017 validation rows).
        # Match training semantics for deployed v3.0-cicids2017 without retraining.
        "Fwd PSH Flags": 1.0 if fl["S"] > 0 else 0.0,
        "Fwd URG Flags": 1.0 if flow.fwd_urg > 0 else 0.0,
        "Fwd Header Length": float(flow.fwd_header_bytes),
        "Bwd Header Length": float(flow.bwd_header_bytes),
        "Fwd Packets/s": _safe_rate(flow.fwd_pkts, duration_us),
        "Bwd Packets/s": _safe_rate(flow.bwd_pkts, duration_us),
        "Min Packet Length": flow.all_len.min if flow.all_len.n else 0.0,
        "Max Packet Length": flow.all_len.max if flow.all_len.n else 0.0,
        "Packet Length Mean": flow.all_len.mean,
        "Packet Length Std": flow.all_len.std,
        "Packet Length Variance": flow.all_len.variance,
        # CIC-IDS2017 records all TCP flag columns as binary {0, 1} presence indicators
        "FIN Flag Count": 1.0 if fl["F"] > 0 else 0.0,
        "SYN Flag Count": 1.0 if fl["S"] > 0 else 0.0,
        "RST Flag Count": 1.0 if fl["R"] > 0 else 0.0,
        "PSH Flag Count": 1.0 if fl["P"] > 0 else 0.0,
        "ACK Flag Count": 1.0 if fl["A"] > 0 else 0.0,
        "URG Flag Count": 1.0 if fl["U"] > 0 else 0.0,
        "CWE Flag Count": 1.0 if fl["C"] > 0 else 0.0,
        "ECE Flag Count": 1.0 if fl["E"] > 0 else 0.0,
        # CIC-IDS2017 stores Down/Up Ratio as integer floor division (bwd // fwd)
        "Down/Up Ratio": float(flow.bwd_pkts // flow.fwd_pkts) if flow.fwd_pkts else 0.0,
        "Average Packet Size": (total_payload / total_pkts) if total_pkts else 0.0,
        "Avg Fwd Segment Size": flow.fwd_len.mean,
        "Avg Bwd Segment Size": flow.bwd_len.mean,
        "Init_Win_bytes_forward": float(flow.init_win_fwd),
        "Init_Win_bytes_backward": float(flow.init_win_bwd),
        "act_data_pkt_fwd": float(flow.act_data_pkt_fwd),
        "min_seg_size_forward": float(max(flow.min_seg_size_fwd, 0)),
        "Active Mean": flow.active.mean,
        "Active Std": flow.active.std,
        "Active Max": flow.active.max if flow.active.n else 0.0,
        "Active Min": flow.active.min if flow.active.n else 0.0,
        "Idle Mean": flow.idle.mean,
        "Idle Std": flow.idle.std,
        "Idle Max": flow.idle.max if flow.idle.n else 0.0,
        "Idle Min": flow.idle.min if flow.idle.n else 0.0,
    }

    # Guarantee schema completeness and finiteness (defensive; should never trigger)
    missing = [k for k in FEATURES if k not in f]
    if missing:
        raise KeyError(f"Feature extractor is missing schema features: {missing}")
    for k, v in f.items():
        if not math.isfinite(v):
            f[k] = 0.0
    return f


def feature_vector(flow: FlowRecord) -> list[float]:
    feats = extract_features(flow)
    return [feats[name] for name in FEATURES]
