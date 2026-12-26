"""
Versioned feature schema shared by model training, PCAP analysis and live inference.

Only features that the live extractor (backend/flows/feature_extractor.py) computes
exactly are included. CIC-IDS2017 columns that cannot be reproduced reliably from
packet metadata are listed in EXCLUDED_FEATURES with the reason, and are NEVER
zero-filled at inference time.

Units follow CICFlowMeter conventions:
  * durations / inter-arrival times  -> microseconds
  * lengths                          -> bytes of transport payload (segment size)
  * header lengths                   -> bytes of transport-layer header (TCP incl. options, UDP = 8, ICMP = 8)
  * rates                            -> per second
  * direction                        -> "forward" = direction of the first packet seen in the flow
"""

from __future__ import annotations

import hashlib
import json

SCHEMA_VERSION = "3.0.0"

FEATURES: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

EXCLUDED_FEATURES: dict[str, str] = {
    "Bwd PSH Flags": "Verified constant zero-variance (always 0) across all 2,830,743 CIC-IDS2017 records.",
    "Bwd URG Flags": "Verified constant zero-variance (always 0) across all 2,830,743 CIC-IDS2017 records.",
    "Fwd Header Length.1": "Exact duplicate of 'Fwd Header Length' in CIC-IDS2017 (CICFlowMeter bug); redundant.",
    "Fwd Avg Bytes/Bulk": "Bulk-transfer state machine of CICFlowMeter is undocumented and constant/zero in most CIC-IDS2017 rows.",
    "Fwd Avg Packets/Bulk": "See 'Fwd Avg Bytes/Bulk'.",
    "Fwd Avg Bulk Rate": "See 'Fwd Avg Bytes/Bulk'.",
    "Bwd Avg Bytes/Bulk": "See 'Fwd Avg Bytes/Bulk'.",
    "Bwd Avg Packets/Bulk": "See 'Fwd Avg Bytes/Bulk'.",
    "Bwd Avg Bulk Rate": "See 'Fwd Avg Bytes/Bulk'.",
    "Subflow Fwd Packets": "CICFlowMeter subflow segmentation is not reproducible from its documentation.",
    "Subflow Fwd Bytes": "See 'Subflow Fwd Packets'.",
    "Subflow Bwd Packets": "See 'Subflow Fwd Packets'.",
    "Subflow Bwd Bytes": "See 'Subflow Fwd Packets'.",
}

# Default timeouts (CICFlowMeter defaults: flow timeout 120 s, activity timeout 5 s)
DEFAULT_FLOW_IDLE_TIMEOUT_S = 120.0
DEFAULT_FLOW_MAX_DURATION_S = 120.0
DEFAULT_ACTIVITY_TIMEOUT_US = 5_000_000.0


def schema_hash(features: list[str] | None = None) -> str:
    """Stable hash of feature names + order; used to reject incompatible model artifacts."""
    payload = json.dumps({"version": SCHEMA_VERSION, "features": features or FEATURES})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def schema_document() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_hash": schema_hash(),
        "n_features": len(FEATURES),
        "features": FEATURES,
        "excluded_features": EXCLUDED_FEATURES,
        "units": {
            "time": "microseconds",
            "length": "transport payload bytes",
            "header_length": "transport header bytes",
            "rates": "per second",
            "direction": "forward = first packet's direction",
        },
        "timeouts": {
            "flow_idle_timeout_s": DEFAULT_FLOW_IDLE_TIMEOUT_S,
            "flow_max_duration_s": DEFAULT_FLOW_MAX_DURATION_S,
            "activity_timeout_us": DEFAULT_ACTIVITY_TIMEOUT_US,
        },
    }


class FeatureSchemaError(ValueError):
    """Raised when a feature vector or model artifact does not match the schema."""


def validate_feature_dict(features: dict, required: list[str] | None = None) -> list[str]:
    """Return list of missing feature names (empty list = valid)."""
    required = required or FEATURES
    return [f for f in required if f not in features]
