"""
Validate saved ML model artifacts, feature schema compatibility, and live inference latency.

Usage:
    python -m backend.scripts.validate_models
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.flows.feature_extractor import extract_features
from backend.flows.flow_record import FlowRecord, PacketMeta
from backend.ml.model_manager import ModelManager


def main() -> int:
    mm = ModelManager()
    ok = mm.load()
    status = mm.status()

    print("=== Intrusence Model Validation ===")
    print("Loaded:", ok)
    print("Artifacts:", status["files"])
    if not ok:
        print("ERROR:", status["error"])
        return 1

    print("Model version:", status["model_version"])
    print("Dataset type:", status["dataset_type"])
    if status["dataset_warning"]:
        print("WARNING:", status["dataset_warning"])
    print("Schema:", status["schema_version"], "hash=" + str(status["schema_hash"]), f"({status['n_features']} features)")

    # Build a real FlowRecord and test live extractor -> preprocessor -> IF + RF
    flow = FlowRecord(
        flow_id="validate01", src_ip="192.168.1.50", dst_ip="10.0.0.5",
        src_port=54321, dst_port=443, protocol="TCP", proto_num=6,
        start_ts=1700000000.0, last_ts=1700000000.0,
    )
    flow.add_packet(PacketMeta(1700000000.0, "192.168.1.50", "10.0.0.5", 54321, 443, "TCP", 6, 4, 60, 0, 20, "S", 64240), True, 5_000_000.0)
    flow.add_packet(PacketMeta(1700000000.01, "10.0.0.5", "192.168.1.50", 443, 54321, "TCP", 6, 4, 60, 0, 20, "SA", 65535), False, 5_000_000.0)
    flow.add_packet(PacketMeta(1700000000.02, "192.168.1.50", "10.0.0.5", 54321, 443, "TCP", 6, 4, 240, 180, 20, "PA", 64240), True, 5_000_000.0)

    feats = extract_features(flow)
    t0 = time.perf_counter()
    res = mm.predict_batch([feats] * 32, include_explanations=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Batch-32 inference OK: {dt_ms:.2f} ms total ({dt_ms/32:.3f} ms/flow) | decision={res[0]['decision']} | anomaly={res[0]['anomaly_score']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
