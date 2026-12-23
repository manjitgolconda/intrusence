"""
Configurable System Performance Benchmark Harness (Phase 16.3).

Supports duration presets: 5m, 15m, 30m, 1h, 6h (plus --duration-seconds N for quick runs).
Measures genuine live capture / pipeline metrics, CPU/RAM usage & growth,
P50/P95/P99 inference latency, queue depth, dropped packets, and SQLite DB growth.

Usage:
    python -m backend.scripts.run_benchmark --preset 5m --interface "Ethernet 3"
    python -m backend.scripts.run_benchmark --duration-seconds 30 --interface "Ethernet 3"
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import psutil

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

PRESETS = {"5m": 300, "15m": 900, "30m": 1800, "1h": 3600, "6h": 21600}
OUT_DIR = ROOT_DIR / "reports" / "benchmarks"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run configurable Intrusence system performance benchmark.")
    parser.add_argument("--preset", choices=list(PRESETS.keys()), default=None)
    parser.add_argument("--duration-seconds", type=int, default=30)
    parser.add_argument("--interface", type=str, default="Ethernet 3")
    args = parser.parse_args()

    duration_s = PRESETS[args.preset] if args.preset else max(5, args.duration_seconds)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    from dotenv import load_dotenv
    load_dotenv(ROOT_DIR / ".env")
    from backend.config.settings import get_settings
    from backend.db import session as db_session
    from backend.ml.model_manager import model_manager
    from backend.capture.capture_manager import capture_manager
    from backend.services.health_service import get_db_size_mb

    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)
    model_manager.load()

    proc = psutil.Process()
    psutil.cpu_percent(interval=None)
    db_start_mb = get_db_size_mb()
    ram_start_mb = proc.memory_info().rss / (1024 * 1024)

    res = capture_manager.start(iface_name=args.interface, started_by="benchmark")
    live_capture_active = bool(res.get("success"))
    capture_msg = res.get("message", "")

    cpu_samples = []
    ram_samples = []
    queue_samples = []
    t0 = time.perf_counter()

    while time.perf_counter() - t0 < duration_s:
        time.sleep(1.0)
        cpu_samples.append(psutil.cpu_percent(interval=None))
        ram_samples.append(proc.memory_info().rss / (1024 * 1024))
        queue_samples.append(capture_manager.worker.queue_depth)

    elapsed_s = round(time.perf_counter() - t0, 2)
    if live_capture_active:
        capture_manager.stop()

    live = capture_manager.get_live_stats()
    pct = model_manager.latency_percentiles()
    db_end_mb = get_db_size_mb()
    ram_end_mb = proc.memory_info().rss / (1024 * 1024)

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "requested_duration_seconds": duration_s,
        "executed_duration_seconds": elapsed_s,
        "available_presets": PRESETS,
        "interface": args.interface,
        "live_capture_active": live_capture_active,
        "capture_note": capture_msg,
        "model_version": model_manager.metadata.get("model_version"),
        "model_load_ms": model_manager.model_load_ms,
        "summary": {
            "total_packets": live["filter_stats"]["captured"],
            "processed_packets": live["filter_stats"]["processed"],
            "dropped_packets": live["filter_stats"]["dropped"],
            "completed_flows": live["completed_flows"],
            "analyzed_flows": live["normal_flows"] + live["suspicious_flows"],
            "invalid_flows": live["unavailable_flows"],
            "avg_cpu_pct": round(float(np.mean(cpu_samples)) if cpu_samples else 0.0, 2),
            "peak_cpu_pct": round(float(np.max(cpu_samples)) if cpu_samples else 0.0, 2),
            "avg_ram_mb": round(float(np.mean(ram_samples)) if ram_samples else 0.0, 1),
            "peak_ram_mb": round(float(np.max(ram_samples)) if ram_samples else 0.0, 1),
            "ram_growth_mb": round(ram_end_mb - ram_start_mb, 2),
            "p50_inference_ms": pct["p50_ms"],
            "p95_inference_ms": pct["p95_ms"],
            "p99_inference_ms": pct["p99_ms"],
            "db_start_mb": db_start_mb,
            "db_end_mb": db_end_mb,
            "db_growth_mb": round(db_end_mb - db_start_mb, 3),
            "max_queue_depth": int(max(queue_samples)) if queue_samples else 0,
        },
    }

    (OUT_DIR / "benchmark_results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    md = f"""# Intrusence System Health & Benchmark Report (Phase 16.3)

**Generated**: {result['generated_at']}  
**Executed Duration**: `{elapsed_s}s` (configured presets available: `5m`, `15m`, `30m`, `1h`, `6h` — **only the executed duration above is claimed**)  
**Interface**: `{args.interface}` (capture active: `{live_capture_active}`)  
**Active Model**: `{result['model_version']}` (load time: `{result['model_load_ms']} ms`)

## Measured Results
| Metric | Value |
|---|---:|
{chr(10).join(f"| `{k}` | `{v}` |" for k, v in result['summary'].items())}
"""
    (OUT_DIR / "system_health_report.md").write_text(md, encoding="utf-8")
    print(f"Benchmark complete ({elapsed_s}s) | packets={result['summary']['processed_packets']} dropped={result['summary']['dropped_packets']} flows={result['summary']['completed_flows']} peak_ram={result['summary']['peak_ram_mb']}MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
