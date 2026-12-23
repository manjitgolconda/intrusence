"""
Live Network & PCAP Verification Script (Phase 16.2).

Tests interface discovery, start -> observe -> pause -> resume -> stop -> restart -> stop
on an authorised local network interface (default: Ethernet 3) AND verifies Mode 2
PCAP analysis with the validated v3.0-cicids2017 model.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

OUT_PATH = ROOT_DIR / "reports" / "benchmarks" / "live_verification.json"


def main() -> int:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    from dotenv import load_dotenv
    load_dotenv(ROOT_DIR / ".env")
    from backend.capture.capture_manager import capture_manager
    from backend.capture.interface_manager import check_capture_environment, list_interfaces
    from backend.config.settings import get_settings
    from backend.db import session as db_session
    from backend.ml.model_manager import model_manager
    from backend.services.pcap_service import analyze_pcap_file

    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)
    loaded = model_manager.load()

    env = check_capture_environment()
    ifaces = list_interfaces()
    target = "Ethernet 3"
    if not any(i["name"] == target for i in ifaces):
        up_ifaces = [i["name"] for i in ifaces if i["is_up"] and i["capture_supported"]]
        target = up_ifaces[0] if up_ifaces else ""

    lifecycle = {}
    if target:
        lifecycle["start"] = capture_manager.start(iface_name=target, started_by="live_verifier")
        if lifecycle["start"].get("success"):
            time.sleep(5.0)
            lifecycle["pause"] = capture_manager.pause()
            time.sleep(1.0)
            lifecycle["resume"] = capture_manager.resume()
            time.sleep(4.0)
            live_mid = capture_manager.get_live_stats()
            lifecycle["stop_1"] = capture_manager.stop()
            lifecycle["restart"] = capture_manager.start(iface_name=target, started_by="live_verifier")
            time.sleep(2.0)
            lifecycle["stop_2"] = capture_manager.stop()
            lifecycle["captured_stats"] = live_mid
        else:
            lifecycle["captured_stats"] = None

    # Mode 2 PCAP verification (synthetic authorised test capture)
    pcap_result = None
    try:
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.utils import wrpcap
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            pcap_p = Path(tmp.name)
        pkts = []
        base_t = time.time() - 5.0
        for i in range(6):
            p = Ether() / IP(src="192.168.1.50", dst="10.0.0.5") / TCP(sport=51234, dport=443, flags="PA") / (b"X" * 80)
            p.time = base_t + i * 0.1
            pkts.append(p)
        wrpcap(str(pcap_p), pkts)
        db = db_session.SessionLocal()
        try:
            pcap_result = analyze_pcap_file(pcap_p, db=db, started_by="live_verifier")
        finally:
            db.close()
            pcap_p.unlink(missing_ok=True)
    except Exception as exc:
        pcap_result = {"error": str(exc)}

    out = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "environment": env,
        "selected_interface": target,
        "models_loaded": loaded,
        "model_version": model_manager.metadata.get("model_version"),
        "live_eligible": model_manager.is_live_eligible()[0],
        "lifecycle": lifecycle,
        "pcap_verification": pcap_result,
    }
    OUT_PATH.write_text(json.dumps(out, indent=2), encoding="utf-8")
    cs = lifecycle.get("captured_stats") or {}
    print(f"Live verification saved -> {OUT_PATH}")
    print(f"  interface={target} start_ok={lifecycle.get('start',{}).get('success')} packets={cs.get('filter_stats',{}).get('processed')} dropped={cs.get('filter_stats',{}).get('dropped')} flows={cs.get('completed_flows')} pcap_flows={pcap_result.get('flows_reconstructed') if isinstance(pcap_result, dict) else None}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
