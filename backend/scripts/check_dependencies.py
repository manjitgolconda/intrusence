"""
Dependency & Readiness Checker for Intrusence.

Checks Python, Node.js, Npcap/Libpcap, Python packages, frontend packages,
database connectivity, network interfaces, and model artifact compatibility.

Usage:
    python -m backend.scripts.check_dependencies
"""

from __future__ import annotations

import importlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def main() -> int:
    print("=" * 60)
    print("  Intrusence — Dependency & Readiness Check")
    print("=" * 60)
    failures = 0

    # 1. Python
    print(f"[OK] Python {sys.version.split()[0]}")

    # 2. Node.js
    node_bin = shutil.which("node")
    if node_bin:
        ver = subprocess.check_output([node_bin, "--version"], text=True).strip()
        print(f"[OK] Node.js {ver}")
    else:
        print("[FAIL] Node.js not found on PATH")
        failures += 1

    # 3. Python packages
    for pkg in ("fastapi", "uvicorn", "sqlalchemy", "pydantic", "sklearn", "pandas", "numpy", "joblib", "scapy", "psutil", "reportlab", "websockets"):
        try:
            mod = importlib.import_module(pkg)
            print(f"[OK] {pkg} ({getattr(mod, '__version__', 'installed')})")
        except Exception as exc:
            print(f"[FAIL] {pkg}: {exc}")
            failures += 1

    # 4. Frontend node_modules
    if (ROOT_DIR / "frontend" / "node_modules").exists():
        print("[OK] frontend/node_modules present")
    else:
        print("[WARN] frontend/node_modules missing (run: cd frontend && npm install)")

    # 5. Capture environment & interfaces
    try:
        from backend.capture.interface_manager import check_capture_environment, list_interfaces
        env = check_capture_environment()
        tag = "OK" if env["capture_driver_available"] else "WARN"
        print(f"[{tag}] Capture driver: {env['driver_detail']}")
        ifaces = list_interfaces()
        up_count = sum(1 for i in ifaces if i["is_up"] and i["capture_supported"])
        print(f"[OK] Interfaces detected: {len(ifaces)} total, {up_count} UP & capture-capable")
    except Exception as exc:
        print(f"[FAIL] Interface check error: {exc}")
        failures += 1

    # 6. .env & Database
    if (ROOT_DIR / ".env").exists():
        try:
            from dotenv import load_dotenv
            load_dotenv(ROOT_DIR / ".env")
            from backend.config.settings import get_settings
            from backend.db import session as db_session
            s = get_settings()
            db_session.init_db(s.DATABASE_URL)
            print(f"[OK] Database ready ({s.DATABASE_URL})")
        except Exception as exc:
            print(f"[FAIL] Database/config check: {exc}")
            failures += 1
    else:
        print("[WARN] .env missing (copy .env.example to .env and set SECRET_KEY)")

    # 7. Models
    try:
        from backend.ml.model_manager import ModelManager
        mm = ModelManager()
        if mm.load():
            st = mm.status()
            print(f"[OK] Models loaded: {st['model_version']} ({st['dataset_type']}, {st['n_features']} features)")
            if st["dataset_warning"]:
                print(f"[WARN] {st['dataset_warning']}")
        else:
            print(f"[WARN] Models unavailable: {mm.load_error}")
    except Exception as exc:
        print(f"[FAIL] Model check error: {exc}")
        failures += 1

    print("=" * 60)
    print("Result:", "READY" if failures == 0 else f"{failures} failure(s) found")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
