"""
System Info, Health Telemetry, and Retention Router.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import text

from backend.capture.interface_manager import check_capture_environment
from backend.config.settings import get_settings
from backend.db.session import get_db
from backend.db.models import MLModel, TrafficEvent, Alert, User, Incident
from backend.ml.model_manager import ATTACK_SEVERITY_MAP, model_manager
from backend.services.health_service import apply_retention_policy, collect_system_health
from backend.services.risk_engine import DEFAULT_WEIGHTS, SEVERITY_BANDS
from backend.utils.datetime_utils import (
    DEFAULT_DISPLAY_TIMEZONE,
    SERVER_STARTUP_UTC,
    serialize_utc,
    utc_now,
)
from backend.utils.security import get_current_user, record_audit_log, require_admin

router = APIRouter(prefix="/api/system", tags=["System"])


@router.get("/info")
def get_system_info(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Return live database, capture driver, ML model, and risk-engine metadata."""
    settings = get_settings()

    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    db_type = "PostgreSQL" if settings.DATABASE_URL.startswith("postgres") else "SQLite"
    db_label = settings.DATABASE_URL.split("/")[-1] if db_type == "SQLite" else "PostgreSQL database"
    active_models = db.query(MLModel).filter(MLModel.is_active == True).all()  # noqa: E712
    ml_st = model_manager.status()

    return {
        "service": "Intrusence",
        "version": "2.0.0",
        "database": {
            "engine": db_type,
            "name": db_label,
            "connected": db_ok,
        },
        "capture_environment": check_capture_environment(),
        "counts": {
            "events": db.query(TrafficEvent).count(),
            "alerts": db.query(Alert).count(),
            "incidents": db.query(Incident).count(),
            "users": db.query(User).count(),
        },
        "models": {
            "loaded": ml_st["loaded"],
            "model_version": ml_st["model_version"],
            "dataset_type": ml_st["dataset_type"],
            "dataset_warning": ml_st["dataset_warning"],
            "schema_version": ml_st["schema_version"],
            "n_features": ml_st["n_features"],
            "active": [
                {
                    "name": m.name,
                    "version": m.version,
                    "algorithm": m.algorithm,
                    "accuracy": m.accuracy,
                    "precision": m.precision,
                    "recall": m.recall,
                    "f1_score": m.f1_score,
                    "macro_f1": m.macro_f1,
                    "trained_at": serialize_utc(m.trained_at),
                }
                for m in active_models
            ],
        },
        "risk_config": {
            "weights": DEFAULT_WEIGHTS,
            "severity_bands": SEVERITY_BANDS,
            "alert_threshold": settings.ALERT_THRESHOLD,
            "response_mode": settings.RESPONSE_MODE,
            "token_expire_minutes": settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        },
        "dataset_classes": list(ATTACK_SEVERITY_MAP.keys()),
    }


@router.get("/time")
def get_server_time(_=Depends(get_current_user)):
    """Return authoritative backend UTC clock for frontend skew/drift detection."""
    now = utc_now()
    local_tz = datetime.now().astimezone().tzname() or "UTC"
    return {
        "server_utc": serialize_utc(now, include_ms=True),
        "server_epoch_ms": int(now.timestamp() * 1000),
        "default_display_timezone": DEFAULT_DISPLAY_TIMEZONE,
        "server_local_timezone": local_tz,
        "startup_utc": serialize_utc(SERVER_STARTUP_UTC, include_ms=True),
    }


@router.get("/health")
def get_system_health(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Live CPU, RAM, DB size, capture throughput, queue depth, and inference latency."""
    return collect_system_health(db=db, persist=False)


@router.get("/readiness")
def get_system_readiness(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """
    7-point deployment readiness check.
    Note: capture_running=False is an expected idle state and does not fail readiness.
    """
    from backend.capture.capture_manager import capture_manager
    from backend.capture.interface_manager import list_interfaces

    db_ok = True
    db_detail = "Database reachable"
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db_ok = False
        db_detail = f"Database error: {exc}"

    live_ok, live_reason = model_manager.is_live_eligible()
    models_loaded = bool(model_manager.loaded)
    models_compatible = bool(model_manager.loaded and not model_manager.schema_mismatch and live_ok)

    env = check_capture_environment()
    driver_ok = bool(env.get("capture_driver_available") and env.get("scapy_available"))
    ifaces = list_interfaces()
    usable_ifaces = [i for i in ifaces if i.get("capture_supported")]
    iface_ok = len(usable_ifaces) > 0
    capture_state = capture_manager.worker.state
    capture_running = capture_state == "RUNNING"

    checks = [
        {
            "key": "backend_available",
            "label": "Backend Available",
            "ok": True,
            "required": True,
            "detail": "FastAPI service responding normally.",
        },
        {
            "key": "database_available",
            "label": "Database Available",
            "ok": db_ok,
            "required": True,
            "detail": db_detail,
        },
        {
            "key": "models_loaded",
            "label": "ML Models Loaded",
            "ok": models_loaded,
            "required": True,
            "detail": f"Active version: {model_manager.metadata.get('model_version')}" if models_loaded else (model_manager.load_error or "Models not loaded."),
        },
        {
            "key": "models_compatible",
            "label": "Models Live-Compatible",
            "ok": models_compatible,
            "required": True,
            "detail": (
                f"Schema {model_manager.schema_doc.get('schema_version')} ({model_manager.schema_doc.get('n_features')} features) validated."
                if models_compatible
                else (live_reason or "Feature schema mismatch or non-validated model.")
            ),
        },
        {
            "key": "capture_driver_available",
            "label": "Capture Driver Available",
            "ok": driver_ok,
            "required": True,
            "detail": (
                f"{env.get('driver_detail', 'Unknown driver status')} (Scapy={'yes' if env.get('scapy_available') else 'no'})"
            ),
        },
        {
            "key": "capture_interface_available",
            "label": "Capture Interface Available",
            "ok": iface_ok,
            "required": True,
            "detail": f"{len(usable_ifaces)} capture-capable interface(s) detected." if iface_ok else "No capture-capable interfaces found.",
        },
        {
            "key": "capture_running",
            "label": "Capture Running",
            "ok": capture_running,
            "required": False,
            "detail": (
                f"Capturing on '{capture_manager.worker.interface}'."
                if capture_running
                else f"Idle ({capture_state}). Start capture manually from Network Monitor > Capture Setup."
            ),
        },
    ]

    required_ready = all(c["ok"] for c in checks if c["required"])
    return {
        "ready": required_ready,
        "backend_available": True,
        "database_available": db_ok,
        "models_loaded": models_loaded,
        "models_compatible": models_compatible,
        "capture_driver_available": driver_ok,
        "capture_interface_available": iface_ok,
        "capture_running": capture_running,
        "capture_state": capture_state,
        "model_version": model_manager.metadata.get("model_version"),
        "checked_at": serialize_utc(utc_now(), include_ms=True),
        "checks": checks,
    }


@router.post("/retention")
def run_retention(
    retention_days: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    res = apply_retention_policy(db, retention_days=retention_days)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="RETENTION_RUN", details=res)
    return res


@router.post("/backup")
def create_db_backup(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Create a safe online SQLite backup under backups/ (admin only)."""
    settings = get_settings()
    if not settings.DATABASE_URL.startswith("sqlite:///"):
        raise HTTPException(status_code=400, detail="Online file backup supported for SQLite only.")
    raw = settings.DATABASE_URL.replace("sqlite:///", "", 1)
    src_path = Path(raw)
    if not src_path.is_absolute():
        src_path = Path(__file__).resolve().parent.parent.parent.parent / src_path
    if not src_path.exists():
        raise HTTPException(status_code=404, detail="Database file not found.")

    backup_dir = Path(__file__).resolve().parent.parent.parent.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dst_path = backup_dir / f"ainids_backup_{ts}.db"

    src_conn = sqlite3.connect(str(src_path))
    dst_conn = sqlite3.connect(str(dst_path))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    size_mb = round(dst_path.stat().st_size / (1024 * 1024), 3)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="DB_BACKUP", resource=dst_path.name, details={"size_mb": size_mb})
    return {"success": True, "backup_file": dst_path.name, "size_mb": size_mb}


@router.get("/benchmarks")
def get_benchmarks(_=Depends(get_current_user)):
    """Return latest executed benchmark results if available."""
    bp = Path(__file__).resolve().parent.parent.parent.parent / "reports" / "benchmarks" / "benchmark_results.json"
    if not bp.exists():
        return {"available": False, "message": "No benchmark run found yet. Run: python -m backend.scripts.run_benchmark"}
    return {"available": True, **json.loads(bp.read_text(encoding="utf-8"))}
