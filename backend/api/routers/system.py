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
                    "trained_at": m.trained_at.isoformat() if m.trained_at else None,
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


@router.get("/health")
def get_system_health(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Live CPU, RAM, DB size, capture throughput, queue depth, and inference latency."""
    return collect_system_health(db=db, persist=False)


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
