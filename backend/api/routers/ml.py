"""
ML API Router — model status, single prediction, and simulation control.
"""

import asyncio
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field
from pathlib import Path
from typing import Optional, Literal
import os

from backend.db import session as db_session
from backend.db.session import get_db
from backend.db.models import MLModel, NetworkFlow, TrafficEvent, User
from backend.utils.datetime_utils import serialize_utc
from backend.utils.security import get_current_user, record_audit_log, require_admin, require_analyst_or_admin

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])

MODELS_DIR = Path(__file__).resolve().parent.parent.parent.parent / "models"


# ── Schemas ──────────────────────────────────────────────────────────────────

class PredictRequest(BaseModel):
    features: dict = Field(..., description="CIC-IDS2017 feature dict")
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = "TCP"
    asset_criticality: float = Field(default=3.0, ge=1, le=5)
    data_source: Literal["live", "pcap", "demo", "dataset"] = Field(default="live")


class SimulateStartRequest(BaseModel):
    events_per_second: float = Field(default=1.0, ge=0.1, le=10.0)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/status")
def get_ml_status(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """Return loaded model status, file presence, evaluation metrics, and DB metadata."""
    from backend.ml.model_manager import model_manager

    st = model_manager.status()
    db_models = db.query(MLModel).filter(MLModel.is_active == True).all()

    return {
        "models_loaded": st["loaded"],
        "live_eligible": st["live_eligible"],
        "live_block_reason": st["live_block_reason"],
        "model_status": st["model_status"],
        "error": st["error"],
        "model_version": st["model_version"],
        "dataset_type": st["dataset_type"],
        "dataset_name": st["dataset_name"],
        "dataset_warning": st["dataset_warning"],
        "schema_version": st["schema_version"],
        "schema_hash": st["schema_hash"],
        "n_features": st["n_features"],
        "model_load_ms": st["model_load_ms"],
        "stage1_algorithm": st["stage1_algorithm"],
        "stage2_algorithm": st["stage2_algorithm"],
        "last_inference_latency_ms": st["last_inference_latency_ms"],
        "latency_percentiles": st["latency_percentiles"],
        "thresholds": st["thresholds"],
        "training_history": st["training_history"],
        "files": st["files"],
        "metrics": st["metrics"],
        "db_models": [
            {
                "id": m.id,
                "name": m.name,
                "algorithm": m.algorithm,
                "accuracy": m.accuracy,
                "macro_f1": m.macro_f1,
                "f1_score": m.f1_score,
                "precision": m.precision,
                "recall": m.recall,
                "trained_at": serialize_utc(m.trained_at),
                "is_active": m.is_active,
            }
            for m in db_models
        ],
    }


@router.get("/operational-state")
def get_operational_state(_=Depends(get_current_user)):
    """Return explicit SOC operational state badges."""
    from backend.capture.capture_manager import capture_manager
    from backend.ml.model_manager import model_manager
    from backend.services import simulation_engine as sim

    cap_state = capture_manager.worker.state
    if cap_state in ("RUNNING", "PAUSED"):
        mode = "LIVE"
    elif sim.get_status().get("running"):
        mode = "DEMO"
    else:
        mode = "IDLE"
    return model_manager.operational_states(capture_state=cap_state, active_mode=mode)


@router.get("/versions")
def list_model_versions(_=Depends(get_current_user)):
    """Return registered model versions, validation status, and active version."""
    from backend.ml.model_manager import model_manager
    return model_manager.list_versions()


@router.post("/promote/{version}")
def promote_model_version(
    version: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from backend.ml.model_manager import model_manager
    res = model_manager.promote_version(version)
    if not res["success"]:
        raise HTTPException(status_code=400, detail=res["message"])
    model_manager.sync_db_models(db)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="MODEL_PROMOTE", resource=version)
    return res


@router.post("/rollback")
def rollback_model_version(
    target_version: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from backend.ml.model_manager import model_manager
    res = model_manager.rollback(target_version=target_version)
    if not res["success"]:
        raise HTTPException(status_code=400, detail=res["message"])
    model_manager.sync_db_models(db)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="MODEL_ROLLBACK", resource=res.get("active_version"))
    return res


@router.get("/drift")
def get_drift_report(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    persist: bool = False,
):
    """Return live feature & prediction drift indicators vs training baseline."""
    from backend.ml.drift_monitor import drift_monitor
    from backend.ml.model_manager import model_manager
    if persist:
        drift_monitor.persist_snapshot(db, model_manager.preprocessor, model_manager.metadata.get("model_version"))
    return drift_monitor.report(
        preprocessor=model_manager.preprocessor,
        model_version=model_manager.metadata.get("model_version"),
        db=db,
    )


@router.post("/explain/{flow_id}")
async def explain_flow_deep(
    flow_id: str,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Run async on-demand TreeSHAP / exact RF tree-path explanation for a stored flow."""
    from backend.ml.explainability import explain_rf_tree_path
    from backend.ml.model_manager import model_manager

    if not model_manager.loaded or model_manager.preprocessor is None or model_manager.random_forest is None:
        raise HTTPException(status_code=503, detail="Validated ML models are not loaded.")

    flow = db.query(NetworkFlow).filter(NetworkFlow.flow_id == flow_id).order_by(NetworkFlow.id.desc()).first()
    if not flow or not flow.features_json:
        raise HTTPException(status_code=404, detail=f"Recorded feature vector for flow '{flow_id}' not found.")

    ev = db.query(TrafficEvent).filter(TrafficEvent.flow_id == flow_id).order_by(TrafficEvent.id.desc()).first()
    raw_feats = flow.features_json
    X_scaled, _ = model_manager.preprocessor.transform_dicts([raw_feats])
    probas = model_manager.random_forest.predict_proba(X_scaled)[0]
    pred_col = int(probas.argmax())
    pred_enc = model_manager.random_forest.classes_[pred_col]
    pred_label = str(model_manager.label_encoder.inverse_transform([pred_enc])[0])

    explanation = await asyncio.to_thread(
        explain_rf_tree_path,
        model_manager.random_forest,
        X_scaled[0],
        pred_col,
        model_manager.preprocessor.features,
        raw_feats,
        getattr(model_manager.preprocessor, "feature_mean_", None),
        getattr(model_manager.preprocessor, "feature_std_", None),
        ev.anomaly_score if ev else None,
        5,
    )
    return {
        "flow_id": flow_id,
        "predicted_label": pred_label,
        "predicted_probability": round(float(probas[pred_col]), 5),
        "model_version": model_manager.metadata.get("model_version"),
        "explanation": explanation,
    }


@router.post("/reload")
def reload_models(_=Depends(require_admin)):
    """Force reload of ML models from disk (admin only)."""
    from backend.services.inference_engine import load_models
    ok = load_models()
    return {"success": ok, "message": "Models loaded." if ok else "Model files not found. Run train_models.py first."}


@router.post("/predict")
def predict_single(body: PredictRequest, _=Depends(get_current_user), db: Session = Depends(get_db)):
    """Run single-event inference through the full pipeline."""
    from backend.services.inference_engine import (
        predict_from_features, write_event_to_db, models_loaded, load_models,
    )
    from backend.config.settings import get_settings

    # Guard against silently predicting BENIGN when models aren't loaded
    # (adapted from github.com/jeremiahandrew033/intrusence)
    if not models_loaded() and not load_models():
        raise HTTPException(
            status_code=503,
            detail="Models unavailable. Train and reload models first.",
        )

    result = predict_from_features(
        features=body.features,
        data_source=body.data_source,
        source_ip=body.source_ip,
        destination_ip=body.destination_ip,
        protocol=body.protocol,
        asset_criticality=body.asset_criticality,
        db=db,
    )

    if result.get("decision") == "INFERENCE_UNAVAILABLE":
        raise HTTPException(status_code=422, detail=result.get("error", "Feature schema validation failed"))

    settings = get_settings()
    event, incident, alert = write_event_to_db(
        db=db,
        result=result,
        alert_threshold=settings.ALERT_THRESHOLD,
    )

    return {
        **result,
        "event_id": event.id,
        "incident_id": incident.id if incident else None,
        "alert_id": alert.id if alert else None,
    }


# ── Simulation ────────────────────────────────────────────────────────────────

@router.post("/simulate/start")
async def start_simulation(
    body: SimulateStartRequest,
    db: Session = Depends(get_db),
    _=Depends(require_analyst_or_admin),
):
    """Start the background traffic simulation."""
    from datetime import datetime, timezone
    from backend.db.models import MonitoringSession
    from backend.services.inference_engine import load_models, models_loaded
    from backend.services import simulation_engine as sim
    from backend.config.settings import get_settings

    if not models_loaded():
        ok = load_models()
        if not ok:
            raise HTTPException(
                status_code=503,
                detail="ML models not loaded. Run: python -m backend.scripts.train_models"
            )

    if sim.get_status()["running"]:
        return {"success": False, "message": "Simulation already running."}

    sess = MonitoringSession(mode="simulation", started_at=datetime.now(timezone.utc))
    db.add(sess)
    db.commit()
    db.refresh(sess)

    settings = get_settings()
    started = sim.start_simulation(
        db_factory=db_session.SessionLocal,
        session_id=sess.id,
        alert_threshold=settings.ALERT_THRESHOLD,
        events_per_second=body.events_per_second,
    )
    if not started:
        return {"success": False, "message": "Simulation already running."}
    return {"success": True, "session_id": sess.id, "message": f"Simulation started at {body.events_per_second} events/sec."}


@router.post("/simulate/stop")
def stop_simulation(db: Session = Depends(get_db), _=Depends(require_analyst_or_admin)):
    """Stop the running simulation."""
    from backend.services import simulation_engine as sim
    stopped = sim.stop_simulation(db=db)
    return {"success": stopped, "message": "Simulation stopped." if stopped else "Simulation was not running."}


@router.get("/simulate/status")
def simulation_status(_=Depends(get_current_user)):
    """Get current simulation session stats."""
    from backend.services import simulation_engine as sim
    return sim.get_status()
