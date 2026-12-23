"""
Monitoring, Network Interfaces, Live Traffic, Flows, Filters, and PCAP Analysis Router.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.capture.capture_manager import capture_manager
from backend.capture.interface_manager import check_capture_environment, list_interfaces
from backend.config.settings import get_settings
from backend.db.models import Incident, MonitoringSession, NetworkFlow, NetworkInterfaceRecord, TrafficEvent, User
from backend.ml.model_manager import model_manager
from backend.db.session import get_db
from backend.services.pcap_service import analyze_pcap_file
from backend.utils.security import get_current_user, record_audit_log, require_analyst_or_admin

router = APIRouter(prefix="/api", tags=["Monitoring & Capture"])


class InterfaceSelectRequest(BaseModel):
    interface_name: str = Field(..., min_length=1, max_length=255)


class MonitoringStartRequest(BaseModel):
    interface_name: Optional[str] = None


class FilterUpdateRequest(BaseModel):
    protocols: Optional[list[str]] = None
    directions: Optional[list[str]] = None
    exclude_loopback_service_ports: Optional[list[int]] = None
    exclude_ips: Optional[list[str]] = None


# ── Interfaces ───────────────────────────────────────────────────────────────

@router.get("/interfaces")
def get_interfaces(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """List available host network interfaces, capture driver readiness, and selected adapter."""
    ifaces = list_interfaces()
    env = check_capture_environment()

    saved = db.query(NetworkInterfaceRecord).filter(NetworkInterfaceRecord.is_selected == True).first()  # noqa: E712
    selected_name = capture_manager.get_live_stats()["selected_interface"] or (saved.name if saved else "")
    for item in ifaces:
        item["is_selected"] = item["name"] == selected_name

    return {
        "environment": env,
        "selected_interface": selected_name,
        "interfaces": ifaces,
    }


@router.post("/interfaces/select")
def select_interface(
    body: InterfaceSelectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Select and persist the authorised network interface for live capture."""
    res = capture_manager.select_interface(body.interface_name)
    if not res["success"]:
        raise HTTPException(status_code=404, detail=res["message"])

    info = res["interface"]
    db.query(NetworkInterfaceRecord).update({"is_selected": False})
    rec = db.query(NetworkInterfaceRecord).filter(NetworkInterfaceRecord.name == info["name"]).first()
    if rec is None:
        rec = NetworkInterfaceRecord(
            name=info["name"],
            description=info["description"],
            adapter_type=info["adapter_type"],
            ipv4=", ".join(info["ipv4"]),
            is_selected=True,
            monitoring_scope=info["monitoring_scope"],
        )
        db.add(rec)
    else:
        rec.description = info["description"]
        rec.adapter_type = info["adapter_type"]
        rec.ipv4 = ", ".join(info["ipv4"])
        rec.is_selected = True
        rec.monitoring_scope = info["monitoring_scope"]
    db.commit()

    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="INTERFACE_SELECT", resource=info["name"],
        details={"adapter_type": info["adapter_type"], "scope": info["monitoring_scope"]},
    )
    return res


# ── Live Monitoring Controls ─────────────────────────────────────────────────

@router.post("/monitoring/start")
def start_monitoring(
    body: MonitoringStartRequest = MonitoringStartRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Start genuine live packet capture & ML inference on the selected interface."""
    settings = get_settings()
    iface = body.interface_name
    if not iface:
        saved = db.query(NetworkInterfaceRecord).filter(NetworkInterfaceRecord.is_selected == True).first()  # noqa: E712
        iface = saved.name if saved else None

    res = capture_manager.start(
        iface_name=iface,
        started_by=current_user.username,
        alert_threshold=settings.ALERT_THRESHOLD,
    )
    if not res["success"]:
        raise HTTPException(status_code=400, detail=res["message"])

    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="MONITORING_START", resource=res.get("interface"),
        details={"session_id": res.get("session_id"), "models_loaded": res.get("models_loaded")},
    )
    return res


@router.post("/monitoring/pause")
def pause_monitoring(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    res = capture_manager.pause()
    if not res["success"]:
        raise HTTPException(status_code=400, detail=res["message"])
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="MONITORING_PAUSE")
    return res


@router.post("/monitoring/resume")
def resume_monitoring(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    res = capture_manager.resume()
    if not res["success"]:
        raise HTTPException(status_code=400, detail=res["message"])
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="MONITORING_RESUME")
    return res


@router.post("/monitoring/stop")
def stop_monitoring(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    res = capture_manager.stop()
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="MONITORING_STOP")
    return res


@router.get("/monitoring/status")
def monitoring_status(_=Depends(get_current_user)):
    """Return real-time capture state, packet/flow counters, filter stats, and latencies."""
    from backend.services import simulation_engine as sim
    live = capture_manager.get_live_stats()
    sim_st = sim.get_status()
    if live["capture"]["state"] in ("RUNNING", "PAUSED"):
        active_mode = "LIVE"
    elif sim_st.get("running"):
        active_mode = "DEMO"
    else:
        active_mode = "IDLE"
    return {
        "active_mode": active_mode,
        "live": live,
        "simulation": sim_st,
    }


@router.get("/monitoring/sessions")
def list_sessions(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    limit: int = Query(default=25, ge=1, le=100),
):
    rows = db.query(MonitoringSession).order_by(desc(MonitoringSession.started_at)).limit(limit).all()
    return [
        {
            "id": s.id,
            "mode": s.mode,
            "interface_name": s.interface_name,
            "started_by": s.started_by,
            "started_at": s.started_at.strftime("%Y-%m-%d %H:%M:%S") if s.started_at else None,
            "stopped_at": s.stopped_at.strftime("%Y-%m-%d %H:%M:%S") if s.stopped_at else None,
            "packets_observed": s.packets_observed,
            "flows_analyzed": s.flows_analyzed,
            "attacks_detected": s.attacks_detected,
            "dropped_packets": s.dropped_packets,
        }
        for s in rows
    ]


# ── Packet Filters ───────────────────────────────────────────────────────────

@router.get("/monitoring/filters")
def get_filters(_=Depends(get_current_user)):
    return {
        "config": capture_manager.pfilter.cfg.to_dict(),
        "stats": capture_manager.pfilter.get_stats(),
    }


@router.put("/monitoring/filters")
def update_filters(
    body: FilterUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    cfg = capture_manager.pfilter.update_config(**body.model_dump(exclude_none=True))
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="FILTER_UPDATE", details=cfg)
    return {"config": cfg, "stats": capture_manager.pfilter.get_stats()}


# ── Live Traffic & Flows ─────────────────────────────────────────────────────

@router.get("/traffic/live")
def live_traffic_metadata(
    _=Depends(get_current_user),
    limit: int = Query(default=100, ge=1, le=500),
    protocol: Optional[str] = Query(default=None),
    direction: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
):
    """Bounded privacy-preserving packet metadata stream (REST fallback for /ws/traffic)."""
    pkts = capture_manager.get_recent_packets(limit=limit)
    if protocol and protocol != "ALL":
        pkts = [p for p in pkts if p["protocol"].upper() == protocol.upper()]
    if direction and direction != "ALL":
        pkts = [p for p in pkts if p["direction"].lower() == direction.lower()]
    if search:
        s = search.lower()
        pkts = [p for p in pkts if s in p["src_ip"].lower() or s in p["dst_ip"].lower() or s in str(p["dst_port"])]
    return {
        "capture_state": capture_manager.worker.state,
        "count": len(pkts),
        "packets": pkts,
    }


@router.get("/flows/active")
def active_flows(
    _=Depends(get_current_user),
    limit: int = Query(default=100, ge=1, le=500),
):
    return {
        "active_count": capture_manager.fman.active_count,
        "completed_total": capture_manager.fman.completed_total,
        "evicted_total": capture_manager.fman.evicted_total,
        "flows": capture_manager.fman.snapshot(limit=limit),
    }


@router.get("/flows/history")
def flow_history(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    data_source: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
):
    q = db.query(NetworkFlow).order_by(desc(NetworkFlow.ended_at))
    if data_source and data_source != "all":
        q = q.filter(NetworkFlow.data_source == data_source.lower())
    if protocol and protocol != "ALL":
        q = q.filter(NetworkFlow.protocol == protocol.upper())
    total = q.count()
    items = q.offset((page - 1) * page_size).limit(page_size).all()
    return {
        "total": total,
        "page": page,
        "pages": max(1, -(-total // page_size)),
        "items": [
            {
                "id": f.id,
                "flow_id": f.flow_id,
                "started_at": f.started_at.strftime("%Y-%m-%d %H:%M:%S") if f.started_at else None,
                "ended_at": f.ended_at.strftime("%Y-%m-%d %H:%M:%S") if f.ended_at else None,
                "duration_s": f.duration_s,
                "source_ip": f.source_ip,
                "destination_ip": f.destination_ip,
                "source_port": f.source_port,
                "destination_port": f.destination_port,
                "protocol": f.protocol,
                "fwd_packets": f.fwd_packets,
                "bwd_packets": f.bwd_packets,
                "fwd_bytes": f.fwd_bytes,
                "bwd_bytes": f.bwd_bytes,
                "state": f.state,
                "termination_reason": f.termination_reason,
                "data_source": f.data_source,
            }
            for f in items
        ],
    }


# ── Flow Investigation (13-Stage Genuine Flow Journey) ──────────────────────

@router.get("/flows/investigate")
def list_investigable_flows(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    limit: int = Query(default=50, ge=1, le=200),
    data_source: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
):
    """List persisted flows joined with their ML detection events for Flow Investigation."""
    q = db.query(NetworkFlow).order_by(desc(NetworkFlow.ended_at))
    if data_source and data_source != "all":
        q = q.filter(NetworkFlow.data_source == data_source.lower())
    flows = q.limit(limit * 2).all()
    if not flows:
        return {"count": 0, "flows": []}

    fids = [f.flow_id for f in flows]
    events = db.query(TrafficEvent).filter(TrafficEvent.flow_id.in_(fids)).all()
    ev_by_fid = {e.flow_id: e for e in events}

    items = []
    for f in flows:
        ev = ev_by_fid.get(f.flow_id)
        dec = ev.decision if ev else None
        if decision and decision != "ALL" and dec != decision:
            continue
        items.append({
            "flow_id": f.flow_id,
            "ended_at": f.ended_at.strftime("%Y-%m-%d %H:%M:%S") if f.ended_at else None,
            "source_ip": f.source_ip,
            "destination_ip": f.destination_ip,
            "source_port": f.source_port,
            "destination_port": f.destination_port,
            "protocol": f.protocol,
            "total_packets": int((f.fwd_packets or 0) + (f.bwd_packets or 0)),
            "total_bytes": int((f.fwd_bytes or 0) + (f.bwd_bytes or 0)),
            "duration_s": f.duration_s,
            "state": f.state,
            "data_source": f.data_source,
            "has_features": bool(f.features_json),
            "decision": dec,
            "prediction": ev.prediction if ev else None,
            "attack_type": ev.attack_type if ev else None,
            "anomaly_score": ev.anomaly_score if ev else None,
            "risk_score": ev.risk_score if ev else None,
            "severity": ev.severity if ev else None,
            "model_version": f.model_version or (ev.model_version if ev else None),
            "incident_id": ev.incident_id if ev else None,
        })
        if len(items) >= limit:
            break
    return {"count": len(items), "flows": items}


@router.get("/flows/{flow_id}/journey")
def get_flow_journey(
    flow_id: str,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    """Return the complete 13-stage genuine processing journey for a single flow."""
    flow = db.query(NetworkFlow).filter(NetworkFlow.flow_id == flow_id).order_by(desc(NetworkFlow.id)).first()
    ev = db.query(TrafficEvent).filter(TrafficEvent.flow_id == flow_id).order_by(desc(TrafficEvent.id)).first()
    if not flow and not ev:
        raise HTTPException(status_code=404, detail=f"Flow '{flow_id}' not found.")

    inc = None
    if ev and ev.incident_id:
        inc = db.query(Incident).filter(Incident.id == ev.incident_id).first()

    threshold = (model_manager.metadata.get("stage1_calibration") or {}).get("anomaly_threshold_score", 95.0)
    fwd_p = int(flow.fwd_packets or 0) if flow else 0
    bwd_p = int(flow.bwd_packets or 0) if flow else 0
    tot_p = (fwd_p + bwd_p) if flow else int((ev.packet_count if ev else 0) or 0)

    return {
        "flow_id": flow_id,
        "stages": {
            "1_network_metadata": {
                "source_ip": flow.source_ip if flow else ev.source_ip,
                "destination_ip": flow.destination_ip if flow else ev.destination_ip,
                "source_port": flow.source_port if flow else ev.source_port,
                "destination_port": flow.destination_port if flow else ev.destination_port,
                "protocol": flow.protocol if flow else ev.protocol,
                "interface": flow.iface if flow else None,
                "started_at": flow.started_at.strftime("%Y-%m-%d %H:%M:%S") if flow and flow.started_at else None,
                "ended_at": flow.ended_at.strftime("%Y-%m-%d %H:%M:%S") if flow and flow.ended_at else (ev.timestamp.strftime("%Y-%m-%d %H:%M:%S") if ev and ev.timestamp else None),
                "data_source": flow.data_source if flow else ev.data_source,
            },
            "2_packet_count": {
                "fwd_packets": fwd_p,
                "bwd_packets": bwd_p,
                "total_packets": tot_p,
            },
            "3_flow_reconstruction": {
                "duration_s": flow.duration_s if flow else None,
                "fwd_bytes": flow.fwd_bytes if flow else None,
                "bwd_bytes": flow.bwd_bytes if flow else None,
                "total_bytes": int((flow.fwd_bytes or 0) + (flow.bwd_bytes or 0)) if flow else (ev.byte_count if ev else None),
                "state": flow.state if flow else None,
                "termination_reason": flow.termination_reason if flow else None,
                "is_partial": bool(flow.is_partial) if flow else False,
            },
            "4_extracted_features": {
                "available": bool(flow and flow.features_json),
                "count": len(flow.features_json) if flow and flow.features_json else 0,
                "values": flow.features_json if flow and flow.features_json else {},
            },
            "5_preprocessing_status": {
                "schema_version": model_manager.schema_doc.get("schema_version"),
                "schema_hash": model_manager.schema_doc.get("schema_hash"),
                "data_quality": flow.preprocessing_status if flow else None,
                "status": "VALIDATED" if (flow and flow.features_json) else "NOT_RECORDED",
            },
            "6_isolation_forest": {
                "raw_score": ev.if_raw_score if ev else None,
                "anomaly_score_0_100": ev.anomaly_score if ev else None,
                "is_anomaly": bool(ev.is_anomaly) if ev else False,
                "threshold": threshold,
                "note": "Normalized deviation metric (0-100), NOT an attack probability.",
            },
            "7_random_forest": {
                "prediction": ev.prediction if ev else None,
                "attack_type": ev.attack_type if ev else None,
                "top_probabilities": ev.rf_probabilities if ev else {},
            },
            "8_classification_confidence": ev.confidence if ev else None,
            "9_combined_decision": ev.decision if ev else None,
            "10_risk_breakdown": {
                "risk_score": ev.risk_score if ev else 0,
                "severity": ev.severity if ev else "LOW",
                "components_normalized": ev.risk_components if ev else None,
                "explanation": ev.explanation if ev else None,
            },
            "11_associated_incident": {
                "id": inc.id,
                "title": inc.title,
                "status": inc.status,
                "severity": inc.severity,
                "event_count": inc.event_count,
                "highest_risk_score": inc.highest_risk_score,
            } if inc else None,
            "12_model_version": (flow.model_version if flow and flow.model_version else (ev.model_version if ev else None)),
            "13_inference_duration_ms": (flow.inference_latency_ms if flow and flow.inference_latency_ms is not None else (ev.inference_latency_ms if ev else None)),
        },
    }


# ── Mode 2: PCAP / PCAPNG Analysis ───────────────────────────────────────────

@router.post("/pcap/analyze")
async def upload_and_analyze_pcap(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Upload and analyse an authorised PCAP/PCAPNG file offline (data_source='pcap')."""
    settings = get_settings()
    filename = Path(file.filename or "upload.pcap").name
    if not filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="Only .pcap, .pcapng, or .cap files are supported.")

    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    content = await file.read()
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty.")
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds MAX_UPLOAD_MB ({settings.MAX_UPLOAD_MB} MB).")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(filename).suffix) as tmp:
            tmp.write(content)
            tmp_path = Path(tmp.name)

        result = analyze_pcap_file(
            pcap_path=tmp_path,
            db=db,
            started_by=current_user.username,
            alert_threshold=settings.ALERT_THRESHOLD,
        )
        result["filename"] = filename
        record_audit_log(
            db, actor=current_user.username, role=current_user.role,
            action="PCAP_ANALYZE", resource=filename,
            details={"flows": result["flows_reconstructed"], "attacks": result["attacks_detected"]},
        )
        return result
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
