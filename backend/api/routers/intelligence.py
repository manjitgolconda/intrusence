"""
Threat Intelligence & Passive Sensor API Router.

Exposes authenticated endpoints for:
  - Provider management, status, and connectivity checks (ZERO secrets ever returned)
  - Local IOC database listing & validated JSON/CSV import
  - Event evidence, enriched classification, and manual re-enrichment
  - Optional Suricata EVE JSON & Zeek JSON-lines ingestion
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.db.models import EnrichedClassification, EventEvidence, SignatureAlert, ThreatIndicator, TrafficEvent, User
from backend.db.session import get_db
from backend.services.sensors.sensor_worker import sensor_worker
from backend.services.sensors.suricata_sensor import analyze_pcap_with_suricata, check_suricata_environment, ingest_eve_alerts
from backend.services.sensors.zeek_sensor import analyze_pcap_with_zeek, check_zeek_environment, ingest_zeek_log
from backend.services.threat_intelligence.enrichment_worker import enrichment_worker
from backend.services.threat_intelligence.intelligence_manager import intelligence_manager
from backend.utils.datetime_utils import serialize_utc
from backend.utils.security import get_current_user, record_audit_log, require_admin, require_analyst_or_admin

router = APIRouter(prefix="/api", tags=["Threat Intelligence"])


class ProviderToggleRequest(BaseModel):
    enabled: bool


class LocalOnlyRequest(BaseModel):
    local_only: bool


class IOCImportRequest(BaseModel):
    records: Optional[list[dict[str, Any]]] = None
    csv_text: Optional[str] = None
    feed_version: str = Field(default="manual-v1", max_length=64)


class EnrichRequest(BaseModel):
    sync: bool = False
    force_refresh: bool = False


class SensorIngestRequest(BaseModel):
    lines: list[str]
    log_type: str = "conn"
    session_id: Optional[int] = None


@router.get("/intelligence/providers")
def get_providers(db: Session = Depends(get_db), _=Depends(get_current_user)):
    return {
        "ti_enabled": intelligence_manager.enabled,
        "local_only": intelligence_manager.local_only,
        "providers": intelligence_manager.list_providers(db),
    }


@router.put("/intelligence/local-only")
def set_local_only(
    body: LocalOnlyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    intelligence_manager.local_only = bool(body.local_only)
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="TI_LOCAL_ONLY_UPDATE", details={"local_only": intelligence_manager.local_only},
    )
    return {"local_only": intelligence_manager.local_only}


@router.put("/intelligence/providers/{provider}")
def update_provider(
    provider: str,
    body: ProviderToggleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    try:
        hs = intelligence_manager.set_provider_enabled(db, provider, body.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="TI_PROVIDER_UPDATE", resource=provider, details={"enabled": body.enabled},
    )
    return hs


@router.post("/intelligence/providers/{provider}/test")
def test_provider_connectivity(
    provider: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    try:
        res = intelligence_manager.test_provider(db, provider)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="TI_PROVIDER_TEST", resource=provider, details={"ok": res["ok"], "status": res["status"]},
    )
    return res


@router.post("/intelligence/providers/threatfox/sync")
def sync_threatfox_feed(
    days: int = Query(default=1, ge=1, le=7),
    limit: int = Query(default=250, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    """Fetch recent ThreatFox IOCs and import into local IOC DB (duplicate-safe)."""
    res = intelligence_manager.sync_threatfox_iocs(db, days=days, limit=limit)
    record_audit_log(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="IOC_SYNC_THREATFOX",
        resource="threatfox",
        details={
            "ok": res.get("ok"),
            "days": days,
            "fetched": res.get("fetched", 0),
            "inserted": res.get("inserted", 0),
            "updated": res.get("updated", 0),
            "rejected": res.get("rejected", 0),
        },
    )
    return res


@router.get("/intelligence/status")
def get_intelligence_status(db: Session = Depends(get_db), _=Depends(get_current_user)):
    return {
        "ti_enabled": intelligence_manager.enabled,
        "local_only": intelligence_manager.local_only,
        "worker": enrichment_worker.status(),
        "cache": intelligence_manager.cache.stats(db),
        "sensors": {
            "suricata": check_suricata_environment(),
            "zeek": check_zeek_environment(),
        },
        "providers": intelligence_manager.list_providers(db),
    }


@router.get("/intelligence/statistics")
def get_intelligence_statistics(db: Session = Depends(get_db), _=Depends(get_current_user)):
    stats = intelligence_manager.get_statistics(db)
    stats["worker"] = enrichment_worker.status()
    stats["sensors"] = {
        "suricata": check_suricata_environment(),
        "zeek": check_zeek_environment(),
    }
    recent_rows = (
        db.query(EnrichedClassification, TrafficEvent)
        .join(TrafficEvent, EnrichedClassification.event_id == TrafficEvent.id)
        .filter(EnrichedClassification.enriched_decision.in_(("INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT", "SUSPICIOUS_BEHAVIOUR")))
        .order_by(desc(EnrichedClassification.updated_at))
        .limit(15)
        .all()
    )
    stats["recent_enriched"] = [
        {
            "event_id": ev.id,
            "flow_id": ev.flow_id,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "original_ml_decision": ec.original_ml_decision,
            "enriched_decision": ec.enriched_decision,
            "behaviour_category": ec.behaviour_category,
            "evidence_strength": ec.evidence_strength,
            "enhanced_risk_score": ec.enhanced_risk_score,
            "original_risk_score": ec.original_risk_score,
            "updated_at": serialize_utc(ec.updated_at, include_ms=True),
        }
        for ec, ev in recent_rows
    ]
    return stats


@router.get("/intelligence/indicators")
def list_indicators(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    indicator_type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    q = db.query(ThreatIndicator).order_by(desc(ThreatIndicator.retrieved_at))
    if indicator_type and indicator_type.upper() != "ALL":
        q = q.filter(ThreatIndicator.indicator_type == indicator_type.lower())
    if status and status.upper() != "ALL":
        q = q.filter(ThreatIndicator.status == status.upper())
    if search:
        q = q.filter(ThreatIndicator.indicator_value.contains(search.strip()))
    rows = q.limit(limit).all()
    return {
        "total": db.query(ThreatIndicator).count(),
        "items": [
            {
                "id": r.id,
                "indicator_type": r.indicator_type,
                "indicator_value": r.indicator_value,
                "port": r.port,
                "threat_category": r.threat_category,
                "malware_family": r.malware_family,
                "provider": r.provider,
                "provider_confidence": r.provider_confidence,
                "status": r.status,
                "feed_version": r.feed_version,
                "feed_lineage": r.feed_lineage,
                "source_ref": r.source_ref,
                "retrieved_at": serialize_utc(r.retrieved_at),
                "expires_at": serialize_utc(r.expires_at),
            }
            for r in rows
        ],
    }


@router.post("/intelligence/indicators/import")
def import_indicators(
    body: IOCImportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    if body.csv_text:
        res = intelligence_manager.local_ioc.import_csv_text(db, body.csv_text, feed_version=body.feed_version)
    elif body.records:
        res = intelligence_manager.local_ioc.import_records(db, body.records, feed_version=body.feed_version)
    else:
        raise HTTPException(status_code=400, detail="Provide either 'records' or 'csv_text'.")
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="IOC_IMPORT", resource=body.feed_version, details=res,
    )
    return res


@router.get("/events/{event_id}/evidence")
def get_event_evidence(
    event_id: int,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    ev = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")
    rows = db.query(EventEvidence).filter(EventEvidence.event_id == event_id).order_by(desc(EventEvidence.retrieved_at)).all()
    sigs = db.query(SignatureAlert).filter(SignatureAlert.event_id == event_id).order_by(desc(SignatureAlert.timestamp)).all()
    return {
        "event_id": event_id,
        "evidence": [
            {
                "id": r.id,
                "source": r.source,
                "evidence_type": r.evidence_type,
                "indicator_value": r.indicator_value,
                "proposed_category": r.proposed_category,
                "provider_confidence": r.provider_confidence,
                "evidence_timestamp": serialize_utc(r.evidence_timestamp),
                "retrieved_at": serialize_utc(r.retrieved_at),
                "expires_at": serialize_utc(r.expires_at),
                "observations": r.observations_json or [],
                "limitations": r.limitations,
                "source_ref": r.source_ref,
                "feed_lineage": r.feed_lineage,
            }
            for r in rows
        ],
        "signature_alerts": [
            {
                "id": s.id,
                "sensor": s.sensor,
                "signature_id": s.signature_id,
                "signature_desc": s.signature_desc,
                "category": s.category,
                "severity": s.severity,
                "community_id": s.community_id,
                "timestamp": serialize_utc(s.timestamp, include_ms=True),
            }
            for s in sigs
        ],
    }


@router.get("/events/{event_id}/enrichment")
def get_event_enrichment(
    event_id: int,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    ev = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")
    ec = db.query(EnrichedClassification).filter(EnrichedClassification.event_id == event_id).first()
    if ec is None:
        return {
            "event_id": event_id,
            "enrichment_status": ev.enrichment_status or "NOT_REQUESTED",
            "original_ml_decision": ev.decision,
            "original_risk_score": ev.risk_score,
            "enriched_decision": ev.enriched_decision,
            "evidence_strength": ev.evidence_strength,
            "explanation": None,
            "conflicting_evidence": False,
            "enhanced_risk_score": None,
            "risk_formula_version": None,
            "updated_at": None,
        }
    return {
        "event_id": event_id,
        "enrichment_status": ec.enrichment_status,
        "original_ml_decision": ec.original_ml_decision,
        "original_risk_score": ec.original_risk_score,
        "enriched_decision": ec.enriched_decision,
        "behaviour_category": ec.behaviour_category,
        "evidence_strength": ec.evidence_strength,
        "explanation": ec.explanation,
        "conflicting_evidence": ec.conflicting_evidence,
        "enhanced_risk_score": ec.enhanced_risk_score,
        "risk_formula_version": ec.risk_formula_version,
        "updated_at": serialize_utc(ec.updated_at, include_ms=True),
    }


@router.post("/events/{event_id}/enrich")
def trigger_event_enrichment(
    event_id: int,
    body: EnrichRequest = EnrichRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    ev = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")

    if body.sync:
        res = intelligence_manager.enrich_event(db, event_id, force_refresh=body.force_refresh)
        record_audit_log(
            db, actor=current_user.username, role=current_user.role,
            action="EVENT_ENRICH_SYNC", resource=f"event:{event_id}",
            details={"status": res["enrichment_status"], "enriched_decision": res["correlation"]["enriched_decision"]},
        )
        return res

    ev.enrichment_status = "QUEUED"
    db.commit()
    enqueued = enrichment_worker.enqueue(event_id, priority=1, force_refresh=body.force_refresh)
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="EVENT_ENRICH_QUEUED", resource=f"event:{event_id}", details={"enqueued": enqueued},
    )
    return {"event_id": event_id, "enrichment_status": "QUEUED", "enqueued": enqueued}


@router.post("/intelligence/sensors/suricata/ingest")
def ingest_suricata_eve(
    body: SensorIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    res = ingest_eve_alerts(db, body.lines, session_id=body.session_id)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="SURICATA_INGEST", details=res)
    return res


@router.post("/intelligence/sensors/zeek/ingest")
def ingest_zeek_logs(
    body: SensorIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    res = ingest_zeek_log(db, body.log_type, body.lines, session_id=body.session_id)
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="ZEEK_INGEST", resource=body.log_type, details=res)
    return res


def _build_sensor_status_payload(db: Session) -> dict[str, Any]:
    suri_env = check_suricata_environment()
    zeek_env = check_zeek_environment()
    w_stat = sensor_worker.status()

    out: dict[str, Any] = {}
    for key, env in (("suricata", suri_env), ("zeek", zeek_env)):
        corr_cnt = db.query(SignatureAlert).filter(SignatureAlert.sensor == key, SignatureAlert.event_id.isnot(None)).count()
        unm_cnt = db.query(SignatureAlert).filter(SignatureAlert.sensor == key, SignatureAlert.event_id.is_(None)).count()
        last_row = db.query(SignatureAlert).filter(SignatureAlert.sensor == key).order_by(desc(SignatureAlert.timestamp)).first()
        wtel = w_stat.get(key) or {}
        installed = bool(env.get("installed"))
        source_present = bool(env.get("eve_file_present") or env.get("log_dir_present"))
        is_tailing = bool(w_stat["running"] and source_present)

        # Honest operating mode & status — NEVER claim LIVE_RUNNING without verified live capture
        if is_tailing:
            op_mode = "LOG_TAILING"
            status_val = "LOG_TAILING"
            running_label = "Yes (Log Tailing)"
            scope_val = "LOG_TAILING_WSL2" if str(env.get("install_mode", "")).startswith("WSL2_") else "EXTERNAL_LOG_TAIL"
        elif installed:
            op_mode = "OFFLINE_PCAP"
            status_val = "OFFLINE_PCAP"
            running_label = "No"
            scope_val = env.get("monitoring_scope") or "OFFLINE_PCAP"
        elif source_present:
            op_mode = "INSTALLED"
            status_val = "INSTALLED"
            running_label = "No"
            scope_val = env.get("monitoring_scope") or "EXTERNAL_LOG_TAIL"
        else:
            op_mode = "UNAVAILABLE"
            status_val = env.get("status") or "OPTIONAL_NOT_INSTALLED"
            running_label = "No"
            scope_val = "UNAVAILABLE"

        out[key] = {
            **env,
            "operating_mode": op_mode,
            "status": status_val,
            "monitoring_scope": scope_val,
            "running": is_tailing,
            "running_label": running_label,
            "worker_mode": w_stat["mode"],
            "last_event_at": serialize_utc(last_row.timestamp, include_ms=True) if last_row else wtel.get("last_event_at"),
            "correlated_alerts": corr_cnt,
            "unmatched_alerts": unm_cnt,
            "duplicates_skipped": wtel.get("duplicates_skipped", 0),
            "malformed_lines": wtel.get("malformed_lines", 0),
            "processing_errors": wtel.get("processing_errors", 0),
            "last_error": wtel.get("last_error"),
            "avg_ingest_latency_ms": wtel.get("avg_ingest_latency_ms", 0.0),
            "process_rss_mb": w_stat.get("process_rss_mb"),
        }
    return {"worker": w_stat, "sensors": out}


@router.get("/intelligence/sensors/status")
def get_sensors_status(db: Session = Depends(get_db), _=Depends(get_current_user)):
    return _build_sensor_status_payload(db)


@router.get("/intelligence/sensors/alerts")
def list_sensor_alerts(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    sensor: Optional[str] = Query(default=None),
    matched_only: Optional[bool] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
):
    q = db.query(SignatureAlert).order_by(desc(SignatureAlert.timestamp))
    if sensor and sensor.lower() in ("suricata", "zeek"):
        q = q.filter(SignatureAlert.sensor == sensor.lower())
    if matched_only is True:
        q = q.filter(SignatureAlert.event_id.isnot(None))
    elif matched_only is False:
        q = q.filter(SignatureAlert.event_id.is_(None))
    rows = q.limit(limit).all()
    return {
        "total": db.query(SignatureAlert).count(),
        "items": [
            {
                "id": r.id,
                "sensor": r.sensor,
                "event_id": r.event_id,
                "flow_id": r.flow_id,
                "timestamp": serialize_utc(r.timestamp, include_ms=True),
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "src_port": r.src_port,
                "dst_port": r.dst_port,
                "protocol": r.protocol,
                "community_id": r.community_id,
                "signature_id": r.signature_id,
                "signature_desc": r.signature_desc,
                "category": r.category,
                "severity": r.severity,
                "correlated": r.event_id is not None,
            }
            for r in rows
        ],
    }


@router.post("/intelligence/sensors/worker/start")
def start_sensor_worker(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    sensor_worker.start()
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="SENSOR_WORKER_START")
    return _build_sensor_status_payload(db)


@router.post("/intelligence/sensors/worker/stop")
def stop_sensor_worker(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    sensor_worker.stop()
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="SENSOR_WORKER_STOP")
    return _build_sensor_status_payload(db)


class SensorPcapAnalyzeRequest(BaseModel):
    pcap_path: str
    run_suricata: bool = True
    run_zeek: bool = True
    session_id: Optional[int] = None


@router.post("/intelligence/sensors/pcap/analyze")
def analyze_pcap_with_sensors(
    body: SensorPcapAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_or_admin),
):
    from pathlib import Path as _P
    p = _P(body.pcap_path)
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail="Authorized PCAP file not found.")
    result: dict[str, Any] = {"pcap": str(p.name), "mode": "OFFLINE_PCAP"}
    if body.run_suricata:
        s_res = analyze_pcap_with_suricata(p)
        if s_res.get("ok"):
            ing = ingest_eve_alerts(db, s_res["eve_lines"], session_id=body.session_id)
            result["suricata"] = {**{k: v for k, v in s_res.items() if k != "eve_lines"}, "ingestion": ing}
        else:
            result["suricata"] = {k: v for k, v in s_res.items() if k != "eve_lines"}
    if body.run_zeek:
        z_res = analyze_pcap_with_zeek(p)
        if z_res.get("ok"):
            ing_z: dict[str, Any] = {}
            for lname, llines in z_res["logs"].items():
                ing_z[lname] = ingest_zeek_log(db, lname, llines, session_id=body.session_id)
            result["zeek"] = {**{k: v for k, v in z_res.items() if k != "logs"}, "ingestion": ing_z}
        else:
            result["zeek"] = {k: v for k, v in z_res.items() if k != "logs"}
    record_audit_log(db, actor=current_user.username, role=current_user.role, action="SENSOR_PCAP_ANALYZE", resource=p.name)
    return result
