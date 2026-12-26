"""
Mode 2 — PCAP / PCAPNG Offline Analysis Service.

Streams packets from an authorised PCAP/PCAPNG file with Scapy PcapReader
(bounded memory), reconstructs bidirectional flows preserving packet timestamps,
extracts exact 67-feature vectors, runs genuine Stage 1 + Stage 2 batch inference,
correlates incidents, and persists everything tagged with data_source='pcap'.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.capture.packet_filter import PacketFilter
from backend.capture.packet_parser import parse_scapy_packet_detailed
from backend.db.models import MonitoringSession, NetworkFlow
from backend.flows.feature_extractor import extract_features
from backend.flows.flow_manager import FlowConfig, FlowManager
from backend.flows.flow_record import FlowRecord
from backend.services.inference_engine import predict_batch_flows, write_event_to_db

logger = logging.getLogger("ainids.pcap")


def analyze_pcap_file(
    pcap_path: Path,
    db: Session,
    started_by: str = "analyst",
    alert_threshold: int = 25,
    max_packets: int = 200_000,
) -> dict[str, Any]:
    """Process a PCAP/PCAPNG file end to end and persist results with data_source='pcap'."""
    from scapy.utils import PcapReader

    t0 = time.perf_counter()
    session = MonitoringSession(
        mode="pcap",
        interface_name=pcap_path.name,
        started_by=started_by,
        started_at=datetime.now(timezone.utc),
    )
    db.add(session)
    db.commit()
    db.refresh(session)

    pfilter = PacketFilter()
    fman = FlowManager(FlowConfig())
    completed_flows: list[FlowRecord] = []

    raw_count = 0
    non_ip_skipped = 0
    malformed_packets = 0
    try:
        with PcapReader(str(pcap_path)) as reader:
            for pkt in reader:
                raw_count += 1
                if raw_count > max_packets:
                    break
                meta, reason = parse_scapy_packet_detailed(pkt, iface=pcap_path.name)
                if meta is None:
                    if reason in ("arp", "non_ip", "unsupported_l4"):
                        non_ip_skipped += 1
                    else:
                        malformed_packets += 1
                    continue
                ok, _ = pfilter.evaluate(meta)
                if not ok:
                    continue
                done = fman.process_packet(meta)
                if done:
                    completed_flows.extend(done)
    except Exception as exc:
        session.stopped_at = datetime.now(timezone.utc)
        db.commit()
        raise RuntimeError(f"Failed reading PCAP '{pcap_path.name}': {exc}") from exc

    completed_flows.extend(fman.flush_all(reason="pcap_eof"))

    # Batch extract & infer
    batch_inputs = [(f.summary(), extract_features(f)) for f in completed_flows]
    predictions = predict_batch_flows(batch_inputs, data_source="pcap", db=db)

    attacks_detected = 0
    anomalies_detected = 0
    incidents_touched: set[int] = set()
    alerts_touched: set[int] = set()
    attack_counts: dict[str, int] = {}
    enrich_candidates: list[tuple[int, int]] = []
    pending_alert_broadcasts: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

    from backend.services.notification_service import (
        broadcast_alert_notification,
        record_alert_notification,
        serialize_alert,
        serialize_notification,
    )
    from backend.services.threat_intelligence.enrichment_worker import (
        enrichment_priority,
        enrichment_worker,
        is_enrichment_eligible,
    )

    for flow, (_, feats), pred in zip(completed_flows, batch_inputs, predictions):
        flow_end_dt = datetime.fromtimestamp(flow.last_ts, tz=timezone.utc) if flow.last_ts > 0 else datetime.now(timezone.utc)
        flow_start_dt = datetime.fromtimestamp(flow.start_ts, tz=timezone.utc) if flow.start_ts > 0 else flow_end_dt

        db.add(NetworkFlow(
            flow_id=flow.flow_id,
            session_id=session.id,
            started_at=flow_start_dt,
            ended_at=flow_end_dt,
            duration_s=round(flow.duration_s, 6),
            source_ip=flow.src_ip,
            destination_ip=flow.dst_ip,
            source_port=flow.src_port,
            destination_port=flow.dst_port,
            protocol=flow.protocol,
            fwd_packets=flow.fwd_pkts,
            bwd_packets=flow.bwd_pkts,
            fwd_bytes=flow.fwd_bytes_wire,
            bwd_bytes=flow.bwd_bytes_wire,
            state=flow.state,
            termination_reason=flow.termination_reason,
            is_partial=False,
            data_source="pcap",
            iface=pcap_path.name,
            features_json={k: round(float(v), 6) for k, v in feats.items()},
            preprocessing_status=pred.get("data_quality"),
            inference_latency_ms=pred.get("inference_latency_ms"),
            model_version=pred.get("model_version"),
        ))

        ev_obj, inc, al = write_event_to_db(
            db=db,
            result=pred,
            packet_count=flow.total_packets,
            byte_count=flow.total_bytes,
            source_port=flow.src_port,
            destination_port=flow.dst_port,
            session_id=session.id,
            alert_threshold=alert_threshold,
            timestamp=flow_end_dt,
            commit=False,
        )
        if is_enrichment_eligible(pred.get("decision")) and enrichment_worker.running:
            ev_obj.enrichment_status = "QUEUED"
            enrich_candidates.append((ev_obj.id, enrichment_priority(pred.get("decision"))))
        if pred["prediction"] == "MALICIOUS":
            attacks_detected += 1
            atk = pred.get("attack_type") or "Unknown"
            attack_counts[atk] = attack_counts.get(atk, 0) + 1
        elif pred["prediction"] == "ANOMALY":
            anomalies_detected += 1
            attack_counts["Unclassified Anomaly"] = attack_counts.get("Unclassified Anomaly", 0) + 1

        if inc is not None:
            incidents_touched.add(inc.id)
        if al is not None:
            alerts_touched.add(al.id)
            n_action = getattr(al, "_notify_action", "ALERT_CREATED")
            n_prev = getattr(al, "_previous_severity", None)
            notif = record_alert_notification(
                db,
                al,
                event_type=n_action,
                previous_severity=n_prev,
                event=ev_obj,
                commit=False,
            )
            pending_alert_broadcasts.append((
                serialize_alert(al, ev_obj),
                serialize_notification(notif) if notif is not None else None,
            ))

    session.packets_observed = pfilter.stats["processed"]
    session.flows_analyzed = len(completed_flows)
    session.attacks_detected = attacks_detected + anomalies_detected
    session.stopped_at = datetime.now(timezone.utc)
    db.commit()

    # Post-commit broadcast so notifications never reference uncommitted PCAP alerts
    for alert_payload, notif_payload in pending_alert_broadcasts:
        broadcast_alert_notification(alert_payload, notif_payload)

    enqueued_for_enrichment = 0
    if enrich_candidates and enrichment_worker.running:
        for eid, prio in enrich_candidates:
            try:
                if enrichment_worker.enqueue(eid, priority=prio):
                    enqueued_for_enrichment += 1
            except Exception as exc:
                logger.warning("Failed to enqueue PCAP event %d for TI enrichment: %s", eid, exc)

    elapsed_s = round(time.perf_counter() - t0, 3)
    return {
        "session_id": session.id,
        "filename": pcap_path.name,
        "data_source": "pcap",
        "elapsed_seconds": elapsed_s,
        "raw_packets": raw_count,
        "non_ip_skipped": non_ip_skipped,
        "malformed_packets": malformed_packets,
        "filter_stats": pfilter.get_stats(),
        "flows_reconstructed": len(completed_flows),
        "attacks_detected": attacks_detected,
        "anomalies_detected": anomalies_detected,
        "incidents_created_or_updated": len(incidents_touched),
        "alerts_created_or_updated": len(alerts_touched),
        "enrichment_queued": enqueued_for_enrichment,
        "attack_distribution": attack_counts,
    }
