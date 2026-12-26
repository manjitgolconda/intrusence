"""
Optional Suricata Passive IDS Sensor Integration (EVE JSON).

Features:
  - Detects native Windows Suricata (PATH / Program Files) AND WSL2 Suricata.
  - Strict flow correlation using canonical Community ID v1 + bidirectional 5-tuple
    + NetworkFlow duration window (±tolerance_s); NEVER matches by IP alone.
  - Duplicate prevention, malformed-line resilience, and metadata-only privacy.
  - Offline authorized PCAP execution (`suricata -r`) returning genuine EVE alerts & stats.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy.orm import Session

from backend.config.settings import get_settings
from backend.db.models import EventEvidence, NetworkFlow, SignatureAlert, TrafficEvent
from backend.services.sensors.community_id import compute_community_id
from backend.services.threat_intelligence.evidence_correlator import correlate_evidence, persist_correlation_result
from backend.utils.datetime_utils import ensure_utc

SEVERITY_MAP = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
WIN_DEFAULT_SURICATA = Path(r"C:\Program Files\Suricata\suricata.exe")

_ENV_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}


def _win_to_wsl_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def _probe_wsl_suricata() -> dict[str, Any]:
    if not shutil.which("wsl"):
        return {"installed": False, "version": None, "rules_count": None, "ruleset_version": None}
    try:
        r = subprocess.run(
            ["wsl", "-d", "Ubuntu", "-u", "root", "--", "bash", "-c",
             "which suricata 2>/dev/null && suricata -V 2>&1 | head -n 1 && "
             "wc -l < /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0"],
            capture_output=True, text=True, timeout=25,
        )
        lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
        if r.returncode == 0 and lines and "suricata" in lines[0]:
            ver = lines[1] if len(lines) > 1 else "unknown"
            rcount = int(lines[2]) if len(lines) > 2 and lines[2].isdigit() else None
            return {
                "installed": True,
                "distro": "Ubuntu",
                "binary": lines[0],
                "version": ver,
                "rules_count": rcount,
                "ruleset_version": f"ET Open ({rcount} lines)" if rcount else "Not updated",
            }
    except Exception:
        pass
    return {"installed": False, "version": None, "rules_count": None, "ruleset_version": None}


def check_suricata_environment(use_cache: bool = True) -> dict[str, Any]:
    now_m = time.monotonic()
    if use_cache and _ENV_CACHE["data"] is not None and (now_m - _ENV_CACHE["ts"]) < 120.0:
        return dict(_ENV_CACHE["data"])

    settings = get_settings()
    native_bin = shutil.which("suricata") or (str(WIN_DEFAULT_SURICATA) if WIN_DEFAULT_SURICATA.exists() else None)
    wsl_bin = shutil.which("wsl")
    docker_bin = shutil.which("docker")
    eve_path = Path(settings.SURICATA_EVE_PATH) if settings.SURICATA_EVE_PATH else None
    eve_exists = bool(eve_path and eve_path.exists())

    native_version = None
    if native_bin:
        try:
            rv = subprocess.run([native_bin, "-V"], capture_output=True, text=True, timeout=5)
            native_version = (rv.stdout or rv.stderr or "").strip().splitlines()[0]
        except Exception:
            native_version = "unknown"

    wsl_info = _probe_wsl_suricata() if not native_bin else {"installed": False, "version": None, "ruleset_version": None, "rules_count": None}

    if native_bin:
        install_mode = "NATIVE_WINDOWS"
        scope = "LIVE_NATIVE_NPCAP" if eve_exists else "OFFLINE_PCAP_AND_LIVE_CAPABLE"
        status = "READY"
        version = native_version
        ruleset = "Configured local ruleset"
        note = "Native Suricata detected. Passive IDS mode supported alongside Scapy/Npcap."
    elif wsl_info["installed"]:
        install_mode = "WSL2_UBUNTU"
        scope = "OFFLINE_PCAP_WSL2"
        status = "READY_OFFLINE_PCAP"
        version = wsl_info["version"]
        ruleset = wsl_info["ruleset_version"]
        note = (
            "Suricata installed in WSL2 Ubuntu (NAT eth0 cannot see Windows physical NIC). "
            "Verified for authorized offline PCAP analysis & EVE JSON correlation. "
            "Install native OISF.Suricata via elevated winget for live host Ethernet visibility."
        )
    elif eve_exists:
        install_mode = "EVE_FILE_FEED"
        scope = "EXTERNAL_EVE_TAIL"
        status = "READY"
        version = None
        ruleset = "External sensor"
        note = "Ingesting configured Suricata EVE JSON file."
    else:
        install_mode = "NOT_INSTALLED"
        scope = "UNAVAILABLE"
        status = "OPTIONAL_NOT_INSTALLED"
        version = None
        ruleset = None
        note = "Suricata not installed. Core Intrusence monitoring remains fully operational."

    data = {
        "sensor": "suricata",
        "optional": True,
        "installed": bool(native_bin or wsl_info["installed"]),
        "install_mode": install_mode,
        "native_installed": bool(native_bin),
        "native_path": native_bin,
        "wsl_available": bool(wsl_bin),
        "wsl_suricata_installed": bool(wsl_info["installed"]),
        "docker_available": bool(docker_bin),
        "version": version,
        "ruleset_version": ruleset,
        "rules_count": wsl_info.get("rules_count"),
        "monitoring_interface": "WSL2 eth0 (NAT)" if install_mode == "WSL2_UBUNTU" else ("Host NIC (Npcap)" if native_bin else None),
        "monitoring_scope": scope,
        "eve_path_configured": str(eve_path) if eve_path else None,
        "eve_file_present": eve_exists,
        "status": status,
        "ips_mode": False,
        "note": note,
    }
    _ENV_CACHE["ts"] = now_m
    _ENV_CACHE["data"] = dict(data)
    return data


def _parse_ts(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def parse_eve_events(lines: Iterable[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse Suricata EVE JSON lines (alert + stats), skipping payloads & counting malformed lines."""
    alerts: list[dict[str, Any]] = []
    malformed = 0
    stats_count = 0
    last_stats: dict[str, Any] | None = None

    for line in lines:
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue
        etype = obj.get("event_type")
        if etype == "stats":
            stats_count += 1
            st = obj.get("stats") or {}
            cap = st.get("capture") or {}
            last_stats = {
                "timestamp": str(obj.get("timestamp") or ""),
                "kernel_packets": cap.get("kernel_packets"),
                "kernel_drops": cap.get("kernel_drops"),
                "decoder_pkts": (st.get("decoder") or {}).get("pkts"),
                "decoder_bytes": (st.get("decoder") or {}).get("bytes"),
            }
            continue
        if etype != "alert":
            continue
        al = obj.get("alert") or {}
        try:
            sev_num = int(al.get("severity") or 3)
        except (TypeError, ValueError):
            sev_num = 3
        src_ip = str(obj.get("src_ip") or "")
        dst_ip = str(obj.get("dest_ip") or obj.get("dst_ip") or "")
        sport = int(obj["src_port"]) if obj.get("src_port") is not None else None
        dport = int(obj["dest_port"]) if obj.get("dest_port") is not None else None
        proto = str(obj.get("proto") or "").upper() or None
        cid = str(obj.get("community_id") or "") or compute_community_id(src_ip, dst_ip, proto, sport, dport)
        alerts.append({
            "timestamp": _parse_ts(obj.get("timestamp")),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": sport,
            "dst_port": dport,
            "protocol": proto,
            "suricata_flow_id": str(obj.get("flow_id") or "") or None,
            "community_id": cid,
            "signature_id": str(al.get("signature_id") or "") or None,
            "signature_desc": str(al.get("signature") or "Suricata Alert")[:512],
            "rule_revision": int(al["rev"]) if al.get("rev") is not None else None,
            "category": str(al.get("category") or "unknown")[:120],
            "severity": SEVERITY_MAP.get(sev_num, "MEDIUM"),
            "metadata": al.get("metadata") if isinstance(al.get("metadata"), dict) else None,
        })
    return alerts, {"malformed_lines": malformed, "stats_events": stats_count, "last_stats": last_stats}


def parse_eve_alerts(lines: Iterable[str]) -> list[dict[str, Any]]:
    """Backward-compatible wrapper returning parsed Suricata alert records only."""
    alerts, _ = parse_eve_events(lines)
    return alerts


def _find_matching_event(
    db: Session,
    al: dict[str, Any],
    tolerance_s: float = 5.0,
    session_id: int | None = None,
) -> TrafficEvent | None:
    """Strict Community ID + bidirectional 5-tuple + flow window match; never IP-only."""
    src_ip, dst_ip = al["src_ip"], al["dst_ip"]
    sport, dport = al["src_port"], al["dst_port"]
    proto = al["protocol"]
    if not (src_ip and dst_ip and proto):
        return None
    ts = ensure_utc(al["timestamp"])
    al_cid = al.get("community_id") or compute_community_id(src_ip, dst_ip, proto, sport, dport)
    lo = ts - timedelta(seconds=tolerance_s)
    hi = ts + timedelta(seconds=tolerance_s)

    q = db.query(TrafficEvent).filter(
        TrafficEvent.timestamp >= lo,
        TrafficEvent.timestamp <= hi,
        TrafficEvent.protocol == proto,
        (
            (TrafficEvent.source_ip == src_ip) & (TrafficEvent.destination_ip == dst_ip)
        )
        | (
            (TrafficEvent.source_ip == dst_ip) & (TrafficEvent.destination_ip == src_ip)
        ),
    )
    if session_id is not None:
        q = q.filter(TrafficEvent.session_id == session_id)
    cands = q.all()

    # Also search NetworkFlow duration windows when event timestamp is slightly outside ±tolerance_s
    if not cands:
        fq = db.query(NetworkFlow).filter(
            NetworkFlow.started_at <= hi,
            NetworkFlow.ended_at >= lo,
            NetworkFlow.protocol == proto,
            (
                (NetworkFlow.source_ip == src_ip) & (NetworkFlow.destination_ip == dst_ip)
            )
            | (
                (NetworkFlow.source_ip == dst_ip) & (NetworkFlow.destination_ip == src_ip)
            ),
        )
        if session_id is not None:
            fq = fq.filter(NetworkFlow.session_id == session_id)
        for fl in fq.all():
            f_cid = compute_community_id(fl.source_ip, fl.destination_ip, fl.protocol, fl.source_port, fl.destination_port)
            if al_cid and f_cid == al_cid:
                ev_match = db.query(TrafficEvent).filter(TrafficEvent.flow_id == fl.flow_id).order_by(TrafficEvent.id.desc()).first()
                if ev_match is not None:
                    cands.append(ev_match)

    matched: list[tuple[float, TrafficEvent]] = []
    for ev in cands:
        ev_cid = compute_community_id(ev.source_ip, ev.destination_ip, ev.protocol, ev.source_port, ev.destination_port)
        fwd_ok = (ev.source_ip == src_ip and ev.destination_ip == dst_ip and ev.source_port == sport and ev.destination_port == dport)
        rev_ok = (ev.source_ip == dst_ip and ev.destination_ip == src_ip and ev.source_port == dport and ev.destination_port == sport)
        if (al_cid and ev_cid and al_cid == ev_cid) or fwd_ok or rev_ok:
            delta = abs((ensure_utc(ev.timestamp) - ts).total_seconds())
            matched.append((delta, ev))

    if not matched:
        return None
    matched.sort(key=lambda item: item[0])
    return matched[0][1]


def ingest_eve_alerts(
    db: Session,
    lines: Iterable[str],
    session_id: int | None = None,
    tolerance_s: float = 5.0,
) -> dict[str, Any]:
    """Ingest Suricata EVE alerts with duplicate prevention, correlation, and timing."""
    t0 = time.perf_counter()
    parsed, meta = parse_eve_events(lines)
    stored = 0
    correlated = 0
    duplicates_skipped = 0
    unmatched = 0
    touched_events: set[int] = set()

    for al in parsed:
        # Duplicate prevention on exact (sensor, ts, 5-tuple, signature_id, desc)
        dup = (
            db.query(SignatureAlert.id)
            .filter(
                SignatureAlert.sensor == "suricata",
                SignatureAlert.timestamp == al["timestamp"],
                SignatureAlert.src_ip == al["src_ip"],
                SignatureAlert.dst_ip == al["dst_ip"],
                SignatureAlert.src_port == al["src_port"],
                SignatureAlert.dst_port == al["dst_port"],
                SignatureAlert.protocol == al["protocol"],
                SignatureAlert.signature_id == al["signature_id"],
                SignatureAlert.signature_desc == al["signature_desc"],
            )
            .first()
        )
        if dup is not None:
            duplicates_skipped += 1
            continue

        ev = _find_matching_event(db, al, tolerance_s=tolerance_s, session_id=session_id)
        sig = SignatureAlert(
            sensor="suricata",
            event_id=ev.id if ev else None,
            flow_id=ev.flow_id if ev else None,
            session_id=session_id,
            timestamp=al["timestamp"],
            src_ip=al["src_ip"],
            dst_ip=al["dst_ip"],
            src_port=al["src_port"],
            dst_port=al["dst_port"],
            protocol=al["protocol"],
            community_id=al["community_id"],
            signature_id=al["signature_id"],
            signature_desc=al["signature_desc"],
            rule_revision=al["rule_revision"],
            category=al["category"],
            severity=al["severity"],
            metadata_json=al["metadata"],
        )
        db.add(sig)
        stored += 1

        if ev is not None:
            correlated += 1
            touched_events.add(ev.id)
            db.add(EventEvidence(
                event_id=ev.id,
                flow_id=ev.flow_id,
                source="suricata",
                evidence_type="signature",
                indicator_value=al["signature_id"],
                proposed_category=al["category"],
                evidence_timestamp=al["timestamp"],
                retrieved_at=datetime.now(timezone.utc),
                observations_json=[f"Suricata SID {al['signature_id']}: {al['signature_desc']} ({al['severity']})."],
                limitations="Signature match indicates rule trigger, not independent confirmation of compromise.",
                source_ref=f"suricata:sid:{al['signature_id']}",
                feed_lineage="suricata",
            ))
        else:
            unmatched += 1

    db.commit()

    # Re-run multi-source evidence correlation for touched events
    for eid in touched_events:
        ev = db.query(TrafficEvent).filter(TrafficEvent.id == eid).first()
        if not ev:
            continue
        ev_rows = db.query(EventEvidence).filter(EventEvidence.event_id == eid).all()
        sig_rows = db.query(SignatureAlert).filter(SignatureAlert.event_id == eid).all()
        ev_dicts = [
            {
                "source": r.source, "provider": r.source, "evidence_type": r.evidence_type,
                "hit": True, "proposed_category": r.proposed_category, "feed_lineage": r.feed_lineage,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            }
            for r in ev_rows
        ]
        sig_dicts = [
            {"sensor": s.sensor, "signature_id": s.signature_id, "signature_desc": s.signature_desc, "category": s.category, "severity": s.severity}
            for s in sig_rows
        ]
        corr = correlate_evidence(
            {"decision": ev.decision, "risk_score": ev.risk_score, "behaviour_category": ev.behaviour_category},
            ev_dicts,
            sig_dicts,
            enrichment_status=ev.enrichment_status or "COMPLETED",
        )
        persist_correlation_result(db, ev, corr, commit=False)
    db.commit()

    return {
        "parsed": len(parsed),
        "stored": stored,
        "correlated_to_flows": correlated,
        "unmatched_alerts": unmatched,
        "duplicates_skipped": duplicates_skipped,
        "malformed_lines": meta["malformed_lines"],
        "stats_events": meta["stats_events"],
        "last_stats": meta["last_stats"],
        "touched_event_ids": sorted(touched_events),
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def analyze_pcap_with_suricata(
    pcap_path: Path,
    rules_path: Path | None = None,
    output_dir: Path | None = None,
    config_path: Path | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    """Run genuine passive Suricata offline PCAP analysis (`-r`), preferring native then WSL2."""
    env = check_suricata_environment(use_cache=False)
    if not env["installed"]:
        return {"ok": False, "error": "suricata_not_installed", "eve_lines": [], "alerts": []}

    pcap = Path(pcap_path).resolve()
    if not pcap.exists():
        return {"ok": False, "error": f"pcap_not_found:{pcap}", "eve_lines": [], "alerts": []}

    out = Path(output_dir).resolve() if output_dir else pcap.parent / "suricata_out"
    out.mkdir(parents=True, exist_ok=True)
    eve_file = out / "eve.json"
    if eve_file.exists():
        eve_file.unlink()

    repo_cfg = config_path or (Path(__file__).resolve().parent.parent.parent.parent / "configs" / "suricata" / "suricata-intrusence.yaml")
    t0 = time.perf_counter()
    if env["native_installed"] and env["native_path"]:
        cmd = [env["native_path"], "-r", str(pcap), "-l", str(out), "-k", "none"]
        if repo_cfg.exists():
            cmd.extend(["-c", str(repo_cfg)])
        if rules_path and Path(rules_path).exists():
            cmd.extend(["-S", str(Path(rules_path).resolve())])
    else:
        wsl_pcap = _win_to_wsl_path(pcap)
        wsl_out = _win_to_wsl_path(out)
        cmd = ["wsl", "-d", "Ubuntu", "-u", "root", "--", "suricata", "-r", wsl_pcap, "-l", wsl_out, "-k", "none"]
        if repo_cfg.exists():
            cmd.extend(["-c", _win_to_wsl_path(repo_cfg)])
        if rules_path and Path(rules_path).exists():
            cmd.extend(["-S", _win_to_wsl_path(Path(rules_path).resolve())])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "suricata_timeout", "eve_lines": [], "alerts": []}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:300], "eve_lines": [], "alerts": []}

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    eve_lines = eve_file.read_text(encoding="utf-8", errors="ignore").splitlines() if eve_file.exists() else []
    alerts, meta = parse_eve_events(eve_lines)
    return {
        "ok": proc.returncode == 0 and eve_file.exists(),
        "returncode": proc.returncode,
        "install_mode": env["install_mode"],
        "version": env["version"],
        "eve_file": str(eve_file),
        "eve_line_count": len(eve_lines),
        "eve_lines": eve_lines,
        "alerts_count": len(alerts),
        "stats": meta["last_stats"],
        "malformed_lines": meta["malformed_lines"],
        "latency_ms": latency_ms,
        "stderr_tail": (proc.stderr or "")[-400:] if proc.returncode != 0 else "",
    }
