"""
Optional Zeek Network Behaviour Sensor Integration.

Consumes structured JSON-lines Zeek logs (conn.log, dns.log, ssl.log, http.log,
ssh.log, notice.log, weird.log) using ONLY genuinely observed metadata — NEVER
claims encrypted payload visibility.
Correlates strictly using canonical Community ID v1 + bidirectional 5-tuple
+ NetworkFlow duration window (±tolerance_s) with duplicate prevention.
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

SUPPORTED_ZEEK_LOGS = ("conn.log", "dns.log", "ssl.log", "http.log", "ssh.log", "notice.log", "weird.log")

DEFAULT_ZEEK_POLICY = Path(__file__).resolve().parent.parent.parent.parent / "configs" / "zeek" / "intrusence.zeek"

_ZEEK_ENV_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}


def clear_zeek_env_cache() -> None:
    """Clear the cached Zeek environment probe result."""
    _ZEEK_ENV_CACHE["ts"] = 0.0
    _ZEEK_ENV_CACHE["data"] = None


def _win_to_wsl_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def _list_wsl_distros() -> list[str]:
    """List installed WSL distributions (handles UTF-16LE NUL-padded output on Windows)."""
    if not shutil.which("wsl"):
        return []
    try:
        r = subprocess.run(["wsl", "-l", "-q"], capture_output=True, timeout=10)
        raw = r.stdout or b""
        # WSL emits UTF-16LE on Windows; strip NUL bytes safely if UTF-8/mixed.
        if b"\x00" in raw:
            try:
                text = raw.decode("utf-16-le", errors="ignore")
            except Exception:
                text = raw.replace(b"\x00", b"").decode("utf-8", errors="ignore")
        else:
            text = raw.decode("utf-8", errors="ignore")
        found = [ln.replace("\x00", "").strip() for ln in text.splitlines()]
        found = [d for d in found if d and not d.lower().startswith("windows subsystem")]
        preferred = ["Ubuntu", "Ubuntu-24.04", "kali-linux"]
        ordered = [d for d in preferred if d in found]
        ordered.extend(d for d in found if d not in ordered)
        return ordered
    except Exception:
        return []


def _probe_wsl_zeek(distro_override: str = "", bin_override: str = "") -> dict[str, Any]:
    if not shutil.which("wsl"):
        return {
            "installed": False,
            "distro": None,
            "binary": None,
            "version": None,
            "os": None,
            "visible_interfaces": [],
        }
    distros = [distro_override.strip()] if distro_override and distro_override.strip() else (
        _list_wsl_distros() or ["Ubuntu", "Ubuntu-24.04", "kali-linux"]
    )
    candidates: list[str] = []
    for c in (
        bin_override.strip() if bin_override else "",
        "/opt/zeek/bin/zeek",
        "/usr/local/zeek/bin/zeek",
        "/usr/bin/zeek",
    ):
        if c and c not in candidates:
            candidates.append(c)

    cand_expr = " ".join(f"'{c}'" for c in candidates)
    probe_script = (
        f"ZBIN=''\n"
        f"for c in {cand_expr}; do\n"
        f"  if [ -x \"$c\" ]; then ZBIN=\"$c\"; break; fi\n"
        f"done\n"
        f"if [ -z \"$ZBIN\" ]; then ZBIN=\"$(command -v zeek 2>/dev/null || true)\"; fi\n"
        f"if [ -z \"$ZBIN\" ] || [ ! -x \"$ZBIN\" ]; then exit 2; fi\n"
        f"printf 'BIN=%s\\n' \"$ZBIN\"\n"
        f"printf 'VER=%s\\n' \"$(\"$ZBIN\" --version 2>&1 | head -n 1)\"\n"
        f"printf 'OS=%s\\n' \"$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null || true)\"\n"
        f"ip -br addr 2>/dev/null | sed 's/^/IFACE=/'\n"
    )

    for distro in distros:
        try:
            r = subprocess.run(
                ["wsl", "-d", distro, "-u", "root", "--", "bash", "-s"],
                input=probe_script.encode("utf-8"),
                capture_output=True, timeout=20,
            )
            if r.returncode != 0:
                continue
            out_txt = (r.stdout or b"").decode("utf-8", errors="ignore")
            bin_found: str | None = None
            ver_found: str | None = None
            os_found: str | None = None
            ifaces: list[str] = []
            for ln in out_txt.splitlines():
                if ln.startswith("BIN="):
                    bin_found = ln[4:].strip()
                elif ln.startswith("VER="):
                    ver_found = ln[4:].strip()
                elif ln.startswith("OS="):
                    os_raw = ln[3:].strip()
                    if os_raw.startswith("PRETTY_NAME="):
                        os_raw = os_raw[len("PRETTY_NAME="):].strip().strip('"').strip("'")
                    os_found = os_raw or None
                elif ln.startswith("IFACE="):
                    parts = ln[6:].split()
                    if parts:
                        name = parts[0]
                        addrs = ",".join(parts[2:]) if len(parts) > 2 else ""
                        ifaces.append(f"{name}({addrs})" if addrs else name)
                elif ln.startswith("IFACES="):
                    ifaces.extend(x.strip() for x in ln[7:].split(",") if x.strip())
            if bin_found:
                return {
                    "installed": True,
                    "distro": distro,
                    "binary": bin_found,
                    "version": ver_found or "unknown",
                    "os": os_found,
                    "visible_interfaces": ifaces,
                }
        except Exception:
            continue
    return {
        "installed": False,
        "distro": None,
        "binary": None,
        "version": None,
        "os": None,
        "visible_interfaces": [],
    }


def check_zeek_environment(use_cache: bool = True) -> dict[str, Any]:
    now_m = time.monotonic()
    if use_cache and _ZEEK_ENV_CACHE["data"] is not None and (now_m - _ZEEK_ENV_CACHE["ts"]) < 120.0:
        return dict(_ZEEK_ENV_CACHE["data"])

    settings = get_settings()
    native_bin = shutil.which("zeek")
    wsl_bin = shutil.which("wsl")
    docker_bin = shutil.which("docker")
    log_dir = Path(settings.ZEEK_LOG_DIR) if settings.ZEEK_LOG_DIR else None
    dir_exists = bool(log_dir and log_dir.is_dir())
    configured_iface = settings.ZEEK_INTERFACE or "eth0"
    configured_mode = (settings.ZEEK_MODE or "auto").lower()

    native_version = None
    if native_bin:
        try:
            rv = subprocess.run([native_bin, "--version"], capture_output=True, text=True, timeout=5)
            native_version = (rv.stdout or rv.stderr or "").strip().splitlines()[0]
        except Exception:
            native_version = "unknown"

    wsl_info = (
        _probe_wsl_zeek(
            distro_override=settings.ZEEK_WSL_DISTRO,
            bin_override=settings.ZEEK_BIN_PATH,
        )
        if not native_bin
        else {
            "installed": False,
            "distro": None,
            "binary": None,
            "version": None,
            "os": None,
            "visible_interfaces": [],
        }
    )

    if native_bin:
        install_mode = "NATIVE"
        operating_mode = "OFFLINE_PCAP"
        scope = "LIVE_AND_OFFLINE_PCAP"
        status = "OFFLINE_PCAP"
        version = native_version
        binary_path = native_bin
        monitoring_iface = f"Host NIC ({configured_iface})"
        visible_ifaces: list[str] = []
        note = "Native Zeek binary available for structured metadata analysis."
    elif wsl_info["installed"]:
        distro_label = wsl_info["distro"]
        install_mode = f"WSL2_{distro_label.upper().replace('-', '_')}"
        operating_mode = "OFFLINE_PCAP"
        scope = "OFFLINE_PCAP_WSL2"
        status = "OFFLINE_PCAP"
        version = wsl_info["version"]
        binary_path = wsl_info["binary"]
        monitoring_iface = f"WSL2 {distro_label} {configured_iface} (NAT)"
        visible_ifaces = list(wsl_info.get("visible_interfaces") or [])
        note = (
            f"Zeek ({version}) detected in WSL2 {distro_label} ({wsl_info.get('os') or 'Linux'}) at {binary_path}. "
            f"WSL2 {configured_iface} is a Hyper-V NAT interface that only sees WSL2 guest traffic — not Windows host physical NIC traffic "
            "(handled natively by Scapy/Npcap). Verified for authorized offline PCAP JSON log generation and log tailing."
        )
    elif dir_exists:
        install_mode = "LOG_DIR_FEED"
        operating_mode = "INSTALLED"
        scope = "EXTERNAL_LOG_TAIL"
        status = "INSTALLED"
        version = None
        binary_path = None
        monitoring_iface = None
        visible_ifaces = []
        note = "Ingesting configured Zeek JSON log directory (no local Zeek binary required)."
    else:
        install_mode = "NOT_INSTALLED"
        operating_mode = "UNAVAILABLE"
        scope = "UNAVAILABLE"
        status = "OPTIONAL_NOT_INSTALLED"
        version = None
        binary_path = None
        monitoring_iface = None
        visible_ifaces = []
        note = "Zeek binary not installed; install via Linux/WSL2/Docker to generate structured logs. Core Intrusence monitoring remains fully operational."

    data = {
        "sensor": "zeek",
        "optional": True,
        "installed": bool(native_bin or wsl_info["installed"]),
        "install_mode": install_mode,
        "operating_mode": operating_mode,
        "configured_mode": configured_mode,
        "native_installed": bool(native_bin),
        "native_path": native_bin,
        "binary_path": binary_path,
        "wsl_available": bool(wsl_bin),
        "wsl_zeek_installed": bool(wsl_info["installed"]),
        "wsl_distro": wsl_info.get("distro"),
        "wsl_os": wsl_info.get("os"),
        "docker_available": bool(docker_bin),
        "version": version,
        "ruleset_version": "Zeek protocol analyzers (JSON + Community ID)" if (native_bin or wsl_info["installed"]) else None,
        "monitoring_interface": monitoring_iface,
        "visible_interfaces": visible_ifaces,
        "monitoring_scope": scope,
        "log_dir_configured": str(log_dir) if log_dir else None,
        "log_dir_present": dir_exists,
        "supported_logs": list(SUPPORTED_ZEEK_LOGS),
        "status": status,
        "ips_mode": False,
        "note": note,
    }
    _ZEEK_ENV_CACHE["ts"] = now_m
    _ZEEK_ENV_CACHE["data"] = dict(data)
    return data


def _parse_zeek_ts(val: Any) -> datetime:
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(float(val), tz=timezone.utc)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(val), tz=timezone.utc)
            except ValueError:
                pass
    return datetime.now(timezone.utc)


def parse_zeek_json_events(log_type: str, lines: Iterable[str]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Parse Zeek JSON-lines entries into normalized metadata dicts and malformed counts."""
    ltype = log_type.lower().replace(".log", "")
    out: list[dict[str, Any]] = []
    malformed = 0

    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue

        src_ip = str(obj.get("id.orig_h") or obj.get("src_ip") or "")
        dst_ip = str(obj.get("id.resp_h") or obj.get("dst_ip") or "")
        sport = int(obj["id.orig_p"]) if obj.get("id.orig_p") is not None else None
        dport = int(obj["id.resp_p"]) if obj.get("id.resp_p") is not None else None
        proto = str(obj.get("proto") or ("TCP" if ltype in ("ssl", "http", "ssh") else "UDP" if ltype == "dns" else "")).upper() or None
        ts = _parse_zeek_ts(obj.get("ts"))
        cid = str(obj.get("community_id") or "") or compute_community_id(src_ip, dst_ip, proto, sport, dport)

        summary = f"Zeek {ltype} metadata"
        category = f"zeek_{ltype}"
        severity = "LOW"
        if ltype == "conn":
            st = obj.get("conn_state") or ""
            dur = obj.get("duration")
            ob = obj.get("orig_bytes")
            rb = obj.get("resp_bytes")
            summary = f"Conn state={st or 'unknown'} dur={dur if dur is not None else '?'}s orig_bytes={ob if ob is not None else '?'} resp_bytes={rb if rb is not None else '?'}"
        elif ltype == "dns":
            q = obj.get("query") or ""
            rc = obj.get("rcode_name") or ""
            summary = f"DNS query '{q}' (rcode={rc or 'unknown'})"
            if rc == "NXDOMAIN" or len(str(q)) >= 50:
                severity = "MEDIUM"
        elif ltype == "ssl":
            sni = obj.get("server_name") or ""
            ver = obj.get("version") or ""
            summary = f"TLS metadata SNI='{sni}' version={ver} (encrypted payload NOT inspected)"
        elif ltype == "http":
            host = obj.get("host") or ""
            method = obj.get("method") or ""
            code = obj.get("status_code")
            summary = f"HTTP metadata {method} host='{host}'" + (f" status={code}" if code is not None else "")
        elif ltype == "ssh":
            auth_ok = obj.get("auth_success")
            summary = f"SSH auth_success={auth_ok} client='{obj.get('client') or ''}'"
            if auth_ok is False:
                severity = "MEDIUM"
        elif ltype == "notice":
            note = obj.get("note") or "Notice"
            msg = obj.get("msg") or ""
            category = str(note)
            summary = f"Zeek Notice {note}: {msg}"
            severity = "MEDIUM"
        elif ltype == "weird":
            name = obj.get("name") or "Weird"
            category = f"protocol_weird:{name}"
            summary = f"Zeek Weird: {name}"
            severity = "MEDIUM"

        out.append({
            "log_type": ltype,
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": sport,
            "dst_port": dport,
            "protocol": proto,
            "community_id": cid,
            "uid": str(obj.get("uid") or "") or None,
            "category": category[:120],
            "summary": summary[:512],
            "severity": severity,
            "metadata": {k: v for k, v in obj.items() if k not in ("uri", "cookie", "authorization", "password")},
        })
    return out, {"malformed_lines": malformed}


def parse_zeek_json_lines(log_type: str, lines: Iterable[str]) -> list[dict[str, Any]]:
    """Backward-compatible wrapper returning parsed Zeek records only."""
    recs, _ = parse_zeek_json_events(log_type, lines)
    return recs


def _match_flow(
    db: Session,
    rec: dict[str, Any],
    tolerance_s: float = 5.0,
    session_id: int | None = None,
) -> TrafficEvent | None:
    if not (rec["src_ip"] and rec["dst_ip"] and rec["protocol"]):
        return None
    ts = ensure_utc(rec["timestamp"])
    r_cid = rec.get("community_id") or compute_community_id(rec["src_ip"], rec["dst_ip"], rec["protocol"], rec["src_port"], rec["dst_port"])
    lo = ts - timedelta(seconds=tolerance_s)
    hi = ts + timedelta(seconds=tolerance_s)

    q = db.query(TrafficEvent).filter(
        TrafficEvent.timestamp >= lo,
        TrafficEvent.timestamp <= hi,
        TrafficEvent.protocol == rec["protocol"],
        ((TrafficEvent.source_ip == rec["src_ip"]) & (TrafficEvent.destination_ip == rec["dst_ip"]))
        | ((TrafficEvent.source_ip == rec["dst_ip"]) & (TrafficEvent.destination_ip == rec["src_ip"])),
    )
    if session_id is not None:
        q = q.filter(TrafficEvent.session_id == session_id)
    cands = q.all()

    if not cands:
        fq = db.query(NetworkFlow).filter(
            NetworkFlow.started_at <= hi,
            NetworkFlow.ended_at >= lo,
            NetworkFlow.protocol == rec["protocol"],
            ((NetworkFlow.source_ip == rec["src_ip"]) & (NetworkFlow.destination_ip == rec["dst_ip"]))
            | ((NetworkFlow.source_ip == rec["dst_ip"]) & (NetworkFlow.destination_ip == rec["src_ip"])),
        )
        if session_id is not None:
            fq = fq.filter(NetworkFlow.session_id == session_id)
        for fl in fq.all():
            f_cid = compute_community_id(fl.source_ip, fl.destination_ip, fl.protocol, fl.source_port, fl.destination_port)
            if r_cid and f_cid == r_cid:
                ev_m = db.query(TrafficEvent).filter(TrafficEvent.flow_id == fl.flow_id).order_by(TrafficEvent.id.desc()).first()
                if ev_m is not None:
                    cands.append(ev_m)

    matched: list[tuple[float, TrafficEvent]] = []
    for ev in cands:
        ev_cid = compute_community_id(ev.source_ip, ev.destination_ip, ev.protocol, ev.source_port, ev.destination_port)
        fwd = (ev.source_ip == rec["src_ip"] and ev.destination_ip == rec["dst_ip"] and ev.source_port == rec["src_port"] and ev.destination_port == rec["dst_port"])
        rev = (ev.source_ip == rec["dst_ip"] and ev.destination_ip == rec["src_ip"] and ev.source_port == rec["dst_port"] and ev.destination_port == rec["src_port"])
        if (r_cid and ev_cid and r_cid == ev_cid) or fwd or rev:
            matched.append((abs((ensure_utc(ev.timestamp) - ts).total_seconds()), ev))

    if not matched:
        return None
    matched.sort(key=lambda x: x[0])
    return matched[0][1]


def ingest_zeek_log(
    db: Session,
    log_type: str,
    lines: Iterable[str],
    session_id: int | None = None,
    tolerance_s: float = 5.0,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    parsed, meta = parse_zeek_json_events(log_type, lines)
    stored = 0
    correlated = 0
    duplicates_skipped = 0
    unmatched = 0
    touched: set[int] = set()

    for rec in parsed:
        dup = (
            db.query(SignatureAlert.id)
            .filter(
                SignatureAlert.sensor == "zeek",
                SignatureAlert.timestamp == rec["timestamp"],
                SignatureAlert.src_ip == rec["src_ip"],
                SignatureAlert.dst_ip == rec["dst_ip"],
                SignatureAlert.src_port == rec["src_port"],
                SignatureAlert.dst_port == rec["dst_port"],
                SignatureAlert.protocol == rec["protocol"],
                SignatureAlert.signature_id == rec["uid"],
                SignatureAlert.category == rec["category"],
            )
            .first()
        )
        if dup is not None:
            duplicates_skipped += 1
            continue

        ev = _match_flow(db, rec, tolerance_s=tolerance_s, session_id=session_id)
        db.add(SignatureAlert(
            sensor="zeek",
            event_id=ev.id if ev else None,
            flow_id=ev.flow_id if ev else None,
            session_id=session_id,
            timestamp=rec["timestamp"],
            src_ip=rec["src_ip"],
            dst_ip=rec["dst_ip"],
            src_port=rec["src_port"],
            dst_port=rec["dst_port"],
            protocol=rec["protocol"],
            community_id=rec["community_id"],
            signature_id=rec["uid"],
            signature_desc=rec["summary"],
            category=rec["category"],
            severity=rec["severity"],
            metadata_json=rec["metadata"],
        ))
        stored += 1
        if ev is not None:
            correlated += 1
            touched.add(ev.id)
            db.add(EventEvidence(
                event_id=ev.id,
                flow_id=ev.flow_id,
                source="zeek",
                evidence_type="behaviour",
                indicator_value=rec["uid"],
                proposed_category=rec["category"],
                evidence_timestamp=rec["timestamp"],
                retrieved_at=datetime.now(timezone.utc),
                observations_json=[rec["summary"]],
                limitations="Metadata observation only; encrypted payloads are never claimed visible.",
                source_ref=f"zeek:{rec['log_type']}:{rec['uid'] or ''}",
                feed_lineage="zeek",
            ))
        else:
            unmatched += 1

    db.commit()
    for eid in touched:
        ev = db.query(TrafficEvent).filter(TrafficEvent.id == eid).first()
        if not ev:
            continue
        ev_rows = db.query(EventEvidence).filter(EventEvidence.event_id == eid).all()
        sig_rows = db.query(SignatureAlert).filter(SignatureAlert.event_id == eid).all()
        ev_dicts = [
            {"source": r.source, "provider": r.source, "evidence_type": r.evidence_type, "hit": True, "proposed_category": r.proposed_category, "feed_lineage": r.feed_lineage}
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
        "touched_event_ids": sorted(touched),
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def analyze_pcap_with_zeek(
    pcap_path: Path,
    output_dir: Path | None = None,
    policy_path: Path | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    """Run genuine passive Zeek offline PCAP analysis (`-r`), preferring native then WSL2."""
    env = check_zeek_environment(use_cache=False)
    if not env["installed"]:
        return {"ok": False, "error": "zeek_not_installed", "logs": {}}

    pcap = Path(pcap_path).resolve()
    if not pcap.exists():
        return {"ok": False, "error": f"pcap_not_found:{pcap}", "logs": {}}

    policy = Path(policy_path).resolve() if policy_path else DEFAULT_ZEEK_POLICY
    use_policy = policy.exists() and policy.is_file()
    bin_path = env.get("binary_path") or env.get("native_path") or "/opt/zeek/bin/zeek"

    out = Path(output_dir).resolve() if output_dir else pcap.parent / "zeek_out"
    out.mkdir(parents=True, exist_ok=True)
    for existing in out.glob("*.log"):
        existing.unlink()

    t0 = time.perf_counter()
    if env["native_installed"] and env["native_path"]:
        cmd = [env["native_path"], "-r", str(pcap), "-C"]
        if use_policy:
            cmd.append(str(policy))
        cmd.extend(["LogAscii::use_json=T", "LogAscii::json_timestamps=JSON::TS_ISO8601"])
        cwd = str(out)
    else:
        distro = env.get("wsl_distro") or "Ubuntu"
        wsl_pcap = _win_to_wsl_path(pcap)
        wsl_out = _win_to_wsl_path(out)
        pol_arg = f" '{_win_to_wsl_path(policy)}'" if use_policy else ""
        cmd = [
            "wsl", "-d", distro, "-u", "root", "--", "bash", "-c",
            f"cd '{wsl_out}' && '{bin_path}' -r '{wsl_pcap}' -C{pol_arg} 'LogAscii::use_json=T' 'LogAscii::json_timestamps=JSON::TS_ISO8601'",
        ]
        cwd = None

    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "zeek_timeout", "logs": {}}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:300], "logs": {}}

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    logs: dict[str, list[str]] = {}
    for lf in SUPPORTED_ZEEK_LOGS:
        lp = out / lf
        if lp.exists():
            logs[lf] = lp.read_text(encoding="utf-8", errors="ignore").splitlines()
    return {
        "ok": proc.returncode == 0 and bool(logs),
        "returncode": proc.returncode,
        "install_mode": env["install_mode"],
        "wsl_distro": env.get("wsl_distro"),
        "binary_path": bin_path,
        "policy_used": str(policy) if use_policy else None,
        "version": env["version"],
        "output_dir": str(out),
        "log_counts": {k: len(v) for k, v in logs.items()},
        "logs": logs,
        "latency_ms": latency_ms,
        "stderr_tail": (proc.stderr or "")[-400:] if proc.returncode != 0 else "",
    }
