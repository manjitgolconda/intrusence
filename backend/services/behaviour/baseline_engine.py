"""
Phase 3 & 5 — Adaptive Robust Behaviour Baseline Engine with Anti-Poisoning & Versioning.

Computes robust per-asset baselines (median, IQR, MAD, P95, mean, std) across bounded
short-term (24h) and long-term (14d) rolling windows for 12 traffic characteristics.

Lifecycle states:
  INSUFFICIENT_HISTORY | LEARNING | ESTABLISHED | DRIFT_DETECTED | STALE | DISABLED

Anti-poisoning invariants:
  - Demo/simulation/synthetic provenance is NEVER admitted.
  - Known/suspected attacks, signature matches, malicious IOC hits, invalid features,
    unavailable ML states, unresolved high-risk (>=50), or uncorroborated anomalies
    are quarantined in `baseline_quarantine` and NEVER update baselines.
  - Repeated suspicious traffic or frequent destinations are NEVER auto-whitelisted.
"""

from __future__ import annotations

import ipaddress
import math
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import (
    AssetBaseline,
    BaselineQuarantine,
    BaselineVersionHistory,
    TrafficEvent,
)
from backend.utils.datetime_utils import serialize_utc

DEFAULT_MIN_OBSERVATIONS = 20
INSUFFICIENT_CUTOFF = 5
DEFAULT_SHORT_WINDOW_HOURS = 24
DEFAULT_LONG_WINDOW_DAYS = 14
MAX_RESERVOIR_LEN = 256
MAX_TRACKED_KEYS = 60
BENIGN_PROB_MIN = 0.90
ANOMALY_SCORE_MAX = 60.0
DRIFT_THRESHOLD = 0.45

BASELINE_METRICS: tuple[str, ...] = (
    "pkt_rate",
    "byte_rate",
    "upload_bytes",
    "download_bytes",
    "flow_duration_s",
    "conn_per_5m",
    "dns_queries_per_5m",
    "outbound_ratio",
    "unique_peers_per_5m",
    "tcp_completion_rate",
)

ATTACK_DECISIONS = {
    "KNOWN_ATTACK_PREDICTION",
    "STRONG_SUSPECTED_ATTACK",
    "SUSPECTED_KNOWN_ATTACK",
    "SIGNATURE_MATCHED_THREAT",
    "INTELLIGENCE_CORROBORATED_THREAT",
}

INVALID_DECISIONS = {
    "INVALID_FEATURES",
    "MODEL_UNAVAILABLE",
    "INFERENCE_UNAVAILABLE",
}


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _is_internal(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0].strip())
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * pct
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo))


def robust_stats(values: list[float]) -> dict[str, float | int]:
    """Compute exact median, Q1, Q3, IQR, MAD (1.4826x scaled), P95, mean, and std."""
    clean = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if not clean:
        return {"n": 0, "median": 0.0, "q1": 0.0, "q3": 0.0, "iqr": 0.0, "mad": 0.0, "p95": 0.0, "mean": 0.0, "std": 0.0}
    s = sorted(clean)
    n = len(s)
    med = float(statistics.median(s))
    q1 = _percentile(s, 0.25)
    q3 = _percentile(s, 0.75)
    iqr = max(0.0, q3 - q1)
    abs_devs = sorted(abs(x - med) for x in s)
    raw_mad = float(statistics.median(abs_devs))
    mad = raw_mad * 1.4826
    p95 = _percentile(s, 0.95)
    mean = sum(s) / n
    std = math.sqrt(sum((x - mean) ** 2 for x in s) / (n - 1)) if n > 1 else 0.0
    return {
        "n": n,
        "median": round(med, 4),
        "q1": round(q1, 4),
        "q3": round(q3, 4),
        "iqr": round(iqr, 4),
        "mad": round(mad, 4),
        "p95": round(p95, 4),
        "mean": round(mean, 4),
        "std": round(std, 4),
    }


def check_baseline_admission(
    *,
    data_source: str,
    decision: str | None = None,
    enriched_decision: str | None = None,
    benign_probability: float | None = None,
    anomaly_score: float | None = None,
    risk_score: int | float | None = None,
    has_signature_alert: bool = False,
    has_malicious_ioc: bool = False,
    analyst_verified: bool = False,
) -> tuple[bool, str]:
    """
    Phase 5 Anti-Poisoning Admission Gate.
    Returns (admitted, reason). Never admits synthetic, invalid, attack, signature,
    malicious-IOC, or unresolved high-risk observations into trusted baselines.
    """
    src = (data_source or "live").lower()
    if src in ("demo", "simulation", "synthetic"):
        return False, "synthetic_or_demo_provenance"

    dec = (decision or "").upper()
    enr = (enriched_decision or "").upper()

    if dec in INVALID_DECISIONS or enr in INVALID_DECISIONS:
        return False, f"invalid_or_unavailable_ml:{dec or enr}"

    if has_signature_alert:
        return False, "signature_correlated_threat"

    if has_malicious_ioc:
        return False, "malicious_ioc_match"

    if dec in ATTACK_DECISIONS or enr in ATTACK_DECISIONS:
        return False, f"attack_or_threat_decision:{enr if enr in ATTACK_DECISIONS else dec}"

    if not analyst_verified:
        if risk_score is not None and float(risk_score) >= 50.0:
            return False, f"unresolved_high_risk:{int(risk_score)}"
        if dec in ("SUSPICIOUS_BEHAVIOUR", "UNCLASSIFIED_ANOMALY"):
            return False, f"suspicious_or_unclassified:{dec}"
        if benign_probability is not None and float(benign_probability) < BENIGN_PROB_MIN:
            return False, f"low_benign_probability:{float(benign_probability):.3f}"
        if anomaly_score is not None and float(anomaly_score) >= ANOMALY_SCORE_MAX:
            return False, f"high_anomaly_score:{float(anomaly_score):.1f}"

    return True, "admitted_corroborated_benign"


def _bump_dict(d: dict[str, int] | None, key: str, max_keys: int = MAX_TRACKED_KEYS) -> dict[str, int]:
    out = dict(d or {})
    out[key] = int(out.get(key, 0)) + 1
    if len(out) > max_keys:
        out = dict(sorted(out.items(), key=lambda kv: kv[1], reverse=True)[:max_keys])
    return out


def _extract_flow_metrics(flow_meta: dict[str, Any], features: dict[str, Any] | None = None) -> dict[str, float]:
    f = features or {}
    dur_s = float(flow_meta.get("duration_s") if flow_meta.get("duration_s") is not None else (float(f.get("Flow Duration", 0) or 0) / 1e6))
    dur_s = max(0.0, dur_s)
    fwd_b = float(flow_meta.get("fwd_bytes") or f.get("Total Length of Fwd Packets") or 0.0)
    bwd_b = float(flow_meta.get("bwd_bytes") or f.get("Total Length of Bwd Packets") or 0.0)
    total_b = fwd_b + bwd_b
    pkt_rate = float(f.get("Flow Packets/s") or 0.0)
    byte_rate = float(f.get("Flow Bytes/s") or 0.0)
    if pkt_rate == 0.0 and dur_s > 0:
        pkts = float((flow_meta.get("fwd_packets") or 0) + (flow_meta.get("bwd_packets") or 0))
        pkt_rate = pkts / dur_s
    if byte_rate == 0.0 and dur_s > 0:
        byte_rate = total_b / dur_s
    outbound_ratio = (fwd_b / total_b) if total_b > 0 else 0.5
    state = str(flow_meta.get("state") or "").upper()
    proto = str(flow_meta.get("protocol") or "TCP").upper()
    tcp_complete = 1.0 if (proto == "TCP" and state in ("CLOSED", "ESTABLISHED", "CLOSING")) else (0.0 if proto == "TCP" else 1.0)
    dst_port = int(flow_meta.get("dst_port") or 0)
    return {
        "pkt_rate": round(pkt_rate, 4),
        "byte_rate": round(byte_rate, 4),
        "upload_bytes": round(fwd_b, 2),
        "download_bytes": round(bwd_b, 2),
        "flow_duration_s": round(dur_s, 4),
        "outbound_ratio": round(outbound_ratio, 4),
        "tcp_completion_rate": tcp_complete,
        "is_dns": 1.0 if dst_port == 53 else 0.0,
    }


def _compute_drift(short_stats: dict[str, Any], long_stats: dict[str, Any]) -> tuple[float, dict[str, Any]]:
    """Measure robust shift between short-window (24h) and long-window (14d) baselines."""
    shifts: dict[str, float] = {}
    for metric in ("byte_rate", "pkt_rate", "upload_bytes", "outbound_ratio"):
        s_m = short_stats.get(metric) or {}
        l_m = long_stats.get(metric) or {}
        if int(s_m.get("n") or 0) < 5 or int(l_m.get("n") or 0) < DEFAULT_MIN_OBSERVATIONS:
            continue
        s_med = float(s_m.get("median") or 0.0)
        l_med = float(l_m.get("median") or 0.0)
        min_scale = 0.05 if metric == "outbound_ratio" else 1.0
        scale = max(float(l_m.get("mad") or 0.0), float(l_m.get("iqr") or 0.0), abs(l_med) * 0.25, min_scale)
        z = abs(s_med - l_med) / scale
        shifts[metric] = round(min(1.0, z / 4.0), 3)
    if not shifts:
        return 0.0, {"compared_metrics": 0, "shifts": {}}
    score = round(max(shifts.values()), 3)
    return score, {"compared_metrics": len(shifts), "shifts": shifts}


def _snapshot_baseline(b: AssetBaseline) -> dict[str, Any]:
    return {
        "asset_ip": b.asset_ip,
        "provenance": b.provenance,
        "version": b.version,
        "status": b.status,
        "observation_count": b.observation_count,
        "unique_peers_count": b.unique_peers_count,
        "short_window_hours": b.short_window_hours,
        "long_window_days": b.long_window_days,
        "min_observations": b.min_observations,
        "short_window_stats_json": b.short_window_stats_json,
        "long_window_stats_json": b.long_window_stats_json,
        "common_protocols_json": b.common_protocols_json,
        "common_dst_ports_json": b.common_dst_ports_json,
        "frequent_destinations_json": b.frequent_destinations_json,
        "active_hours_json": b.active_hours_json,
        "drift_score": b.drift_score,
        "drift_summary_json": b.drift_summary_json,
    }


def _save_version(db: Session, b: AssetBaseline, reason: str, actor: str = "system") -> None:
    db.add(BaselineVersionHistory(
        baseline_id=b.id,
        asset_ip=b.asset_ip,
        version=b.version,
        status=b.status,
        snapshot_json=_snapshot_baseline(b),
        change_reason=reason,
        actor=actor,
    ))


class AdaptiveBaselineEngine:
    def __init__(
        self,
        min_observations: int = DEFAULT_MIN_OBSERVATIONS,
        short_window_hours: int = DEFAULT_SHORT_WINDOW_HOURS,
        long_window_days: int = DEFAULT_LONG_WINDOW_DAYS,
    ) -> None:
        self.min_observations = int(min_observations)
        self.short_window_hours = int(short_window_hours)
        self.long_window_days = int(long_window_days)

    def _effective_status(self, b: AssetBaseline, now: datetime) -> str:
        if b.status == "DISABLED":
            return "DISABLED"
        if b.expires_at and _ensure_utc(b.expires_at) < now:
            return "STALE"
        n = int(b.observation_count or 0)
        if n < INSUFFICIENT_CUTOFF:
            return "INSUFFICIENT_HISTORY"
        if n < int(b.min_observations or self.min_observations):
            return "LEARNING"
        if float(b.drift_score or 0.0) >= DRIFT_THRESHOLD:
            return "DRIFT_DETECTED"
        return "ESTABLISHED"

    def observe_flow(
        self,
        db: Session | None,
        flow_meta: dict[str, Any],
        features: dict[str, Any] | None = None,
        *,
        data_source: str = "live",
        decision: str | None = None,
        enriched_decision: str | None = None,
        benign_probability: float | None = None,
        anomaly_score: float | None = None,
        risk_score: int | float | None = None,
        has_signature_alert: bool = False,
        has_malicious_ioc: bool = False,
        analyst_verified: bool = False,
        event_id: int | None = None,
        now_utc: datetime | None = None,
        commit: bool = False,
    ) -> dict[str, Any]:
        """Admit corroborated benign flow into AssetBaseline OR quarantine in BaselineQuarantine."""
        if db is None:
            return {"admitted": False, "reason": "no_db"}

        ip = str(flow_meta.get("src_ip") or "").strip()
        if not ip:
            return {"admitted": False, "reason": "missing_ip"}

        src_norm = (data_source or "live").lower()
        now = _ensure_utc(now_utc)

        admitted, reason = check_baseline_admission(
            data_source=src_norm,
            decision=decision,
            enriched_decision=enriched_decision,
            benign_probability=benign_probability,
            anomaly_score=anomaly_score,
            risk_score=risk_score,
            has_signature_alert=has_signature_alert,
            has_malicious_ioc=has_malicious_ioc,
            analyst_verified=analyst_verified,
        )

        rec = (
            db.query(AssetBaseline)
            .filter(AssetBaseline.asset_ip == ip, AssetBaseline.provenance == src_norm)
            .first()
        )

        if not admitted:
            if src_norm not in ("demo", "simulation", "synthetic"):
                db.add(BaselineQuarantine(
                    event_id=event_id,
                    flow_id=flow_meta.get("flow_id"),
                    asset_ip=ip,
                    data_source=src_norm,
                    reason=reason,
                    decision=enriched_decision or decision,
                    risk_score=int(risk_score) if risk_score is not None else None,
                    timestamp=now,
                ))
                if rec is not None:
                    rec.quarantined_count = int(rec.quarantined_count or 0) + 1
                if commit:
                    db.commit()
            return {"admitted": False, "reason": reason, "quarantined": src_norm not in ("demo", "simulation", "synthetic")}

        if rec is None:
            rec = AssetBaseline(
                asset_ip=ip,
                asset_key=f"{src_norm}:{ip}",
                provenance=src_norm,
                version=1,
                status="INSUFFICIENT_HISTORY",
                short_window_hours=self.short_window_hours,
                long_window_days=self.long_window_days,
                min_observations=self.min_observations,
                observation_count=0,
                unique_peers_count=0,
                short_window_stats_json={"_samples": {}},
                long_window_stats_json={"_samples": {}},
                common_protocols_json={},
                common_dst_ports_json={},
                frequent_destinations_json={},
                active_hours_json={},
                first_observed=now,
                last_updated=now,
                expires_at=now + timedelta(days=self.long_window_days),
            )
            db.add(rec)
            db.flush()

        if rec.status == "DISABLED":
            return {"admitted": False, "reason": "baseline_disabled"}

        prev_status = rec.status
        # Reset cleanly if stale/expired
        if rec.expires_at and _ensure_utc(rec.expires_at) < now:
            rec.version = int(rec.version or 1) + 1
            rec.observation_count = 0
            rec.short_window_stats_json = {"_samples": {}}
            rec.long_window_stats_json = {"_samples": {}}
            rec.common_protocols_json = {}
            rec.common_dst_ports_json = {}
            rec.frequent_destinations_json = {}
            rec.active_hours_json = {}
            rec.drift_score = 0.0
            rec.first_observed = now
            _save_version(db, rec, "stale_window_reset")

        metrics = _extract_flow_metrics(flow_meta, features)
        n = int(rec.observation_count or 0) + 1
        rec.observation_count = n

        # Short-window (24h) & long-window (14d) bounded sample reservoirs
        short_store = dict(rec.short_window_stats_json or {})
        long_store = dict(rec.long_window_stats_json or {})
        short_samples = dict(short_store.get("_samples") or {})
        long_samples = dict(long_store.get("_samples") or {})
        ts_val = now.timestamp()
        short_cutoff = ts_val - (int(rec.short_window_hours or self.short_window_hours) * 3600.0)

        freeze_long = prev_status == "DRIFT_DETECTED"
        for mk in ("pkt_rate", "byte_rate", "upload_bytes", "download_bytes", "flow_duration_s", "outbound_ratio", "tcp_completion_rate"):
            val = float(metrics[mk])
            s_list = list(short_samples.get(mk) or [])
            s_list.append([round(ts_val, 1), val])
            s_list = [p for p in s_list if isinstance(p, list) and p[0] >= short_cutoff][-MAX_RESERVOIR_LEN:]
            short_samples[mk] = s_list
            short_store[mk] = robust_stats([p[1] for p in s_list])

            # Freeze long-window updates while DRIFT_DETECTED so sudden regime shifts
            # cannot overwrite the established reference baseline until analyst review.
            if not freeze_long:
                l_list = list(long_samples.get(mk) or [])
                l_list.append(val)
                l_list = l_list[-MAX_RESERVOIR_LEN:]
                long_samples[mk] = l_list
                long_store[mk] = robust_stats(l_list)

        # Estimate conn_per_5m, dns_queries_per_5m, unique_peers_per_5m
        dst_ip = str(flow_meta.get("dst_ip") or "")
        dst_port = str(flow_meta.get("dst_port") if flow_meta.get("dst_port") is not None else 0)
        proto = str(flow_meta.get("protocol") or "TCP").upper()

        rec.common_protocols_json = _bump_dict(rec.common_protocols_json, proto, 12)
        rec.common_dst_ports_json = _bump_dict(rec.common_dst_ports_json, dst_port, MAX_TRACKED_KEYS)
        if dst_ip:
            rec.frequent_destinations_json = _bump_dict(rec.frequent_destinations_json, dst_ip, MAX_TRACKED_KEYS)
        rec.active_hours_json = _bump_dict(rec.active_hours_json, str(now.hour), 24)
        rec.unique_peers_count = len(rec.frequent_destinations_json or {})

        span_5m = max((now - _ensure_utc(rec.first_observed)).total_seconds() / 300.0, 1.0)
        long_store["conn_per_5m"] = {"n": n, "median": round(n / span_5m, 3), "mean": round(n / span_5m, 3), "mad": round(max(1.0, n / span_5m * 0.5), 3), "iqr": 0.0, "p95": round(n / span_5m * 1.5, 3), "q1": 0.0, "q3": 0.0, "std": 0.0}
        dns_cnt = int((rec.common_dst_ports_json or {}).get("53") or 0)
        long_store["dns_queries_per_5m"] = {"n": n, "median": round(dns_cnt / span_5m, 3), "mean": round(dns_cnt / span_5m, 3), "mad": round(max(1.0, dns_cnt / span_5m * 0.5), 3), "iqr": 0.0, "p95": round(dns_cnt / span_5m * 1.5, 3), "q1": 0.0, "q3": 0.0, "std": 0.0}
        long_store["unique_peers_per_5m"] = {"n": n, "median": round(rec.unique_peers_count / span_5m, 3), "mean": round(rec.unique_peers_count / span_5m, 3), "mad": round(max(1.0, rec.unique_peers_count / span_5m * 0.5), 3), "iqr": 0.0, "p95": round(rec.unique_peers_count / span_5m * 1.5, 3), "q1": 0.0, "q3": 0.0, "std": 0.0}

        short_store["_samples"] = short_samples
        long_store["_samples"] = long_samples
        rec.short_window_stats_json = short_store
        rec.long_window_stats_json = long_store

        drift_score, drift_summary = _compute_drift(short_store, long_store)
        rec.drift_score = drift_score
        rec.drift_summary_json = drift_summary
        rec.last_updated = now
        rec.expires_at = now + timedelta(days=int(rec.long_window_days or self.long_window_days))
        rec.status = self._effective_status(rec, now)

        # Save versioned snapshot on state transitions or every 50 observations
        if rec.status != prev_status or n == 1 or n % 50 == 0:
            if rec.status != prev_status and n > 1:
                rec.version = int(rec.version or 1) + 1
            _save_version(db, rec, f"state_{prev_status}_to_{rec.status}" if rec.status != prev_status else f"periodic_n{n}")

        if commit:
            db.commit()
        return {"admitted": True, "reason": reason, "status": rec.status, "version": rec.version, "observation_count": n}

    def get_baseline(self, db: Session | None, ip: str | None, provenance: str = "live") -> AssetBaseline | None:
        if db is None or not ip:
            return None
        return (
            db.query(AssetBaseline)
            .filter(AssetBaseline.asset_ip == ip, AssetBaseline.provenance == (provenance or "live").lower())
            .first()
        )

    def review_baseline(
        self,
        db: Session,
        ip: str,
        action: str,
        actor: str = "analyst",
        provenance: str = "live",
        target_version: int | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        """Support analyst approve | disable | enable | reset | rollback."""
        rec = self.get_baseline(db, ip, provenance=provenance)
        if rec is None:
            raise ValueError(f"Baseline not found for {ip} ({provenance})")
        now = datetime.now(timezone.utc)
        act = (action or "").lower()

        if act == "disable":
            rec.status = "DISABLED"
            rec.version = int(rec.version or 1) + 1
            rec.reviewed_by = actor
            rec.reviewed_at = now
            _save_version(db, rec, f"analyst_disable:{note or ''}"[:120], actor=actor)
        elif act == "enable":
            rec.status = "LEARNING"
            rec.status = self._effective_status(rec, now)
            rec.version = int(rec.version or 1) + 1
            rec.reviewed_by = actor
            rec.reviewed_at = now
            _save_version(db, rec, f"analyst_enable:{note or ''}"[:120], actor=actor)
        elif act == "approve":
            rec.drift_score = 0.0
            rec.status = "ESTABLISHED" if int(rec.observation_count or 0) >= int(rec.min_observations or self.min_observations) else "LEARNING"
            rec.version = int(rec.version or 1) + 1
            rec.reviewed_by = actor
            rec.reviewed_at = now
            _save_version(db, rec, f"analyst_approve:{note or ''}"[:120], actor=actor)
        elif act == "reset":
            rec.version = int(rec.version or 1) + 1
            rec.observation_count = 0
            rec.unique_peers_count = 0
            rec.status = "INSUFFICIENT_HISTORY"
            rec.short_window_stats_json = {"_samples": {}}
            rec.long_window_stats_json = {"_samples": {}}
            rec.common_protocols_json = {}
            rec.common_dst_ports_json = {}
            rec.frequent_destinations_json = {}
            rec.active_hours_json = {}
            rec.drift_score = 0.0
            rec.drift_summary_json = None
            rec.reviewed_by = actor
            rec.reviewed_at = now
            rec.first_observed = now
            _save_version(db, rec, f"analyst_reset:{note or ''}"[:120], actor=actor)
        elif act == "rollback":
            if target_version is None:
                raise ValueError("target_version is required for rollback")
            hist = (
                db.query(BaselineVersionHistory)
                .filter(BaselineVersionHistory.baseline_id == rec.id, BaselineVersionHistory.version == int(target_version))
                .order_by(BaselineVersionHistory.id.desc())
                .first()
            )
            if hist is None:
                raise ValueError(f"Version {target_version} not found for {ip}")
            snap = hist.snapshot_json or {}
            rec.status = snap.get("status", "LEARNING")
            rec.observation_count = int(snap.get("observation_count") or 0)
            rec.unique_peers_count = int(snap.get("unique_peers_count") or 0)
            rec.short_window_stats_json = snap.get("short_window_stats_json")
            rec.long_window_stats_json = snap.get("long_window_stats_json")
            rec.common_protocols_json = snap.get("common_protocols_json")
            rec.common_dst_ports_json = snap.get("common_dst_ports_json")
            rec.frequent_destinations_json = snap.get("frequent_destinations_json")
            rec.active_hours_json = snap.get("active_hours_json")
            rec.drift_score = float(snap.get("drift_score") or 0.0)
            rec.drift_summary_json = snap.get("drift_summary_json")
            rec.version = int(rec.version or 1) + 1
            rec.reviewed_by = actor
            rec.reviewed_at = now
            _save_version(db, rec, f"rollback_to_v{target_version}", actor=actor)
        else:
            raise ValueError(f"Unsupported review action '{action}'")

        db.commit()
        return {"ok": True, "asset_ip": ip, "action": act, "status": rec.status, "version": rec.version}

    def bootstrap_from_benign_history(self, db: Session, provenance: str = "live", max_flows: int = 3000) -> dict[str, Any]:
        """Safely initialize AssetProfiles & AssetBaselines from historical corroborated benign TrafficEvents."""
        from backend.services.behaviour.asset_discovery import observe_asset_from_flow

        rows = (
            db.query(TrafficEvent)
            .filter(TrafficEvent.data_source == provenance, TrafficEvent.decision == "NORMAL_TRAFFIC")
            .order_by(TrafficEvent.timestamp.desc())
            .limit(max_flows)
            .all()
        )
        admitted = 0
        quarantined = 0
        for ev in reversed(rows):
            fmeta = {
                "flow_id": ev.flow_id,
                "src_ip": ev.source_ip,
                "dst_ip": ev.destination_ip,
                "src_port": ev.source_port,
                "dst_port": ev.destination_port,
                "protocol": ev.protocol,
                "fwd_bytes": ev.byte_count or 0,
                "bwd_bytes": 0,
                "fwd_packets": ev.packet_count or 0,
                "bwd_packets": 0,
                "duration_s": 0.0,
            }
            observe_asset_from_flow(db, fmeta, data_source=provenance, now_utc=_ensure_utc(ev.timestamp), commit=False)
            res = self.observe_flow(
                db, fmeta, None,
                data_source=provenance,
                decision=ev.decision,
                enriched_decision=ev.enriched_decision,
                benign_probability=ev.benign_probability,
                anomaly_score=ev.anomaly_score,
                risk_score=ev.risk_score,
                event_id=ev.id,
                now_utc=_ensure_utc(ev.timestamp),
                commit=False,
            )
            if res.get("admitted"):
                admitted += 1
            elif res.get("quarantined"):
                quarantined += 1
        db.commit()
        return {"scanned": len(rows), "admitted": admitted, "quarantined": quarantined, "provenance": provenance}

    def serialize_baseline(self, b: AssetBaseline | None) -> dict[str, Any] | None:
        if b is None:
            return None
        now = datetime.now(timezone.utc)
        eff_status = self._effective_status(b, now)

        def _strip_samples(store: dict[str, Any] | None) -> dict[str, Any]:
            return {k: v for k, v in (store or {}).items() if not k.startswith("_")}

        return {
            "id": b.id,
            "asset_ip": b.asset_ip,
            "provenance": b.provenance,
            "version": b.version,
            "status": eff_status,
            "short_window_hours": b.short_window_hours,
            "long_window_days": b.long_window_days,
            "min_observations": b.min_observations,
            "observation_count": b.observation_count,
            "unique_peers_count": b.unique_peers_count,
            "short_window_stats": _strip_samples(b.short_window_stats_json),
            "long_window_stats": _strip_samples(b.long_window_stats_json),
            "common_protocols": b.common_protocols_json or {},
            "common_dst_ports": dict(sorted((b.common_dst_ports_json or {}).items(), key=lambda kv: kv[1], reverse=True)[:15]),
            "frequent_destinations": dict(sorted((b.frequent_destinations_json or {}).items(), key=lambda kv: kv[1], reverse=True)[:15]),
            "active_hours": b.active_hours_json or {},
            "drift_score": round(float(b.drift_score or 0.0), 3),
            "drift_summary": b.drift_summary_json or {},
            "quarantined_count": int(b.quarantined_count or 0),
            "reviewed_by": b.reviewed_by,
            "reviewed_at": serialize_utc(b.reviewed_at) if b.reviewed_at else None,
            "first_observed": serialize_utc(b.first_observed),
            "last_updated": serialize_utc(b.last_updated),
            "expires_at": serialize_utc(b.expires_at) if b.expires_at else None,
        }


baseline_engine = AdaptiveBaselineEngine()
