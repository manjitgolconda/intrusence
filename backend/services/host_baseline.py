"""
Host Behavioural Baseline Engine (Phase 6).

Learns per-host normal behaviour strictly from reviewed or high-confidence benign traffic
with explicit anti-poisoning guards, minimum observation requirements, sliding expiration
windows, and drift indicators.

Safety invariants:
  - Anomalous, suspicious, or low-confidence flows NEVER update a host baseline.
  - Repeated suspicious traffic is NEVER automatically promoted to benign merely
    because it occurs frequently.
  - Baselines require MIN_OBSERVATIONS (default 20) before asserting familiarity.
"""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import HostBaseline
from backend.utils.datetime_utils import serialize_utc

MIN_OBSERVATIONS = 20
DEFAULT_WINDOW_DAYS = 14
MAX_TRACKED_PORTS = 50
MAX_TRACKED_ENDPOINTS = 100
BENIGN_PROB_ADMISSION_THRESHOLD = 0.90
ANOMALY_SCORE_ADMISSION_CEILING = 60.0


def _is_private_or_local(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _ensure_aware_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _increment_counter_dict(d: dict[str, int] | None, key: str, max_keys: int) -> dict[str, int]:
    out = dict(d or {})
    out[key] = int(out.get(key, 0)) + 1
    if len(out) > max_keys:
        # Keep most frequent entries deterministically
        sorted_items = sorted(out.items(), key=lambda kv: kv[1], reverse=True)[:max_keys]
        out = dict(sorted_items)
    return out


class HostBaselineService:
    """Thread-safe SQLite-backed host behavioural baseline manager."""

    def __init__(
        self,
        min_observations: int = MIN_OBSERVATIONS,
        window_days: int = DEFAULT_WINDOW_DAYS,
    ) -> None:
        self.min_observations = min_observations
        self.window_days = window_days

    def observe_benign_flow(
        self,
        db: Session | None,
        flow_meta: dict[str, Any],
        benign_probability: float,
        anomaly_score: float,
        analyst_verified: bool = False,
        now_utc: datetime | None = None,
        commit: bool = False,
    ) -> bool:
        """
        Update a host's baseline ONLY when the flow is corroborated benign.
        Returns True if the baseline was updated, False if rejected by anti-poisoning guard.
        """
        if db is None:
            return False

        src_ip = flow_meta.get("src_ip")
        if not src_ip:
            return False

        # Anti-poisoning gate: never learn from suspicious, anomalous, or uncertain flows
        if not analyst_verified:
            if float(benign_probability) < BENIGN_PROB_ADMISSION_THRESHOLD:
                return False
            if float(anomaly_score) >= ANOMALY_SCORE_ADMISSION_CEILING:
                return False

        now = _ensure_aware_utc(now_utc)
        proto = str(flow_meta.get("protocol") or "TCP").upper()
        dst_ip = str(flow_meta.get("dst_ip") or "")
        dst_port = str(flow_meta.get("dst_port") if flow_meta.get("dst_port") is not None else 0)
        total_bytes = float(
            (flow_meta.get("fwd_bytes") or 0) + (flow_meta.get("bwd_bytes") or 0)
            or flow_meta.get("byte_count") or 0
        )
        total_pkts = float(
            (flow_meta.get("fwd_packets") or 0) + (flow_meta.get("bwd_packets") or 0)
            or flow_meta.get("packet_count") or 0
        )
        is_outbound = _is_private_or_local(src_ip) and not _is_private_or_local(dst_ip)
        hour_key = str(now.hour)

        rec = db.query(HostBaseline).filter(HostBaseline.ip_address == src_ip).first()
        if rec is None or (rec.expires_at and _ensure_aware_utc(rec.expires_at) < now):
            if rec is None:
                rec = HostBaseline(ip_address=src_ip, window_days=self.window_days)
                db.add(rec)
            # Reset counters cleanly on new or expired baseline
            rec.observation_count = 0
            rec.status = "LEARNING"
            rec.typical_protocols = {}
            rec.typical_ports = {}
            rec.frequent_endpoints = {}
            rec.active_hours = {}
            rec.avg_bytes_per_flow = 0.0
            rec.std_bytes_per_flow = 0.0
            rec.m2_bytes_per_flow = 0.0
            rec.avg_packets_per_flow = 0.0
            rec.avg_conn_per_5m = 0.0
            rec.outbound_ratio = 0.5
            rec.outbound_count = 0
            rec.drift_score = 0.0
            rec.first_observed = now

        n = int(rec.observation_count or 0) + 1
        rec.observation_count = n

        # Welford online mean/std for flow bytes
        delta = total_bytes - float(rec.avg_bytes_per_flow or 0.0)
        new_mean = float(rec.avg_bytes_per_flow or 0.0) + delta / n
        new_m2 = float(rec.m2_bytes_per_flow or 0.0) + delta * (total_bytes - new_mean)
        rec.avg_bytes_per_flow = round(new_mean, 2)
        rec.m2_bytes_per_flow = round(new_m2, 2)
        rec.std_bytes_per_flow = round(math.sqrt(new_m2 / (n - 1)), 2) if n > 1 else 0.0

        # Online mean for packet count
        prev_pkt_mean = float(rec.avg_packets_per_flow or 0.0)
        rec.avg_packets_per_flow = round(prev_pkt_mean + (total_pkts - prev_pkt_mean) / n, 2)

        # Outbound ratio
        out_cnt = int(rec.outbound_count or 0) + (1 if is_outbound else 0)
        rec.outbound_count = out_cnt
        rec.outbound_ratio = round(out_cnt / n, 4)

        rec.typical_protocols = _increment_counter_dict(rec.typical_protocols, proto, 10)
        rec.typical_ports = _increment_counter_dict(rec.typical_ports, dst_port, MAX_TRACKED_PORTS)
        if dst_ip:
            rec.frequent_endpoints = _increment_counter_dict(rec.frequent_endpoints, dst_ip, MAX_TRACKED_ENDPOINTS)
        rec.active_hours = _increment_counter_dict(rec.active_hours, hour_key, 24)

        rec.last_updated = now
        rec.expires_at = now + timedelta(days=int(rec.window_days or self.window_days))
        rec.status = "ESTABLISHED" if n >= self.min_observations else "LEARNING"

        # Estimate average 5-minute connection rate across observed span
        span_5m = max((now - _ensure_aware_utc(rec.first_observed)).total_seconds() / 300.0, 1.0)
        rec.avg_conn_per_5m = round(n / span_5m, 2)

        if commit:
            db.commit()
        return True

    def evaluate_host_deviation(
        self,
        db: Session | None,
        src_ip: str | None,
        dst_ip: str | None = None,
        dst_port: int | None = None,
        protocol: str | None = None,
        total_bytes: float = 0.0,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """
        Compare an observed flow against the host's established benign baseline.
        Returns familiarity/corroboration status and explicit drift indicators.
        """
        if db is None or not src_ip:
            return {
                "baseline_status": "UNAVAILABLE",
                "baseline_evidence": "UNCERTAIN_NO_BASELINE",
                "observation_count": 0,
                "corroborated_benign": False,
                "drift_indicators": [],
                "drift_score": 0.0,
            }

        now = _ensure_aware_utc(now_utc)
        rec = db.query(HostBaseline).filter(HostBaseline.ip_address == src_ip).first()
        if rec is None:
            return {
                "baseline_status": "NONE",
                "baseline_evidence": "UNCERTAIN_NO_BASELINE",
                "observation_count": 0,
                "corroborated_benign": False,
                "drift_indicators": ["no_established_baseline_for_host"],
                "drift_score": 0.0,
            }

        if rec.expires_at and _ensure_aware_utc(rec.expires_at) < now:
            return {
                "baseline_status": "EXPIRED",
                "baseline_evidence": "UNCERTAIN_NO_BASELINE",
                "observation_count": int(rec.observation_count or 0),
                "corroborated_benign": False,
                "drift_indicators": ["baseline_window_expired"],
                "drift_score": 0.0,
            }

        obs = int(rec.observation_count or 0)
        if obs < self.min_observations or rec.status != "ESTABLISHED":
            return {
                "baseline_status": "LEARNING",
                "baseline_evidence": "UNCERTAIN_NO_BASELINE",
                "observation_count": obs,
                "corroborated_benign": False,
                "drift_indicators": [f"baseline_learning_{obs}_of_{self.min_observations}"],
                "drift_score": 0.0,
            }

        drift_indicators: list[str] = []
        penalty = 0.0

        proto = (protocol or "").upper()
        if proto and proto not in (rec.typical_protocols or {}):
            drift_indicators.append(f"unseen_protocol:{proto}")
            penalty += 0.30

        port_key = str(dst_port) if dst_port is not None else ""
        if port_key and port_key not in (rec.typical_ports or {}):
            drift_indicators.append(f"unseen_dst_port:{port_key}")
            penalty += 0.25

        if dst_ip and dst_ip not in (rec.frequent_endpoints or {}):
            drift_indicators.append(f"unseen_endpoint:{dst_ip}")
            penalty += 0.20

        mean_b = float(rec.avg_bytes_per_flow or 0.0)
        std_b = max(float(rec.std_bytes_per_flow or 0.0), 1024.0)
        if total_bytes > 0 and mean_b > 0 and total_bytes > mean_b + 4.0 * std_b:
            drift_indicators.append(f"elevated_flow_bytes:{int(total_bytes)}_vs_avg_{int(mean_b)}")
            penalty += 0.25

        hour_key = str(now.hour)
        if hour_key not in (rec.active_hours or {}):
            drift_indicators.append(f"unusual_operating_hour_utc:{hour_key}")
            penalty += 0.15

        drift_score = round(min(1.0, penalty), 3)
        # Corroborate benign ONLY when protocol + port/endpoint match and no high drift
        corroborated = drift_score <= 0.20 and proto in (rec.typical_protocols or {})

        return {
            "baseline_status": "ESTABLISHED",
            "baseline_evidence": "CONFIRMS_NORMAL" if corroborated else "CONFIRMS_UNUSUAL",
            "observation_count": obs,
            "corroborated_benign": corroborated,
            "drift_indicators": drift_indicators,
            "drift_score": drift_score,
            "avg_bytes_per_flow": rec.avg_bytes_per_flow,
            "avg_packets_per_flow": rec.avg_packets_per_flow,
            "outbound_ratio": rec.outbound_ratio,
        }

    def list_baselines(self, db: Session, limit: int = 200) -> list[dict[str, Any]]:
        rows = (
            db.query(HostBaseline)
            .order_by(HostBaseline.observation_count.desc(), HostBaseline.last_updated.desc())
            .limit(limit)
            .all()
        )
        now = datetime.now(timezone.utc)
        out: list[dict[str, Any]] = []
        for r in rows:
            expired = bool(r.expires_at and _ensure_aware_utc(r.expires_at) < now)
            status = "EXPIRED" if expired else r.status
            out.append({
                "ip_address": r.ip_address,
                "observation_count": int(r.observation_count or 0),
                "min_observations_required": self.min_observations,
                "status": status,
                "typical_protocols": r.typical_protocols or {},
                "typical_ports": dict(sorted((r.typical_ports or {}).items(), key=lambda kv: kv[1], reverse=True)[:10]),
                "frequent_endpoints_count": len(r.frequent_endpoints or {}),
                "top_endpoints": dict(sorted((r.frequent_endpoints or {}).items(), key=lambda kv: kv[1], reverse=True)[:5]),
                "avg_bytes_per_flow": r.avg_bytes_per_flow,
                "std_bytes_per_flow": r.std_bytes_per_flow,
                "avg_packets_per_flow": r.avg_packets_per_flow,
                "avg_conn_per_5m": r.avg_conn_per_5m,
                "outbound_ratio": r.outbound_ratio,
                "window_days": r.window_days,
                "drift_score": r.drift_score,
                "first_observed": serialize_utc(r.first_observed),
                "last_updated": serialize_utc(r.last_updated),
                "expires_at": serialize_utc(r.expires_at),
            })
        return out


# Process-wide singleton
host_baseline_service = HostBaselineService()
