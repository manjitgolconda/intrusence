"""
Phase 1 — Local IOC Database Provider (Offline-Capable SQLite Store).

Supports exact normalized matching for:
  ip, ip_port, domain, url, sha256, md5

Safety invariants:
  - Strict ip_port matching (an ip:port IOC NEVER matches unrelated ports on that IP).
  - Expired indicators are flagged as expired and NOT treated as active threats.
  - Duplicate-safe CSV/JSON bulk import with feed_version tracking and validation.
  - Continues providing cached intelligence during internet outages.
"""

from __future__ import annotations

import csv
import io
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import ThreatIndicator
from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.privacy import normalize_ip
from backend.utils.datetime_utils import serialize_utc


def _aware_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _parse_ioc_ts(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, datetime):
        return _aware_utc(raw) or fallback
    if isinstance(raw, str) and raw.strip():
        txt = raw.strip()
        for fmt in (None, "%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d %H:%M:%S"):
            try:
                if fmt is None:
                    dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
                else:
                    dt = datetime.strptime(txt, fmt)
                return _aware_utc(dt) or fallback
            except ValueError:
                continue
    return fallback


def _normalize_local_ioc(indicator_type: str, value: str, port: int | None = None) -> tuple[str, str, int | None] | None:
    itype = (indicator_type or "").strip().lower()
    raw = (value or "").strip()
    if not raw:
        return None
    if itype == "ip":
        nip = normalize_ip(raw)
        return ("ip", nip, None) if nip else None
    if itype == "ip_port":
        if ":" in raw:
            host, ps = raw.rsplit(":", 1)
            host_clean = host.strip("[]")
            nip = normalize_ip(host_clean)
            if nip and ps.isdigit() and 1 <= int(ps) <= 65535:
                parsed_p = int(ps)
                if port is not None and int(port) != parsed_p:
                    return None
                fmt = f"[{nip}]:{parsed_p}" if ":" in nip else f"{nip}:{parsed_p}"
                return ("ip_port", fmt, parsed_p)
        nip = normalize_ip(raw.strip("[]"))
        if not nip or port is None or not (1 <= int(port) <= 65535):
            return None
        fmt = f"[{nip}]:{int(port)}" if ":" in nip else f"{nip}:{int(port)}"
        return ("ip_port", fmt, int(port))
    if itype == "domain":
        return ("domain", raw.lower().rstrip("."), None)
    if itype == "url":
        return ("url", raw, None)
    if itype in ("sha256", "md5"):
        return (itype, raw.lower(), None)
    return None


class LocalIOCProvider(BaseTIProvider):
    name = "local_ioc"
    display_name = "Local IOC Database"
    supported_types = ("ip", "ip_port", "domain", "url", "sha256", "md5")
    feed_lineage = "local_ioc"
    requires_api_key = False
    calls_per_minute = 6000.0

    def __init__(self, enabled: bool = True) -> None:
        super().__init__(api_key="", enabled=enabled)

    def lookup(self, indicator_type: str, indicator_value: str) -> ProviderResult:
        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            status="ERROR",
            error="use_lookup_db_for_local_ioc",
        )

    def lookup_db(
        self,
        db: Session,
        indicator_type: str,
        indicator_value: str,
        port: int | None = None,
        now_utc: datetime | None = None,
    ) -> ProviderResult:
        t0 = time.perf_counter()
        if not self.enabled:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value, status="DISABLED"
            )

        norm = _normalize_local_ioc(indicator_type, indicator_value, port=port)
        if norm is None:
            return ProviderResult(
                provider=self.name,
                indicator_type=indicator_type,
                indicator_value=indicator_value,
                status="NOT_FOUND",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        itype, ival, iport = norm
        now = _aware_utc(now_utc) or datetime.now(timezone.utc)

        # Match exact indicator type/value (and exact port for ip_port)
        q = db.query(ThreatIndicator).filter(
            ThreatIndicator.indicator_type == itype,
            ThreatIndicator.indicator_value == ival,
        )
        if itype == "ip_port":
            q = q.filter(ThreatIndicator.port == iport)
        rows = q.order_by(ThreatIndicator.last_seen.desc(), ThreatIndicator.retrieved_at.desc()).all()

        if not rows:
            return ProviderResult(
                provider=self.name,
                indicator_type=itype,
                indicator_value=ival,
                status="NOT_FOUND",
                hit=False,
                feed_lineage=self.feed_lineage,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        active = []
        expired_rows = []
        for r in rows:
            exp = _aware_utc(r.expires_at)
            if r.status == "REVOKED":
                continue
            if r.status == "EXPIRED" or (exp is not None and exp <= now):
                expired_rows.append(r)
            else:
                active.append(r)

        if not active:
            r0 = expired_rows[0] if expired_rows else rows[0]
            return ProviderResult(
                provider=self.name,
                indicator_type=itype,
                indicator_value=ival,
                status="NOT_FOUND",
                hit=False,
                proposed_category=None,
                malware_family=r0.malware_family,
                expires_at=serialize_utc(r0.expires_at),
                observations=[f"Expired local IOC matched ({r0.threat_category}); excluded from active threat scoring."],
                limitations="Indicator is expired and must not be treated as a current threat without corroboration.",
                source_ref=r0.source_ref or "",
                feed_lineage=r0.feed_lineage or r0.provider,
                raw_normalized={"expired": True, "expired_indicator_id": r0.id, "threat_category": r0.threat_category},
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        best = active[0]
        obs = [f"Active local IOC match ({best.threat_category}) from {best.provider} [feed={best.feed_version or 'manual'}]."]
        if best.malware_family:
            obs.append(f"Associated malware family: {best.malware_family}.")
        if len(active) > 1:
            obs.append(f"{len(active)} active local IOC records matched this exact indicator.")

        return ProviderResult(
            provider=self.name,
            indicator_type=itype,
            indicator_value=ival,
            status="OK",
            hit=True,
            proposed_category=best.threat_category,
            malware_family=best.malware_family,
            provider_confidence=best.provider_confidence,
            evidence_type="ioc_match",
            evidence_timestamp=serialize_utc(best.last_seen or best.retrieved_at),
            expires_at=serialize_utc(best.expires_at),
            observations=obs,
            limitations="Local IOC match reflects imported feed snapshot; verify freshness and flow behaviour.",
            source_ref=best.source_ref or f"local_ioc:{best.id}",
            feed_lineage=best.feed_lineage or best.provider,
            raw_normalized={
                "indicator_id": best.id,
                "port": best.port,
                "feed_version": best.feed_version,
                "source_provider": best.provider,
                "active_matches": len(active),
            },
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def import_records(
        self,
        db: Session,
        records: list[dict[str, Any]],
        feed_version: str = "manual-v1",
        default_ttl_days: int = 30,
    ) -> dict[str, int]:
        """Duplicate-safe validated IOC import."""
        inserted = 0
        updated = 0
        rejected = 0
        now = datetime.now(timezone.utc)

        for rec in records:
            itype = str(rec.get("indicator_type") or rec.get("type") or "").strip().lower()
            raw_val = str(rec.get("indicator_value") or rec.get("value") or rec.get("ioc") or "").strip()
            raw_port = rec.get("port")
            port = int(raw_port) if (raw_port is not None and str(raw_port).isdigit()) else None

            norm = _normalize_local_ioc(itype, raw_val, port=port)
            if norm is None:
                rejected += 1
                continue
            n_type, n_val, n_port = norm
            provider = str(rec.get("provider") or "local_ioc").strip()[:50]
            threat_cat = str(rec.get("threat_category") or rec.get("category") or "unknown").strip()[:100]
            malware = str(rec.get("malware_family") or rec.get("malware") or "").strip()[:100] or None
            conf = float(rec["provider_confidence"]) if rec.get("provider_confidence") is not None else None
            src_ref = str(rec.get("source_ref") or "").strip()[:255] or None
            lineage = str(rec.get("feed_lineage") or provider).strip()[:64]

            exp_raw = rec.get("expires_at")
            if isinstance(exp_raw, str) and exp_raw.strip():
                try:
                    exp_dt = datetime.fromisoformat(exp_raw.strip().replace("Z", "+00:00"))
                except ValueError:
                    exp_dt = now + timedelta(days=default_ttl_days)
            elif isinstance(exp_raw, datetime):
                exp_dt = _aware_utc(exp_raw)
            else:
                exp_dt = now + timedelta(days=default_ttl_days)

            q = db.query(ThreatIndicator).filter(
                ThreatIndicator.indicator_type == n_type,
                ThreatIndicator.indicator_value == n_val,
                ThreatIndicator.provider == provider,
            )
            if n_type == "ip_port":
                q = q.filter(ThreatIndicator.port == n_port)
            existing = q.first()

            first_dt = _parse_ioc_ts(rec.get("first_seen"), now)
            last_dt = _parse_ioc_ts(rec.get("last_seen"), first_dt)

            if existing is None:
                db.add(ThreatIndicator(
                    indicator_type=n_type,
                    indicator_value=n_val,
                    port=n_port,
                    threat_category=threat_cat,
                    malware_family=malware,
                    provider=provider,
                    provider_confidence=conf,
                    first_seen=first_dt,
                    last_seen=last_dt,
                    retrieved_at=now,
                    expires_at=exp_dt,
                    status="ACTIVE",
                    source_ref=src_ref,
                    metadata_json=rec.get("metadata") if isinstance(rec.get("metadata"), dict) else None,
                    feed_version=feed_version,
                    feed_lineage=lineage,
                ))
                inserted += 1
            else:
                existing.threat_category = threat_cat
                existing.malware_family = malware or existing.malware_family
                existing.provider_confidence = conf if conf is not None else existing.provider_confidence
                existing.last_seen = max(_aware_utc(existing.last_seen) or last_dt, last_dt)
                existing.retrieved_at = now
                existing.expires_at = exp_dt
                existing.status = "ACTIVE"
                existing.source_ref = src_ref or existing.source_ref
                existing.feed_version = feed_version
                existing.feed_lineage = lineage
                updated += 1

        db.commit()
        self.last_sync_utc = serialize_utc(now, include_ms=True)
        return {"inserted": inserted, "updated": updated, "rejected": rejected, "feed_version": feed_version}

    def import_csv_text(self, db: Session, csv_text: str, feed_version: str = "csv-import") -> dict[str, int]:
        reader = csv.DictReader(io.StringIO(csv_text))
        return self.import_records(db, list(reader), feed_version=feed_version)
