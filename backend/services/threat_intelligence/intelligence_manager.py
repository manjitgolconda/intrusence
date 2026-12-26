"""
Threat Intelligence Manager — orchestrates Local IOC DB + AbuseIPDB + ThreatFox +
VirusTotal + GreyNoise + URLhaus, respecting privacy validation, caching, local-only
mode, per-provider enable toggles, and evidence correlation.
"""

from __future__ import annotations

import logging
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.config.settings import get_settings
from backend.db.models import (
    EnrichedClassification,
    EnrichmentJob,
    EventEvidence,
    SignatureAlert,
    ThreatIndicator,
    ThreatIntelligenceProvider,
    TrafficEvent,
)
from backend.services.threat_intelligence.abuseipdb_provider import AbuseIPDBProvider
from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.cache_manager import TICacheManager
from backend.services.threat_intelligence.evidence_correlator import correlate_evidence, persist_correlation_result
from backend.services.threat_intelligence.greynoise_provider import GreyNoiseProvider
from backend.services.threat_intelligence.local_ioc_provider import LocalIOCProvider
from backend.services.threat_intelligence.privacy import validate_external_indicator
from backend.services.threat_intelligence.threatfox_provider import ThreatFoxProvider
from backend.services.threat_intelligence.urlhaus_provider import URLhausProvider
from backend.services.threat_intelligence.virustotal_provider import VirusTotalProvider
from backend.utils.datetime_utils import serialize_utc

logger = logging.getLogger("ainids.ti.manager")


class IntelligenceManager:
    def __init__(self) -> None:
        settings = get_settings()
        self.enabled: bool = bool(settings.TI_ENABLED)
        self.local_only: bool = bool(settings.TI_LOCAL_ONLY)
        self.cache = TICacheManager(
            positive_ttl_s=settings.TI_CACHE_TTL_SECONDS,
            negative_ttl_s=settings.TI_NEGATIVE_CACHE_TTL_SECONDS,
        )
        self.local_ioc = LocalIOCProvider(enabled=True)
        self.providers: dict[str, BaseTIProvider] = {
            "local_ioc": self.local_ioc,
            "abuseipdb": AbuseIPDBProvider(api_key=settings.ABUSEIPDB_API_KEY, timeout_s=settings.TI_REQUEST_TIMEOUT_S),
            "threatfox": ThreatFoxProvider(api_key=settings.THREATFOX_API_KEY, timeout_s=settings.TI_REQUEST_TIMEOUT_S),
            "virustotal": VirusTotalProvider(api_key=settings.VIRUSTOTAL_API_KEY, timeout_s=settings.TI_REQUEST_TIMEOUT_S),
            "greynoise": GreyNoiseProvider(
                api_key=settings.GREYNOISE_API_KEY,
                timeout_s=settings.TI_REQUEST_TIMEOUT_S,
                enabled=settings.GREYNOISE_ENABLED,
                allow_anonymous=settings.GREYNOISE_ALLOW_ANONYMOUS,
                daily_budget=settings.GREYNOISE_DAILY_BUDGET,
            ),
            "urlhaus": URLhausProvider(api_key=settings.URLHAUS_API_KEY, timeout_s=settings.TI_REQUEST_TIMEOUT_S),
        }
        self._obs_lock = threading.Lock()
        self.skipped_reasons: Counter[str] = Counter()
        self.connectivity_tests_total = 0

    def _inc_skip(self, reason: str, prov: BaseTIProvider | None = None) -> None:
        with self._obs_lock:
            self.skipped_reasons[reason] += 1
        if prov is not None:
            prov.record_skip()

    def sync_provider_rows(self, db: Session) -> None:
        """Ensure DB rows exist and persist/hydrate telemetry without ever storing secrets."""
        for name, prov in self.providers.items():
            hs = prov.health_status()
            row = db.query(ThreatIntelligenceProvider).filter(ThreatIntelligenceProvider.name == name).first()
            mem_sync = None
            sync_raw = prov.last_sync_utc or prov.last_lookup_utc
            if sync_raw:
                try:
                    mem_sync = datetime.fromisoformat(str(sync_raw).replace("Z", "+00:00"))
                except ValueError:
                    mem_sync = None
            if row is None:
                row = ThreatIntelligenceProvider(
                    name=name,
                    display_name=hs["display_name"],
                    enabled=hs["enabled"],
                    configured=hs["configured"],
                    status=hs["status"],
                    last_sync=mem_sync,
                    last_error=hs["last_error"],
                    quota_remaining=hs["quota_remaining"],
                )
                db.add(row)
            else:
                prov.enabled = bool(row.enabled)
                if mem_sync is not None:
                    row.last_sync = mem_sync
                elif row.last_sync is not None and not prov.last_sync_utc:
                    prov.last_sync_utc = serialize_utc(row.last_sync, include_ms=True)
                if prov.quota_remaining is not None:
                    row.quota_remaining = prov.quota_remaining
                elif row.quota_remaining is not None:
                    prov.quota_remaining = row.quota_remaining
                row.configured = hs["configured"]
                row.status = prov.health_status()["status"]
                row.last_error = prov.last_error
        db.commit()

    def list_providers(self, db: Session | None = None) -> list[dict[str, Any]]:
        if db is not None:
            self.sync_provider_rows(db)
        return [p.health_status() for p in self.providers.values()]

    def set_provider_enabled(self, db: Session, name: str, enabled: bool) -> dict[str, Any]:
        prov = self.providers.get(name)
        if prov is None:
            raise KeyError(f"Unknown provider '{name}'")
        prov.enabled = bool(enabled)
        self.sync_provider_rows(db)
        row = db.query(ThreatIntelligenceProvider).filter(ThreatIntelligenceProvider.name == name).first()
        if row:
            row.enabled = bool(enabled)
            row.status = prov.health_status()["status"]
            db.commit()
        return prov.health_status()

    def test_provider(self, db: Session, name: str) -> dict[str, Any]:
        """Run safe connectivity check against a benign well-known public indicator (1.1.1.1)."""
        prov = self.providers.get(name)
        if prov is None:
            raise KeyError(f"Unknown provider '{name}'")
        if name == "local_ioc":
            cnt = db.query(ThreatIndicator).count()
            return {"provider": name, "ok": True, "status": "READY", "message": f"Local IOC DB reachable ({cnt} indicators)."}
        if not prov.is_configured():
            return {"provider": name, "ok": False, "status": "UNCONFIGURED", "message": "API key not configured in backend .env."}
        if self.local_only:
            return {"provider": name, "ok": False, "status": "DISABLED", "message": "Local-only mode is enabled (external lookups paused)."}
        test_ip = "8.8.8.8" if name == "greynoise" else "1.1.1.1"
        res = prov.lookup("ip", test_ip)
        prov.record_lookup_metrics(res, is_test=True)
        with self._obs_lock:
            self.connectivity_tests_total += 1
        if res.status in ("OK", "NOT_FOUND"):
            self.cache.set(db, prov.name, "ip", test_ip, res.hit, res.to_dict(), commit=False)
        self.sync_provider_rows(db)
        hs = prov.health_status()
        ok = res.status in ("OK", "NOT_FOUND")
        out = {
            "provider": name,
            "ok": ok,
            "status": res.status,
            "latency_ms": round(res.latency_ms, 2),
            "quota_remaining": res.quota_remaining,
            "message": "Provider reachable." if ok else (res.error or f"Status: {res.status}"),
        }
        if name == "greynoise":
            out.update({
                "test_ip": test_ip,
                "access_mode": hs.get("access_mode"),
                "access_mode_label": hs.get("access_mode_label"),
                "last_lookup": hs.get("last_lookup"),
                "response_status": (res.raw_normalized or {}).get("http_status") or hs.get("last_http_status"),
                "lookup_result": (res.observations[0] if res.observations else hs.get("last_result_summary")),
                "daily_budget": hs.get("daily_budget"),
                "daily_budget_remaining": hs.get("daily_budget_remaining"),
                "connectivity_verified": hs.get("connectivity_verified"),
            })
        return out

    def sync_threatfox_iocs(self, db: Session, days: int = 1, limit: int = 250) -> dict[str, Any]:
        """Synchronize recent live ThreatFox IOCs into the local SQLite IOC database."""
        prov = self.providers.get("threatfox")
        if not isinstance(prov, ThreatFoxProvider):
            return {"ok": False, "provider": "threatfox", "error": "provider_unavailable"}
        if self.local_only:
            return {"ok": False, "provider": "threatfox", "status": "DISABLED", "error": "local_only_mode_enabled"}
        fetched = prov.fetch_recent_iocs(days=days, limit=limit)
        if not fetched["ok"]:
            self.sync_provider_rows(db)
            return {
                "ok": False,
                "provider": "threatfox",
                "days": days,
                "status": fetched.get("status", "ERROR"),
                "error": fetched.get("error"),
                "total_available": 0,
                "fetched": 0,
                "inserted": 0,
                "updated": 0,
                "rejected": 0,
                "latency_ms": fetched.get("latency_ms", 0.0),
                "last_sync": prov.last_sync_utc,
            }
        records = fetched["records"]
        imp = self.local_ioc.import_records(db, records, feed_version=f"threatfox-api-{max(1, min(int(days), 7))}d")
        self.sync_provider_rows(db)
        return {
            "ok": True,
            "provider": "threatfox",
            "days": max(1, min(int(days), 7)),
            "status": "OK",
            "error": None,
            "total_available": fetched["total_available"],
            "fetched": len(records),
            "inserted": imp["inserted"],
            "updated": imp["updated"],
            "rejected": imp["rejected"],
            "feed_version": imp["feed_version"],
            "latency_ms": fetched["latency_ms"],
            "last_sync": prov.last_sync_utc,
        }

    def _lookup_provider_cached(
        self,
        db: Session,
        prov: BaseTIProvider,
        indicator_type: str,
        indicator_value: str,
    ) -> ProviderResult:
        cached = self.cache.get(db, prov.name, indicator_type, indicator_value)
        if cached is not None:
            return ProviderResult(
                provider=cached.get("provider", prov.name),
                indicator_type=cached.get("indicator_type", indicator_type),
                indicator_value=cached.get("indicator_value", indicator_value),
                status=cached.get("status", "OK" if cached.get("hit") else "NOT_FOUND"),
                hit=bool(cached.get("hit")),
                proposed_category=cached.get("proposed_category"),
                malware_family=cached.get("malware_family"),
                provider_confidence=cached.get("provider_confidence"),
                evidence_type=cached.get("evidence_type", "reputation"),
                evidence_timestamp=cached.get("evidence_timestamp"),
                expires_at=cached.get("expires_at"),
                observations=list(cached.get("observations") or []),
                limitations=str(cached.get("limitations") or ""),
                source_ref=str(cached.get("source_ref") or ""),
                feed_lineage=str(cached.get("feed_lineage") or prov.feed_lineage),
                raw_normalized=dict(cached.get("raw_normalized") or {}),
                quota_remaining=cached.get("quota_remaining"),
                cached=True,
                latency_ms=0.0,
            )

        res = prov.lookup(indicator_type, indicator_value)
        if res.status == "RATE_LIMITED" and str(res.error or "").startswith("local_rate_limit_wait_"):
            try:
                wait_s = float(str(res.error).replace("local_rate_limit_wait_", "").rstrip("s"))
            except ValueError:
                wait_s = 0.0
            if 0.0 < wait_s <= 2.5:
                import time as _time
                _time.sleep(wait_s + 0.05)
                res = prov.lookup(indicator_type, indicator_value)
        if res.status in ("OK", "NOT_FOUND"):
            self.cache.set(db, prov.name, indicator_type, indicator_value, res.hit, res.to_dict(), commit=False)
        return res

    def enrich_event(
        self,
        db: Session,
        event_id: int,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Enrich a TrafficEvent across Local IOC DB + eligible external providers + correlation."""
        ev = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()
        if ev is None:
            raise ValueError(f"Event {event_id} not found")

        ev.enrichment_status = "CHECKING"
        db.commit()

        # Candidate public indicators (prefer destination IP for outbound, also check source IP if public)
        candidates: list[tuple[str, str, int | None]] = []
        for ip_raw, port_raw in ((ev.destination_ip, ev.destination_port), (ev.source_ip, ev.source_port)):
            if ip_raw:
                candidates.append(("ip", str(ip_raw), None))
                if port_raw and 1 <= int(port_raw) <= 65535:
                    fmt = f"[{ip_raw}]:{int(port_raw)}" if ":" in str(ip_raw) else f"{ip_raw}:{int(port_raw)}"
                    candidates.append(("ip_port", fmt, int(port_raw)))

        evidence_dicts: list[dict[str, Any]] = []
        any_external_ok = False
        any_external_err = False
        any_external_attempted = False

        # 1. Always check Local IOC DB (offline-capable, works on ALL IPs including private lab IOCs)
        if self.local_ioc.enabled:
            for itype, ival, iport in candidates:
                lres = self.local_ioc.lookup_db(db, itype, ival, port=iport)
                self.local_ioc.record_lookup_metrics(lres, is_test=False)
                if lres.hit or (lres.raw_normalized or {}).get("expired"):
                    evidence_dicts.append(lres.to_dict())
        else:
            self._inc_skip("provider_disabled", self.local_ioc)

        # 2. Check configured external providers if enabled and NOT local-only
        if self.enabled and self.local_only:
            self._inc_skip("local_only_mode")
        elif self.enabled and not self.local_only:
            seen_ext: set[tuple[str, str]] = set()
            for itype, ival, _ in candidates:
                ok_ext, norm_val, _ = validate_external_indicator(itype, ival)
                if not ok_ext:
                    self._inc_skip("private_or_non_public_ip")
                    continue
                if (itype, norm_val) in seen_ext:
                    self._inc_skip("duplicate_indicator")
                    continue
                seen_ext.add((itype, norm_val))

                for pname, prov in self.providers.items():
                    if pname == "local_ioc" or not prov.supports(itype):
                        continue
                    if not prov.enabled:
                        self._inc_skip("provider_disabled", prov)
                        continue
                    if not prov.is_configured():
                        self._inc_skip("provider_unconfigured", prov)
                        continue
                    any_external_attempted = True
                    if force_refresh:
                        pres = prov.lookup(itype, norm_val)
                        if pres.status in ("OK", "NOT_FOUND"):
                            self.cache.set(db, prov.name, itype, norm_val, pres.hit, pres.to_dict(), commit=False)
                    else:
                        pres = self._lookup_provider_cached(db, prov, itype, norm_val)
                    if pres.cached:
                        self._inc_skip("cache_hit", prov)
                    elif pres.error == "daily_budget_exhausted":
                        self._inc_skip("daily_budget_exhausted", prov)
                    elif pres.status == "RATE_LIMITED":
                        self._inc_skip("rate_limited", prov)
                    else:
                        prov.record_lookup_metrics(pres, is_test=False)
                    if pres.status in ("OK", "NOT_FOUND"):
                        any_external_ok = True
                        if pres.hit:
                            evidence_dicts.append(pres.to_dict())
                    elif pres.status in ("ERROR", "TIMEOUT", "RATE_LIMITED", "CIRCUIT_OPEN"):
                        any_external_err = True

        # Replace previous TI evidence items for idempotency (preserve suricata/zeek signature items!)
        db.query(EventEvidence).filter(
            EventEvidence.event_id == ev.id,
            EventEvidence.source.notin_(("suricata", "zeek")),
        ).delete(synchronize_session=False)

        now = datetime.now(timezone.utc)
        for ed in evidence_dicts:
            ev_ts = None
            if ed.get("evidence_timestamp"):
                try:
                    ev_ts = datetime.fromisoformat(str(ed["evidence_timestamp"]).replace("Z", "+00:00"))
                except ValueError:
                    ev_ts = None
            exp_ts = None
            if ed.get("expires_at"):
                try:
                    exp_ts = datetime.fromisoformat(str(ed["expires_at"]).replace("Z", "+00:00"))
                except ValueError:
                    exp_ts = None
            db.add(EventEvidence(
                event_id=ev.id,
                flow_id=ev.flow_id,
                source=ed["provider"],
                evidence_type=ed.get("evidence_type", "reputation"),
                indicator_value=ed.get("indicator_value"),
                proposed_category=ed.get("proposed_category"),
                provider_confidence=ed.get("provider_confidence"),
                evidence_timestamp=ev_ts,
                retrieved_at=now,
                expires_at=exp_ts,
                observations_json=ed.get("observations") or [],
                limitations=ed.get("limitations") or "",
                source_ref=ed.get("source_ref") or "",
                feed_lineage=ed.get("feed_lineage") or ed["provider"],
            ))

        # Include persisted Suricata/Zeek alerts linked to this event
        sig_rows = db.query(SignatureAlert).filter(SignatureAlert.event_id == ev.id).all()
        sig_dicts = [
            {
                "sensor": s.sensor,
                "signature_id": s.signature_id,
                "signature_desc": s.signature_desc,
                "category": s.category,
                "severity": s.severity,
            }
            for s in sig_rows
        ]

        if any_external_attempted and any_external_err and not any_external_ok:
            est = "UNAVAILABLE"
        elif any_external_attempted and any_external_err and any_external_ok:
            est = "PARTIAL"
        else:
            est = "COMPLETED"

        corr = correlate_evidence(
            event_data={
                "decision": ev.decision,
                "risk_score": ev.risk_score,
                "behaviour_category": ev.behaviour_category,
            },
            evidence_items=evidence_dicts,
            signature_alerts=sig_dicts,
            enrichment_status=est,
            now_utc=now,
        )
        persist_correlation_result(db, ev, corr, commit=True)
        self.sync_provider_rows(db)
        return {
            "event_id": ev.id,
            "flow_id": ev.flow_id,
            "enrichment_status": est,
            "evidence_count": len(evidence_dicts),
            "signature_alert_count": len(sig_dicts),
            "correlation": corr,
        }

    def get_statistics(self, db: Session) -> dict[str, Any]:
        from backend.services.threat_intelligence.enrichment_worker import (
            ELIGIBLE_ENRICHMENT_DECISIONS,
            enrichment_worker,
        )

        self.sync_provider_rows(db)
        prov_list = [p.health_status() for p in self.providers.values()]
        now_utc = datetime.now(timezone.utc)
        total_iocs = db.query(ThreatIndicator).count()
        active_iocs = db.query(ThreatIndicator).filter(ThreatIndicator.status == "ACTIVE").count()
        expired_iocs = (
            db.query(ThreatIndicator)
            .filter((ThreatIndicator.status == "EXPIRED") | ((ThreatIndicator.expires_at.isnot(None)) & (ThreatIndicator.expires_at <= now_utc)))
            .count()
        )
        eligible_observations = (
            db.query(TrafficEvent)
            .filter(TrafficEvent.decision.in_(ELIGIBLE_ENRICHMENT_DECISIONS))
            .count()
        )
        pending_enrichment = (
            db.query(TrafficEvent)
            .filter(TrafficEvent.enrichment_status.in_(("QUEUED", "CHECKING")))
            .count()
        )
        enriched_cnt = db.query(EnrichedClassification).count()
        conflicting_evidence = (
            db.query(EnrichedClassification)
            .filter((EnrichedClassification.conflicting_evidence.is_(True)) | (EnrichedClassification.evidence_strength == "CONFLICTING"))
            .count()
        )
        ti_corroborated = (
            db.query(EnrichedClassification)
            .filter(EnrichedClassification.enriched_decision.in_(("INTELLIGENCE_CORROBORATED_THREAT", "SIGNATURE_MATCHED_THREAT")))
            .count()
        )
        remaining_unknown = (
            db.query(TrafficEvent)
            .filter(TrafficEvent.decision == "UNCLASSIFIED_ANOMALY")
            .filter((TrafficEvent.enriched_decision.is_(None)) | (TrafficEvent.enriched_decision == "UNCLASSIFIED_ANOMALY"))
            .count()
        )
        suspicious_endpoints = (
            db.query(EventEvidence.indicator_value)
            .filter(EventEvidence.indicator_value.isnot(None))
            .distinct()
            .count()
        )
        actual_ioc_matches = (
            db.query(EventEvidence)
            .filter(EventEvidence.evidence_type.in_(("ioc_match", "reputation")))
            .count()
        )
        sig_count = db.query(SignatureAlert).count()

        job_rows = db.query(EnrichmentJob.status, func.count(EnrichmentJob.id)).group_by(EnrichmentJob.status).all()
        job_counts = {str(st or "UNKNOWN"): int(cnt) for st, cnt in job_rows}
        avg_job_lat = db.query(func.avg(EnrichmentJob.latency_ms)).filter(EnrichmentJob.latency_ms.isnot(None)).scalar()
        jobs_db = {
            "queued": job_counts.get("QUEUED", 0),
            "checking": job_counts.get("CHECKING", 0),
            "completed": job_counts.get("COMPLETED", 0),
            "partial": job_counts.get("PARTIAL", 0),
            "failed_or_unavailable": job_counts.get("UNAVAILABLE", 0) + job_counts.get("FAILED", 0),
            "total": sum(job_counts.values()),
            "avg_latency_ms": round(float(avg_job_lat), 2) if avg_job_lat is not None else 0.0,
        }
        w_stat = enrichment_worker.status()
        with self._obs_lock:
            skipped_reasons_dict = dict(self.skipped_reasons)
            conn_tests_total = self.connectivity_tests_total

        return {
            "ti_enabled": self.enabled,
            "local_only": self.local_only,
            "providers_total": len(prov_list),
            "providers_configured": sum(1 for p in prov_list if p["configured"]),
            "providers_available": sum(1 for p in prov_list if p["status"] in ("READY", "READY_ANONYMOUS", "READY_AUTHENTICATED")),
            "total_iocs": total_iocs,
            "active_iocs": active_iocs,
            "expired_iocs": expired_iocs,
            "actual_ioc_matches": actual_ioc_matches,
            "enriched_events": enriched_cnt,
            "intelligence_supported_detections": ti_corroborated,
            "remaining_unknown_anomalies": remaining_unknown,
            "suspicious_endpoints": suspicious_endpoints,
            "signature_alerts": sig_count,
            "observability": {
                "eligible_observations": eligible_observations,
                "queued_jobs": w_stat["queue_depth"],
                "pending_enrichment": pending_enrichment,
                "processed_jobs_session": w_stat["processed_total"],
                "processed_jobs_total": jobs_db["completed"] + jobs_db["partial"],
                "failed_jobs_session": w_stat["failed_total"],
                "failed_jobs_total": jobs_db["failed_or_unavailable"],
                "dropped_jobs": w_stat["dropped_total"],
                "successful_lookups": sum(int(p.get("successful_lookups") or 0) for p in prov_list),
                "failed_lookups": sum(int(p.get("failed_lookups") or 0) for p in prov_list),
                "traffic_lookups_ok": sum(int(p.get("traffic_lookups_ok") or 0) for p in prov_list),
                "traffic_lookups_failed": sum(int(p.get("traffic_lookups_failed") or 0) for p in prov_list),
                "connectivity_tests_total": conn_tests_total,
                "skipped_lookups": sum(skipped_reasons_dict.values()),
                "skipped_reasons": skipped_reasons_dict,
                "active_iocs": active_iocs,
                "expired_iocs": expired_iocs,
                "matched_evidence": actual_ioc_matches,
                "conflicting_evidence": conflicting_evidence,
                "jobs_db": jobs_db,
            },
            "cache": self.cache.stats(db),
            "providers": prov_list,
        }


# Process-wide singleton
intelligence_manager = IntelligenceManager()
