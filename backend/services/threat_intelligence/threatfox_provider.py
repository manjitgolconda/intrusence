"""
Phase 3 — Official ThreatFox IOC Provider (abuse.ch).

Supports exact indicator types: ip, ip_port, domain, url, sha256, md5.
Never matches an ip:port indicator to unrelated ports. Never visits malicious URLs.
"""

from __future__ import annotations

import time
from typing import Any

from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.privacy import validate_external_indicator
from backend.utils.datetime_utils import serialize_utc, utc_now

THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxProvider(BaseTIProvider):
    name = "threatfox"
    display_name = "ThreatFox (abuse.ch)"
    supported_types = ("ip", "ip_port", "domain", "url", "sha256", "md5")
    feed_lineage = "abuse_ch"
    requires_api_key = True
    calls_per_minute = 30.0

    def lookup(self, indicator_type: str, indicator_value: str) -> ProviderResult:
        t0 = time.perf_counter()
        if not self.enabled:
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value, status="DISABLED")
        if not self.is_configured():
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value, status="UNCONFIGURED")
        ok, norm_val, reason = validate_external_indicator(indicator_type, indicator_value)
        if not ok:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value,
                status="BLOCKED_PRIVACY", error=reason,
            )
        allowed, wait_s = self.rate_limiter.allow()
        if not allowed:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=norm_val,
                status="RATE_LIMITED", error=f"local_rate_limit_wait_{wait_s:.1f}s",
            )

        body = (
            {"query": "search_hash", "hash": norm_val}
            if indicator_type in ("sha256", "md5")
            else {"query": "search_ioc", "search_term": norm_val}
        )
        status_code, payload, _hdrs, err = self._request_json(
            "POST",
            THREATFOX_API_URL,
            headers={"Auth-Key": self._api_key, "Content-Type": "application/json"},
            json_body=body,
        )
        lat = (time.perf_counter() - t0) * 1000.0

        if err == "circuit_open":
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="CIRCUIT_OPEN", error=err, latency_ms=lat)
        if err == "rate_limited" or status_code == 429:
            self.last_error = "rate_limited"
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="RATE_LIMITED", error="rate_limited", latency_ms=lat)
        if err == "timeout":
            self.last_error = "timeout"
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="TIMEOUT", error="timeout", latency_ms=lat)
        if err or status_code is None or status_code >= 400 or not isinstance(payload, dict):
            self.last_error = err or f"http_{status_code}"
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="ERROR", error=self.last_error, latency_ms=lat)

        qstatus = str(payload.get("query_status") or "").strip().lower()
        if qstatus not in ("ok", "no_result"):
            self.last_error = f"threatfox_{qstatus or 'error'}"
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=norm_val,
                status="ERROR", error=self.last_error, feed_lineage=self.feed_lineage, latency_ms=lat,
            )

        self.last_error = None
        now_iso = serialize_utc(utc_now(), include_ms=True)
        self.last_lookup_utc = now_iso
        self.last_sync_utc = now_iso
        rows = payload.get("data") or []
        if qstatus == "no_result" or not isinstance(rows, list) or not rows:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=norm_val,
                status="NOT_FOUND", hit=False, feed_lineage=self.feed_lineage,
                observations=["No matching ThreatFox IOC found."], latency_ms=lat,
            )

        # Strict exact match (especially crucial for ip_port vs bare ip)
        matched: list[dict[str, Any]] = []
        for entry in rows:
            ioc_str = str(entry.get("ioc") or "").strip().lower()
            entry_type = str(entry.get("ioc_type") or "").strip().lower()
            if indicator_type == "ip_port":
                if ioc_str == norm_val.lower():
                    matched.append(entry)
            elif indicator_type == "ip":
                if entry_type == "ip:port":
                    # Do NOT treat an ip:port IOC as a wildcard match for bare IP!
                    continue
                if ioc_str == norm_val.lower():
                    matched.append(entry)
            else:
                if ioc_str == norm_val.lower():
                    matched.append(entry)

        if not matched:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=norm_val,
                status="NOT_FOUND", hit=False, feed_lineage=self.feed_lineage,
                observations=["Returned ThreatFox records did not match the exact indicator type/port."],
                latency_ms=lat,
            )

        best = matched[0]
        threat_type = str(best.get("threat_type") or "malware_infrastructure")
        malware = str(best.get("malware_printable") or best.get("malware") or "") or None
        conf = float(best.get("confidence_level") or 0) / 100.0
        obs = [f"ThreatFox IOC match ({threat_type}) for {best.get('ioc')}."]
        if malware:
            obs.append(f"Associated malware family: {malware}.")
        if best.get("first_seen"):
            obs.append(f"First seen: {best.get('first_seen')}; last seen: {best.get('last_seen') or 'unknown'}.")

        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=norm_val,
            status="OK",
            hit=True,
            proposed_category="botnet_cc" if "botnet" in threat_type.lower() or "c2" in threat_type.lower() else threat_type,
            malware_family=malware,
            provider_confidence=round(conf, 4),
            evidence_type="ioc_match",
            evidence_timestamp=best.get("last_seen") or best.get("first_seen"),
            observations=obs,
            limitations="ThreatFox shares abuse.ch lineage with URLhaus; corroborate with local flow behaviour.",
            source_ref=str(best.get("reference") or f"https://threatfox.abuse.ch/ioc/{best.get('id', '')}"),
            feed_lineage=self.feed_lineage,
            raw_normalized={
                "ioc_id": best.get("id"),
                "ioc": best.get("ioc"),
                "ioc_type": best.get("ioc_type"),
                "threat_type": threat_type,
                "malware": malware,
                "confidence_level": best.get("confidence_level"),
                "first_seen": best.get("first_seen"),
                "last_seen": best.get("last_seen"),
            },
            latency_ms=lat,
        )

    def fetch_recent_iocs(self, days: int = 1, limit: int = 250) -> dict[str, Any]:
        """Fetch recent ThreatFox IOCs via official get_iocs query and normalize for local IOC import."""
        t0 = time.perf_counter()
        safe_days = max(1, min(int(days), 7))
        safe_limit = max(1, min(int(limit), 1000))
        if not self.enabled:
            return {"ok": False, "status": "DISABLED", "error": "provider_disabled", "records": [], "total_available": 0, "latency_ms": 0.0}
        if not self.is_configured():
            return {"ok": False, "status": "UNCONFIGURED", "error": "api_key_missing", "records": [], "total_available": 0, "latency_ms": 0.0}

        status_code, payload, _hdrs, err = self._request_json(
            "POST",
            THREATFOX_API_URL,
            headers={"Auth-Key": self._api_key, "Content-Type": "application/json"},
            json_body={"query": "get_iocs", "days": safe_days},
        )
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        if err == "circuit_open":
            return {"ok": False, "status": "CIRCUIT_OPEN", "error": err, "records": [], "total_available": 0, "latency_ms": lat}
        if err == "rate_limited" or status_code == 429:
            self.last_error = "rate_limited"
            return {"ok": False, "status": "RATE_LIMITED", "error": "rate_limited", "records": [], "total_available": 0, "latency_ms": lat}
        if err == "timeout":
            self.last_error = "timeout"
            return {"ok": False, "status": "TIMEOUT", "error": "timeout", "records": [], "total_available": 0, "latency_ms": lat}
        if err or status_code is None or status_code >= 400 or not isinstance(payload, dict):
            self.last_error = err or f"http_{status_code}"
            return {"ok": False, "status": "ERROR", "error": self.last_error, "records": [], "total_available": 0, "latency_ms": lat}

        qstatus = payload.get("query_status")
        rows = payload.get("data")
        if qstatus == "no_result" or rows is None:
            self.last_error = None
            self.last_sync_utc = serialize_utc(utc_now(), include_ms=True)
            return {"ok": True, "status": "OK", "error": None, "records": [], "total_available": 0, "latency_ms": lat}
        if qstatus != "ok" or not isinstance(rows, list):
            self.last_error = f"threatfox_query_status_{qstatus}"
            return {"ok": False, "status": "ERROR", "error": self.last_error, "records": [], "total_available": 0, "latency_ms": lat}

        type_map = {
            "ip:port": "ip_port",
            "ip": "ip",
            "domain": "domain",
            "url": "url",
            "sha256_hash": "sha256",
            "sha256": "sha256",
            "md5_hash": "md5",
            "md5": "md5",
        }
        records: list[dict[str, Any]] = []
        for entry in rows[:safe_limit]:
            if not isinstance(entry, dict):
                continue
            raw_type = str(entry.get("ioc_type") or "").strip().lower()
            norm_type = type_map.get(raw_type)
            ioc_val = str(entry.get("ioc") or "").strip()
            if not norm_type or not ioc_val:
                continue
            threat_type = str(entry.get("threat_type") or "malware_infrastructure")
            malware = str(entry.get("malware_printable") or entry.get("malware") or "").strip() or None
            conf_raw = entry.get("confidence_level")
            conf = round(float(conf_raw) / 100.0, 4) if conf_raw is not None else None
            ref = str(entry.get("reference") or "").strip()
            if not ref and entry.get("id") is not None:
                ref = f"https://threatfox.abuse.ch/ioc/{entry.get('id')}"
            records.append({
                "indicator_type": norm_type,
                "indicator_value": ioc_val,
                "threat_category": threat_type,
                "malware_family": malware,
                "provider": self.name,
                "provider_confidence": conf,
                "source_ref": ref or None,
                "feed_lineage": self.feed_lineage,
                "first_seen": entry.get("first_seen"),
                "last_seen": entry.get("last_seen"),
                "metadata": {
                    "threatfox_id": entry.get("id"),
                    "threatfox_ioc_type": raw_type,
                    "tags": entry.get("tags"),
                    "reporter": entry.get("reporter"),
                },
            })

        self.last_error = None
        self.last_sync_utc = serialize_utc(utc_now(), include_ms=True)
        return {
            "ok": True,
            "status": "OK",
            "error": None,
            "records": records,
            "total_available": len(rows),
            "latency_ms": lat,
        }
