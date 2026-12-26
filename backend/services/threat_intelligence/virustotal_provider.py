"""
Phase 6 — Official VirusTotal API v3 Provider.

Supports eligible public IPs, domains, and genuinely observed file hashes (sha256/md5).
NEVER uploads files, PCAPs, or private URLs. NEVER treats undetected results as benign proof.
"""

from __future__ import annotations

import time
from typing import Any

from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.privacy import validate_external_indicator
from backend.utils.datetime_utils import serialize_utc, utc_now

VT_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalProvider(BaseTIProvider):
    name = "virustotal"
    display_name = "VirusTotal"
    supported_types = ("ip", "domain", "sha256", "md5")
    feed_lineage = "virustotal"
    requires_api_key = True
    calls_per_minute = 4.0  # respects public free-tier rate limit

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

        if indicator_type == "ip":
            url = f"{VT_BASE}/ip_addresses/{norm_val}"
        elif indicator_type == "domain":
            url = f"{VT_BASE}/domains/{norm_val}"
        else:
            url = f"{VT_BASE}/files/{norm_val}"

        status_code, payload, _hdrs, err = self._request_json("GET", url, headers={"x-apikey": self._api_key})
        lat = (time.perf_counter() - t0) * 1000.0

        if err == "circuit_open":
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="CIRCUIT_OPEN", error=err, latency_ms=lat)
        if err == "rate_limited" or status_code == 429:
            self.last_error = "rate_limited"
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="RATE_LIMITED", error="rate_limited", latency_ms=lat)
        if err == "timeout":
            self.last_error = "timeout"
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="TIMEOUT", error="timeout", latency_ms=lat)
        if status_code == 404:
            self.last_error = None
            now_iso = serialize_utc(utc_now(), include_ms=True)
            self.last_lookup_utc = now_iso
            self.last_sync_utc = now_iso
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="NOT_FOUND", hit=False, feed_lineage=self.feed_lineage, latency_ms=lat)
        if err or status_code is None or status_code >= 400 or not isinstance(payload, dict):
            self.last_error = err or f"http_{status_code}"
            return ProviderResult(provider=self.name, indicator_type=indicator_type, indicator_value=norm_val, status="ERROR", error=self.last_error, latency_ms=lat)

        self.last_error = None
        now_iso = serialize_utc(utc_now(), include_ms=True)
        self.last_lookup_utc = now_iso
        self.last_sync_utc = now_iso
        attrs: dict[str, Any] = ((payload.get("data") or {}).get("attributes") or {})
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious") or 0)
        susp = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        reputation = int(attrs.get("reputation") or 0)
        as_owner = attrs.get("as_owner") or ""
        hit = mal >= 1 or susp >= 2
        total_engines = max(mal + susp + harmless + undetected, 1)

        obs = [f"VirusTotal vendor stats: malicious={mal}, suspicious={susp}, harmless={harmless}, undetected={undetected} (reputation={reputation})."]
        if as_owner:
            obs.append(f"AS owner: {as_owner}.")
        if not hit:
            obs.append("Undetected results are NOT proof of benign traffic.")

        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=norm_val,
            status="OK" if hit else "NOT_FOUND",
            hit=hit,
            proposed_category="reported_malicious_infrastructure" if mal >= 3 else ("suspicious_infrastructure" if hit else None),
            provider_confidence=round(mal / total_engines, 4) if hit else None,
            evidence_type="reputation",
            observations=obs,
            limitations="Undetected/0-flag results never prove traffic is benign. Never uploads local files or PCAPs.",
            source_ref=f"https://www.virustotal.com/gui/search/{norm_val}",
            feed_lineage=self.feed_lineage,
            raw_normalized={
                "malicious": mal,
                "suspicious": susp,
                "harmless": harmless,
                "undetected": undetected,
                "reputation": reputation,
                "as_owner": as_owner,
                "last_analysis_date": attrs.get("last_analysis_date"),
            },
            latency_ms=lat,
        )
