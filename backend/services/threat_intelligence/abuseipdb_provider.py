"""
Phase 2 — Official AbuseIPDB v2 API Provider.

Reputation evidence only: NEVER forces a specific attack classification solely because
an IP was previously reported. Enforces strict public-IP privacy validation.
"""

from __future__ import annotations

import time
from typing import Any

from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.privacy import validate_external_indicator
from backend.utils.datetime_utils import serialize_utc, utc_now

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBProvider(BaseTIProvider):
    name = "abuseipdb"
    display_name = "AbuseIPDB"
    supported_types = ("ip",)
    feed_lineage = "abuseipdb"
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
                provider=self.name, indicator_type="ip", indicator_value=norm_val,
                status="RATE_LIMITED", error=f"local_rate_limit_wait_{wait_s:.1f}s",
            )

        status_code, payload, hdrs, err = self._request_json(
            "GET",
            ABUSEIPDB_CHECK_URL,
            headers={"Key": self._api_key, "Accept": "application/json"},
            params={"ipAddress": norm_val, "maxAgeInDays": "90", "verbose": "true"},
        )
        lat = (time.perf_counter() - t0) * 1000.0
        if "x-ratelimit-remaining" in hdrs and hdrs["x-ratelimit-remaining"].isdigit():
            self.quota_remaining = int(hdrs["x-ratelimit-remaining"])

        if err == "circuit_open":
            return ProviderResult(provider=self.name, indicator_type="ip", indicator_value=norm_val, status="CIRCUIT_OPEN", error=err, latency_ms=lat)
        if err == "rate_limited" or status_code == 429:
            self.last_error = "rate_limited"
            return ProviderResult(provider=self.name, indicator_type="ip", indicator_value=norm_val, status="RATE_LIMITED", error="rate_limited", quota_remaining=self.quota_remaining, latency_ms=lat)
        if err == "timeout":
            self.last_error = "timeout"
            return ProviderResult(provider=self.name, indicator_type="ip", indicator_value=norm_val, status="TIMEOUT", error="timeout", latency_ms=lat)
        if err or status_code is None or status_code >= 400 or not isinstance(payload, dict) or "data" not in payload:
            self.last_error = err or f"http_{status_code}"
            return ProviderResult(provider=self.name, indicator_type="ip", indicator_value=norm_val, status="ERROR", error=self.last_error, latency_ms=lat)

        data: dict[str, Any] = payload["data"]
        score = int(data.get("abuseConfidenceScore") or 0)
        total_reports = int(data.get("totalReports") or 0)
        last_reported = data.get("lastReportedAt")
        isp = data.get("isp") or ""
        usage = data.get("usageType") or ""
        country = data.get("countryCode") or ""
        self.last_error = None
        now_iso = serialize_utc(utc_now(), include_ms=True)
        self.last_lookup_utc = now_iso
        self.last_sync_utc = now_iso

        hit = total_reports > 0 and score >= 25
        proposed = None
        obs = [f"AbuseIPDB score {score}/100 across {total_reports} report(s) in past 90d."]
        if isp or usage:
            obs.append(f"Owner/Usage: {isp or 'unknown'} ({usage or 'unknown'}, {country or '??'}).")
        if last_reported:
            obs.append(f"Most recent report: {last_reported}.")
        if score >= 75 and total_reports >= 5:
            proposed = "reported_malicious_infrastructure"
        elif score >= 25 and total_reports >= 1:
            proposed = "previously_reported_abusive_ip"

        return ProviderResult(
            provider=self.name,
            indicator_type="ip",
            indicator_value=norm_val,
            status="OK" if hit else "NOT_FOUND",
            hit=hit,
            proposed_category=proposed,
            provider_confidence=round(score / 100.0, 4),
            evidence_type="reputation",
            evidence_timestamp=last_reported,
            observations=obs,
            limitations=(
                "Historical IP reputation only; does NOT prove the current connection is an attack. "
                "Shared hosting, NAT, and CDN IPs can trigger false positives."
            ),
            source_ref=f"https://www.abuseipdb.com/check/{norm_val}",
            feed_lineage=self.feed_lineage,
            raw_normalized={
                "abuse_confidence_score": score,
                "total_reports": total_reports,
                "last_reported_at": last_reported,
                "isp": isp,
                "usage_type": usage,
                "country_code": country,
                "is_whitelisted": bool(data.get("isWhitelisted")),
            },
            quota_remaining=self.quota_remaining,
            latency_ms=lat,
        )
