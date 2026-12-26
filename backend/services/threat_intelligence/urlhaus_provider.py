"""
Phase 6 — Official URLhaus API v1 Provider (abuse.ch).

Supports genuinely observable hosts/domains and sanitized public URLs.
NEVER invents URLs from IP addresses. NEVER downloads malicious payloads.
"""

from __future__ import annotations

import time

from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.privacy import validate_external_indicator
from backend.utils.datetime_utils import serialize_utc, utc_now

URLHAUS_HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
URLHAUS_URL_LOOKUP = "https://urlhaus-api.abuse.ch/v1/url/"


class URLhausProvider(BaseTIProvider):
    name = "urlhaus"
    display_name = "URLhaus (abuse.ch)"
    supported_types = ("ip", "domain", "url")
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

        if indicator_type == "url":
            endpoint = URLHAUS_URL_LOOKUP
            form = {"url": norm_val}
        else:
            endpoint = URLHAUS_HOST_URL
            form = {"host": norm_val}

        status_code, payload, _hdrs, err = self._request_json(
            "POST",
            endpoint,
            headers={"Auth-Key": self._api_key},
            form_data=form,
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
        if qstatus not in ("ok", "no_results"):
            self.last_error = f"urlhaus_{qstatus or 'error'}"
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=norm_val,
                status="ERROR", error=self.last_error, feed_lineage=self.feed_lineage, latency_ms=lat,
            )

        self.last_error = None
        now_iso = serialize_utc(utc_now(), include_ms=True)
        self.last_lookup_utc = now_iso
        self.last_sync_utc = now_iso
        if qstatus == "no_results":
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=norm_val,
                status="NOT_FOUND", hit=False, feed_lineage=self.feed_lineage, latency_ms=lat,
            )

        url_count = int(payload.get("url_count") or (1 if indicator_type == "url" else 0))
        threat = str(payload.get("threat") or "malware_distribution")
        obs = [f"URLhaus match ({threat}) for {indicator_type} '{norm_val}' (url_count={url_count})."]
        limitations = "URLhaus shares abuse.ch lineage with ThreatFox; never downloads payloads."
        if indicator_type != "url":
            limitations = "Host/IP-only evidence is weaker than an exact observed URL match. " + limitations

        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=norm_val,
            status="OK",
            hit=True,
            proposed_category="malware_distribution",
            evidence_type="ioc_match",
            evidence_timestamp=payload.get("firstseen") or payload.get("date_added"),
            observations=obs,
            limitations=limitations,
            source_ref=str(payload.get("urlhaus_reference") or "https://urlhaus.abuse.ch/"),
            feed_lineage=self.feed_lineage,
            raw_normalized={
                "threat": threat,
                "url_count": url_count,
                "url_status": payload.get("url_status"),
                "host": payload.get("host"),
                "blacklists": payload.get("blacklists"),
            },
            latency_ms=lat,
        )
