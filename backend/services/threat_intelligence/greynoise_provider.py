"""
Phase 6 — Official GreyNoise Community API Provider.

Supports both:
  - ANONYMOUS_COMMUNITY mode (no API key required; omits auth header completely)
  - AUTHENTICATED_API mode (when GREYNOISE_API_KEY is configured; sends `key` header)

Distinguishes background Internet scanning (`noise`), known benign infrastructure (`riot`),
and malicious/unknown classifications. A 404 no-record response verifies API reachability
but is NEVER treated as proof that an IP is benign.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any

from backend.services.threat_intelligence.base_provider import BaseTIProvider, ProviderResult
from backend.services.threat_intelligence.privacy import validate_external_indicator
from backend.utils.datetime_utils import serialize_utc, utc_now

GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community"


class GreyNoiseProvider(BaseTIProvider):
    name = "greynoise"
    display_name = "GreyNoise"
    supported_types = ("ip",)
    feed_lineage = "greynoise"
    requires_api_key = False
    calls_per_minute = 20.0

    def __init__(
        self,
        api_key: str = "",
        timeout_s: float = 8.0,
        enabled: bool = True,
        allow_anonymous: bool = True,
        daily_budget: int = 25,
        max_retries: int = 0,
    ) -> None:
        super().__init__(api_key=api_key, timeout_s=timeout_s, enabled=enabled, max_retries=max_retries)
        self.allow_anonymous = bool(allow_anonymous)
        self.daily_budget = max(0, int(daily_budget))
        self._budget_lock = threading.Lock()
        self._budget_date_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self.daily_requests_used = 0
        self._rate_limited_until_mono = 0.0
        self._rate_limited_until_utc: str | None = None
        self.connectivity_verified = False
        self.last_http_status: int | None = None
        self.last_result_summary: str | None = None
        self.remote_limit: int | None = None
        self.rate_limit_reset_utc: str | None = None
        self.cache_enabled = True

    @property
    def access_mode(self) -> str:
        if self._api_key:
            return "AUTHENTICATED_API"
        if self.allow_anonymous:
            return "ANONYMOUS_COMMUNITY"
        return "UNCONFIGURED"

    @property
    def access_mode_label(self) -> str:
        if self._api_key:
            return "Authenticated API"
        if self.allow_anonymous:
            return "Community API"
        return "Not configured"

    def is_configured(self) -> bool:
        return bool(self._api_key) or bool(self.allow_anonymous)

    def _roll_budget_day_locked(self) -> None:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != self._budget_date_utc:
            self._budget_date_utc = today
            self.daily_requests_used = 0

    def _record_rate_limit_pause(self, hdrs: dict[str, str]) -> None:
        pause_s = 300.0
        ra = hdrs.get("retry-after")
        reset_raw = hdrs.get("x-ratelimit-reset")
        if ra and str(ra).strip().isdigit():
            pause_s = max(60.0, min(float(int(str(ra).strip())), 3600.0))
        elif reset_raw and str(reset_raw).strip().isdigit():
            delta = float(int(str(reset_raw).strip())) - time.time()
            if delta > 0:
                pause_s = max(60.0, min(delta, 3600.0))
        until_dt = datetime.fromtimestamp(time.time() + pause_s, tz=timezone.utc)
        with self._budget_lock:
            self._rate_limited_until_mono = time.monotonic() + pause_s
            self._rate_limited_until_utc = serialize_utc(until_dt, include_ms=False)

    def _parse_rate_limit_headers(self, hdrs: dict[str, str]) -> None:
        rem = hdrs.get("x-ratelimit-remaining")
        if rem is not None and str(rem).strip().isdigit():
            self.quota_remaining = int(str(rem).strip())
        lim = hdrs.get("x-ratelimit-limit")
        if lim is not None and str(lim).strip().isdigit():
            self.remote_limit = int(str(lim).strip())
        rst = hdrs.get("x-ratelimit-reset")
        if rst is not None and str(rst).strip().isdigit():
            try:
                self.rate_limit_reset_utc = serialize_utc(
                    datetime.fromtimestamp(int(str(rst).strip()), tz=timezone.utc),
                    include_ms=False,
                )
            except Exception:
                pass

    def _daily_remaining(self) -> int | None:
        if self.daily_budget <= 0:
            return None
        with self._budget_lock:
            self._roll_budget_day_locked()
            return max(0, self.daily_budget - self.daily_requests_used)

    def lookup(self, indicator_type: str, indicator_value: str) -> ProviderResult:
        t0 = time.perf_counter()
        if not self.enabled:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value,
                status="DISABLED",
            )
        if not self.is_configured():
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value,
                status="UNCONFIGURED",
            )
        ok, norm_val, reason = validate_external_indicator(indicator_type, indicator_value)
        if not ok:
            return ProviderResult(
                provider=self.name, indicator_type=indicator_type, indicator_value=indicator_value,
                status="BLOCKED_PRIVACY", error=reason,
            )

        with self._budget_lock:
            self._roll_budget_day_locked()
            now_m = time.monotonic()
            if now_m < self._rate_limited_until_mono:
                return ProviderResult(
                    provider=self.name, indicator_type="ip", indicator_value=norm_val,
                    status="RATE_LIMITED", error="rate_limited_paused",
                    quota_remaining=self.quota_remaining,
                    raw_normalized={"access_mode": self.access_mode, "rate_limited_until": self._rate_limited_until_utc},
                )
            if self.daily_budget > 0 and self.daily_requests_used >= self.daily_budget:
                return ProviderResult(
                    provider=self.name, indicator_type="ip", indicator_value=norm_val,
                    status="RATE_LIMITED", error="daily_budget_exhausted",
                    quota_remaining=self.quota_remaining,
                    raw_normalized={"access_mode": self.access_mode, "daily_budget": self.daily_budget, "daily_budget_remaining": 0},
                )

        allowed, wait_s = self.rate_limiter.allow()
        if not allowed:
            return ProviderResult(
                provider=self.name, indicator_type="ip", indicator_value=norm_val,
                status="RATE_LIMITED", error=f"local_rate_limit_wait_{wait_s:.1f}s",
                quota_remaining=self.quota_remaining,
            )

        # NEVER send an empty `key` header in anonymous Community API mode
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["key"] = self._api_key

        status_code, payload, hdrs, err = self._request_json(
            "GET",
            f"{GREYNOISE_COMMUNITY_URL}/{norm_val}",
            headers=headers,
        )
        lat = (time.perf_counter() - t0) * 1000.0
        self._parse_rate_limit_headers(hdrs or {})

        if status_code is not None:
            with self._budget_lock:
                self._roll_budget_day_locked()
                self.daily_requests_used += 1
            self.last_http_status = status_code

        if err == "circuit_open":
            return ProviderResult(
                provider=self.name, indicator_type="ip", indicator_value=norm_val,
                status="CIRCUIT_OPEN", error=err, latency_ms=lat,
            )
        if err == "rate_limited" or status_code == 429:
            self._record_rate_limit_pause(hdrs or {})
            self.last_error = "rate_limited"
            self.last_http_status = 429
            self.last_result_summary = "HTTP 429 rate limited — requests paused"
            return ProviderResult(
                provider=self.name, indicator_type="ip", indicator_value=norm_val,
                status="RATE_LIMITED", error="rate_limited",
                quota_remaining=self.quota_remaining,
                raw_normalized={"http_status": 429, "access_mode": self.access_mode, "rate_limited_until": self._rate_limited_until_utc},
                latency_ms=lat,
            )
        if err == "timeout":
            self.last_error = "timeout"
            return ProviderResult(
                provider=self.name, indicator_type="ip", indicator_value=norm_val,
                status="TIMEOUT", error="timeout", latency_ms=lat,
            )
        if status_code == 404:
            self.last_error = None
            self.connectivity_verified = True
            now_iso = serialize_utc(utc_now(), include_ms=True)
            self.last_lookup_utc = now_iso
            self.last_sync_utc = now_iso
            msg = (
                str(payload.get("message")).strip()
                if isinstance(payload, dict) and payload.get("message")
                else "IP not observed scanning the internet."
            )
            self.last_result_summary = f"No record ({msg})"
            return ProviderResult(
                provider=self.name,
                indicator_type="ip",
                indicator_value=norm_val,
                status="NOT_FOUND",
                hit=False,
                evidence_type="infrastructure",
                observations=[
                    f"GreyNoise Community API reached (HTTP 404): {msg}",
                    "Absence of a GreyNoise record does NOT prove this IP is benign.",
                ],
                limitations="No GreyNoise record found; never treat no-record as proof of benign traffic.",
                source_ref=f"https://viz.greynoise.io/ip/{norm_val}",
                feed_lineage=self.feed_lineage,
                raw_normalized={
                    "noise": False,
                    "riot": False,
                    "classification": "unknown",
                    "http_status": 404,
                    "message": msg,
                    "access_mode": self.access_mode,
                },
                quota_remaining=self.quota_remaining,
                latency_ms=lat,
            )
        if err or status_code is None or status_code >= 400 or not isinstance(payload, dict):
            self.last_error = err or f"http_{status_code}"
            return ProviderResult(
                provider=self.name, indicator_type="ip", indicator_value=norm_val,
                status="ERROR", error=self.last_error,
                raw_normalized={"http_status": status_code, "access_mode": self.access_mode},
                latency_ms=lat,
            )

        self.last_error = None
        self.connectivity_verified = True
        now_iso = serialize_utc(utc_now(), include_ms=True)
        self.last_lookup_utc = now_iso
        self.last_sync_utc = now_iso
        noise = bool(payload.get("noise"))
        riot = bool(payload.get("riot"))
        classification = str(payload.get("classification") or "unknown").lower()
        name = str(payload.get("name") or "")
        last_seen = payload.get("last_seen")
        self.last_result_summary = f"noise={noise}, riot={riot}, classification={classification}"

        hit = noise or riot or classification in ("malicious", "benign")
        proposed = None
        if riot or classification == "benign":
            proposed = "known_benign_infrastructure"
        elif classification == "malicious":
            proposed = "internet_background_scanner_malicious"
        elif noise:
            proposed = "background_internet_scanner"

        obs = [f"GreyNoise ({self.access_mode_label}): noise={noise}, riot={riot}, classification={classification} ({name or 'unnamed'})."]
        if last_seen:
            obs.append(f"Last seen scanning/observed: {last_seen}.")

        return ProviderResult(
            provider=self.name,
            indicator_type="ip",
            indicator_value=norm_val,
            status="OK" if hit else "NOT_FOUND",
            hit=hit,
            proposed_category=proposed,
            evidence_type="infrastructure",
            evidence_timestamp=last_seen,
            observations=obs,
            limitations="Observed Internet scanning elsewhere does not prove this specific connection is a scan.",
            source_ref=str(payload.get("link") or f"https://viz.greynoise.io/ip/{norm_val}"),
            feed_lineage=self.feed_lineage,
            raw_normalized={
                "noise": noise,
                "riot": riot,
                "classification": classification,
                "name": name,
                "last_seen": last_seen,
                "message": payload.get("message"),
                "http_status": status_code,
                "access_mode": self.access_mode,
            },
            quota_remaining=self.quota_remaining,
            latency_ms=lat,
        )

    def health_status(self) -> dict[str, Any]:
        with self._budget_lock:
            self._roll_budget_day_locked()
            in_pause = time.monotonic() < self._rate_limited_until_mono
            used = self.daily_requests_used
            budget_rem = max(0, self.daily_budget - used) if self.daily_budget > 0 else None
            rl_until = self._rate_limited_until_utc if in_pause else None

        if not self.enabled:
            st = "DISABLED"
        elif not self.is_configured():
            st = "UNCONFIGURED"
        elif self.circuit_breaker.is_open():
            st = "CIRCUIT_OPEN"
        elif in_pause or self.last_error == "rate_limited":
            st = "RATE_LIMITED"
        elif self.daily_budget > 0 and used >= self.daily_budget:
            st = "CACHE_ONLY"
        elif self.last_error:
            st = "UNAVAILABLE"
        elif self.access_mode == "AUTHENTICATED_API":
            st = "READY_AUTHENTICATED"
        else:
            st = "READY_ANONYMOUS"

        return {
            "name": self.name,
            "display_name": self.display_name,
            "enabled": self.enabled,
            "configured": self.is_configured(),
            "requires_api_key": False,
            "api_key_required": self.access_mode != "ANONYMOUS_COMMUNITY",
            "api_key_configured": bool(self._api_key),
            "access_mode": self.access_mode,
            "access_mode_label": self.access_mode_label,
            "connectivity_verified": self.connectivity_verified,
            "supported_types": list(self.supported_types),
            "feed_lineage": self.feed_lineage,
            "status": st,
            "circuit_breaker": self.circuit_breaker.state(),
            "quota_remaining": self.quota_remaining,
            "remote_limit": self.remote_limit,
            "rate_limit_reset": self.rate_limit_reset_utc,
            "rate_limited_until": rl_until,
            "daily_budget": self.daily_budget,
            "daily_requests_used": used,
            "daily_budget_remaining": budget_rem,
            "cache_enabled": self.cache_enabled,
            "last_http_status": self.last_http_status,
            "last_result_summary": self.last_result_summary,
            "last_sync": self.last_sync_utc,
            "last_lookup": self.last_lookup_utc,
            "last_error": self.last_error,
            **self._metrics_snapshot(),
        }
