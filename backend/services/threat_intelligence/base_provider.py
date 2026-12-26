"""
Standardized Base Threat Intelligence Provider, Rate Limiter, and Circuit Breaker.

Uses httpx with TLS verification strictly enabled (verify=True), Retry-After honoring,
bounded exponential backoff, and secret-safe error reporting.
"""

from __future__ import annotations

import logging
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from backend.services.threat_intelligence.privacy import sanitize_log_text

logger = logging.getLogger("ainids.ti.provider")


@dataclass
class ProviderResult:
    provider: str
    indicator_type: str
    indicator_value: str
    status: str  # OK | NOT_FOUND | UNCONFIGURED | DISABLED | RATE_LIMITED | TIMEOUT | ERROR | CIRCUIT_OPEN | BLOCKED_PRIVACY
    hit: bool = False
    proposed_category: str | None = None
    malware_family: str | None = None
    provider_confidence: float | None = None
    evidence_type: str = "reputation"  # reputation | ioc_match | infrastructure
    evidence_timestamp: str | None = None
    expires_at: str | None = None
    observations: list[str] = field(default_factory=list)
    limitations: str = ""
    source_ref: str = ""
    feed_lineage: str = ""
    raw_normalized: dict[str, Any] = field(default_factory=dict)
    quota_remaining: int | None = None
    error: str | None = None
    cached: bool = False
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "indicator_type": self.indicator_type,
            "indicator_value": self.indicator_value,
            "status": self.status,
            "hit": self.hit,
            "proposed_category": self.proposed_category,
            "malware_family": self.malware_family,
            "provider_confidence": self.provider_confidence,
            "evidence_type": self.evidence_type,
            "evidence_timestamp": self.evidence_timestamp,
            "expires_at": self.expires_at,
            "observations": list(self.observations),
            "limitations": self.limitations,
            "source_ref": self.source_ref,
            "feed_lineage": self.feed_lineage or self.provider,
            "raw_normalized": dict(self.raw_normalized),
            "quota_remaining": self.quota_remaining,
            "error": self.error,
            "cached": self.cached,
            "latency_ms": round(self.latency_ms, 2),
        }


class TokenBucketRateLimiter:
    """Thread-safe simple minimum-interval rate limiter."""

    def __init__(self, calls_per_minute: float = 30.0) -> None:
        self._lock = threading.Lock()
        self._min_interval = 60.0 / max(calls_per_minute, 0.1)
        self._last_ts = 0.0

    def allow(self, now: float | None = None) -> tuple[bool, float]:
        t = now if now is not None else time.monotonic()
        with self._lock:
            elapsed = t - self._last_ts
            if elapsed >= self._min_interval:
                self._last_ts = t
                return True, 0.0
            return False, self._min_interval - elapsed


class CircuitBreaker:
    """Opens after `failure_threshold` consecutive transient failures for `cooldown_s`."""

    def __init__(self, failure_threshold: int = 5, cooldown_s: float = 60.0) -> None:
        self._lock = threading.Lock()
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self._failures = 0
        self._opened_at: float | None = None

    def is_open(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return False
            if time.monotonic() - self._opened_at >= self.cooldown_s:
                self._opened_at = None
                self._failures = 0
                return False
            return True

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._opened_at = time.monotonic()

    def state(self) -> str:
        return "OPEN" if self.is_open() else "CLOSED"


class BaseTIProvider(ABC):
    """Abstract base class for every Threat Intelligence provider."""

    name: str = "base"
    display_name: str = "Base Provider"
    supported_types: tuple[str, ...] = ("ip",)
    feed_lineage: str = "independent"
    requires_api_key: bool = True
    calls_per_minute: float = 30.0

    def __init__(self, api_key: str = "", timeout_s: float = 8.0, enabled: bool = True, max_retries: int = 2) -> None:
        self._api_key = (api_key or "").strip()
        self.timeout_s = float(timeout_s)
        self.enabled = bool(enabled)
        self.max_retries = max_retries
        self.rate_limiter = TokenBucketRateLimiter(calls_per_minute=self.calls_per_minute)
        self.circuit_breaker = CircuitBreaker()
        self.last_error: str | None = None
        self.quota_remaining: int | None = None
        self.last_sync_utc: str | None = None
        self.last_lookup_utc: str | None = None
        self._metrics_lock = threading.Lock()
        self.successful_lookups = 0
        self.failed_lookups = 0
        self.skipped_lookups = 0
        self.traffic_lookups_ok = 0
        self.traffic_lookups_failed = 0
        self.connectivity_tests_ok = 0
        self.connectivity_tests_failed = 0
        self.last_traffic_lookup_utc: str | None = None
        self.last_connectivity_test_utc: str | None = None
        self.last_latency_ms: float | None = None
        self._total_latency_ms = 0.0
        self._latency_samples = 0

    def record_lookup_metrics(self, res: ProviderResult, *, is_test: bool = False) -> None:
        from backend.utils.datetime_utils import serialize_utc, utc_now

        ok = res.status in ("OK", "NOT_FOUND")
        now_iso = serialize_utc(utc_now(), include_ms=True)
        with self._metrics_lock:
            if res.latency_ms > 0:
                self.last_latency_ms = round(float(res.latency_ms), 2)
                self._total_latency_ms += float(res.latency_ms)
                self._latency_samples += 1
            if is_test:
                self.last_connectivity_test_utc = now_iso
                if ok:
                    self.connectivity_tests_ok += 1
                else:
                    self.connectivity_tests_failed += 1
            else:
                if res.cached:
                    self.skipped_lookups += 1
                elif ok:
                    self.successful_lookups += 1
                    self.traffic_lookups_ok += 1
                    self.last_traffic_lookup_utc = now_iso
                else:
                    self.failed_lookups += 1
                    self.traffic_lookups_failed += 1

    def record_skip(self) -> None:
        with self._metrics_lock:
            self.skipped_lookups += 1

    def _metrics_snapshot(self) -> dict[str, Any]:
        with self._metrics_lock:
            avg_lat = round(self._total_latency_ms / self._latency_samples, 2) if self._latency_samples else 0.0
            return {
                "successful_lookups": self.successful_lookups,
                "failed_lookups": self.failed_lookups,
                "skipped_lookups": self.skipped_lookups,
                "traffic_lookups_ok": self.traffic_lookups_ok,
                "traffic_lookups_failed": self.traffic_lookups_failed,
                "connectivity_tests_ok": self.connectivity_tests_ok,
                "connectivity_tests_failed": self.connectivity_tests_failed,
                "last_traffic_lookup": self.last_traffic_lookup_utc,
                "last_connectivity_test": self.last_connectivity_test_utc,
                "last_latency_ms": self.last_latency_ms,
                "avg_latency_ms": avg_lat,
            }

    def is_configured(self) -> bool:
        return bool(self._api_key) if self.requires_api_key else True

    def supports(self, indicator_type: str) -> bool:
        return (indicator_type or "").lower() in self.supported_types

    def _secrets(self) -> list[str]:
        return [self._api_key] if self._api_key else []

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        form_data: dict[str, Any] | None = None,
    ) -> tuple[int | None, Any, dict[str, str], str | None]:
        """Execute TLS-verified HTTP request with bounded Retry-After / exponential backoff."""
        if self.circuit_breaker.is_open():
            return None, None, {}, "circuit_open"

        delay = 0.5
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(timeout=self.timeout_s, verify=True, follow_redirects=False) as client:
                    resp = client.request(
                        method,
                        url,
                        headers=headers,
                        params=params,
                        json=json_body,
                        data=form_data,
                    )
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if resp.status_code == 429:
                    if attempt < self.max_retries:
                        ra = hdrs.get("retry-after")
                        wait_s = min(float(ra) if (ra and ra.isdigit()) else delay, 2.0)
                        time.sleep(wait_s)
                        delay *= 2
                        continue
                    self.circuit_breaker.record_failure()
                    return 429, None, hdrs, "rate_limited"
                if resp.status_code >= 500:
                    if attempt < self.max_retries:
                        time.sleep(delay)
                        delay *= 2
                        continue
                    self.circuit_breaker.record_failure()
                    return resp.status_code, None, hdrs, f"provider_http_{resp.status_code}"
                self.circuit_breaker.record_success()
                try:
                    data = resp.json()
                except Exception:
                    return resp.status_code, None, hdrs, "invalid_json_response"
                return resp.status_code, data, hdrs, None
            except httpx.TimeoutException:
                if attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                self.circuit_breaker.record_failure()
                return None, None, {}, "timeout"
            except Exception as exc:
                msg = sanitize_log_text(str(exc), self._secrets())
                if attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                self.circuit_breaker.record_failure()
                return None, None, {}, msg
        return None, None, {}, "request_failed"

    @abstractmethod
    def lookup(self, indicator_type: str, indicator_value: str) -> ProviderResult:
        """Perform normalized lookup for an eligible indicator."""

    def health_status(self) -> dict[str, Any]:
        if not self.enabled:
            st = "DISABLED"
        elif not self.is_configured():
            st = "UNCONFIGURED"
        elif self.circuit_breaker.is_open():
            st = "CIRCUIT_OPEN"
        elif self.last_error:
            st = "UNAVAILABLE"
        else:
            st = "READY"
        return {
            "name": self.name,
            "display_name": self.display_name,
            "enabled": self.enabled,
            "configured": self.is_configured(),
            "requires_api_key": self.requires_api_key,
            "supported_types": list(self.supported_types),
            "feed_lineage": self.feed_lineage,
            "status": st,
            "circuit_breaker": self.circuit_breaker.state(),
            "quota_remaining": self.quota_remaining,
            "last_sync": self.last_sync_utc,
            "last_lookup": self.last_lookup_utc,
            "last_error": self.last_error,
            **self._metrics_snapshot(),
        }
